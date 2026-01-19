#!/usr/bin/env python3
"""
Requester Client - WireGuard UDP Forwarder

Simple UDP hole punching + local port for WireGuard client.
The requester exposes a local UDP port that forwards to the peer's WireGuard.
"""

import asyncio
import socket
import json
import time
import logging
import argparse
import signal
from typing import Optional, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

Address = Tuple[str, int]

# Constants
PUNCH_DURATION = 20.0
PUNCH_RATE = 15.0
KEEPALIVE_INTERVAL = 25.0
SOCKET_BUFFER_SIZE = 2 * 1024 * 1024  # 2 MB buffer for better throughput


class WireGuardRequester:
    """
    Requester that exposes a local UDP port for WireGuard client.
    
    Flow:
    1. Connect to rendezvous server
    2. Wait for peer (provider)
    3. Hole punch to establish UDP path
    4. Forward packets between local WireGuard client and peer
    
    Usage: Configure WireGuard client endpoint to 127.0.0.1:LOCAL_PORT
    """
    
    def __init__(
        self,
        server_addr: Address,
        room: str,
        name: str = "requester",
        local_wg_port: int = 51821,  # Local port for WireGuard client to connect
        bind_interface: str = None  # Bind to specific interface (e.g. eth0) to bypass WireGuard tunnel
    ):
        self.server_addr = server_addr
        self.room = room
        self.name = name
        self.local_wg_port = local_wg_port
        self.bind_interface = bind_interface
        
        self._sock: Optional[socket.socket] = None
        self._wg_sock: Optional[socket.socket] = None
        self._running = False
        self._connected = False
        
        self._peer_addr: Optional[Address] = None
        self._wg_client_addr: Optional[Address] = None  # Address of local WireGuard client
        self._go_start_at: Optional[float] = None
        
        self._loop: Optional[asyncio.AbstractEventLoop] = None
    
    async def start(self):
        """Start the requester"""
        self._loop = asyncio.get_event_loop()
        self._running = True
        
        logger.info(f"Requester '{self.name}' starting...")
        logger.info(f"Server: {self.server_addr}")
        logger.info(f"Room: {self.room}")
        logger.info(f"Local WireGuard port: {self.local_wg_port}")
        
        # Create main socket for server/peer communication
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
        
        # Bind to specific interface to bypass WireGuard tunnel (requires root)
        if self.bind_interface:
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 
                                      self.bind_interface.encode())
                logger.info(f"Socket bound to interface: {self.bind_interface}")
            except PermissionError:
                logger.error(f"Cannot bind to interface {self.bind_interface} - need root!")
                raise
            except Exception as e:
                logger.error(f"Failed to bind to interface: {e}")
                raise
        
        self._sock.setblocking(False)
        self._sock.bind(('0.0.0.0', 0))
        
        local_port = self._sock.getsockname()[1]
        logger.info(f"Bound to local port {local_port}")
        
        # Create local socket for WireGuard client
        self._wg_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
        self._wg_sock.setblocking(False)
        self._wg_sock.bind(('127.0.0.1', self.local_wg_port))
        
        logger.info(f"WireGuard endpoint ready at 127.0.0.1:{self.local_wg_port}")
        
        # Register with server
        await self._send_to_server({"type": "hello", "room": self.room, "name": self.name})
        logger.info("Sent hello to server, waiting for peer...")
        
        # Start tasks
        recv_task = asyncio.create_task(self._receive_loop())
        wg_recv_task = asyncio.create_task(self._wg_receive_loop())
        keepalive_task = asyncio.create_task(self._keepalive_loop())
        
        try:
            while self._running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            self._running = False
            recv_task.cancel()
            wg_recv_task.cancel()
            keepalive_task.cancel()
            try:
                await recv_task
                await wg_recv_task
                await keepalive_task
            except asyncio.CancelledError:
                pass
            self._sock.close()
            self._wg_sock.close()
            logger.info("Requester stopped")
    
    async def _send_to_server(self, msg: dict):
        """Send JSON message to server"""
        data = json.dumps(msg).encode('utf-8')
        await self._loop.sock_sendto(self._sock, data, self.server_addr)
    
    async def _keepalive_loop(self):
        """Send keepalives to server (only when not connected)"""
        while self._running:
            try:
                await asyncio.sleep(KEEPALIVE_INTERVAL)
                # Stop keepalives after tunnel is established - WireGuard keeps NAT open
                if not self._connected:
                    await self._send_to_server({"type": "keepalive", "room": self.room, "name": self.name})
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Keepalive error: {e}")
    
    async def _receive_loop(self):
        """Main receive loop - handle packets from server and peer"""
        logger.debug("Main receive loop started")
        while self._running:
            try:
                data, addr = await self._loop.sock_recvfrom(self._sock, 65535)
                logger.debug(f"MAIN RECV: {len(data)} bytes from {addr}")
                
                # From server?
                if addr == self.server_addr:
                    await self._handle_server_message(data)
                
                # From peer? Forward to local WireGuard client
                elif self._connected and addr == self._peer_addr:
                    if self._wg_client_addr:
                        await self._loop.sock_sendto(self._wg_sock, data, self._wg_client_addr)
                
                # During hole punching - any packet from peer confirms connection
                elif not self._connected and self._peer_addr and addr == self._peer_addr:
                    self._connected = True
                    logger.info(f"✅ Tunnel established with peer {addr}")
                    # If we have a WireGuard client, forward this packet
                    if self._wg_client_addr:
                        await self._loop.sock_sendto(self._wg_sock, data, self._wg_client_addr)
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._running:
                    logger.error(f"Receive error: {e}")
    
    async def _wg_receive_loop(self):
        """Receive from local WireGuard client and forward to peer"""
        logger.debug("WG receive loop started")
        while self._running:
            try:
                data, addr = await self._loop.sock_recvfrom(self._wg_sock, 65535)
                logger.debug(f"WG RECV: {len(data)} bytes from {addr}")
                
                # Remember WireGuard client address
                if self._wg_client_addr != addr:
                    self._wg_client_addr = addr
                    logger.info(f"WireGuard client connected from {addr}")
                
                # Forward to peer if connected
                if self._connected and self._peer_addr:
                    logger.debug(f"📤 Forwarding {len(data)} bytes to peer")
                    await self._loop.sock_sendto(self._sock, data, self._peer_addr)
                else:
                    logger.warning(f"Cannot forward: connected={self._connected}, peer={self._peer_addr}")
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._running:
                    logger.error(f"WireGuard receive error: {e}")
    
    async def _handle_server_message(self, data: bytes):
        """Process message from rendezvous server"""
        try:
            msg = json.loads(data.decode('utf-8'))
        except:
            return
        
        mtype = msg.get("type")
        
        if mtype == "your_endpoint":
            pub = msg.get("public")
            if pub:
                logger.info(f"Public endpoint: {pub[0]}:{pub[1]}")
        
        elif mtype == "peer":
            peer = msg.get("peer")
            if peer:
                new_addr = (peer[0], peer[1])
                if self._peer_addr != new_addr:
                    logger.info(f"Peer address updated: {self._peer_addr} -> {new_addr}")
                    self._peer_addr = new_addr
        
        elif mtype == "go":
            if self._connected:
                return  # Already connected
            start_at = msg.get("start_at")
            if start_at:
                self._go_start_at = float(start_at)
                logger.info("GO signal received")
                asyncio.create_task(self._do_hole_punch())
        
        elif mtype == "peer_left":
            logger.warning("Peer left the room")
            self._connected = False
            self._peer_addr = None
        
        elif mtype == "error":
            logger.error(f"Server error: {msg.get('error')}")
    
    async def _do_hole_punch(self):
        """Perform UDP hole punching"""
        if not self._peer_addr or not self._go_start_at:
            return
        
        # Wait until start time
        now = time.time()
        if self._go_start_at > now:
            wait = self._go_start_at - now
            logger.info(f"Waiting {wait:.2f}s before hole punch")
            await asyncio.sleep(wait)
        
        logger.info(f"Starting hole punch to {self._peer_addr}")
        
        # Send punch packets
        interval = 1.0 / PUNCH_RATE
        end_time = time.time() + PUNCH_DURATION
        punch_data = b'\x00' * 8  # Simple punch packet
        
        while time.time() < end_time and self._running and not self._connected:
            try:
                await self._loop.sock_sendto(self._sock, punch_data, self._peer_addr)
                await asyncio.sleep(interval)
            except Exception as e:
                logger.error(f"Punch error: {e}")
                break
        
        if self._connected:
            logger.info("Hole punch succeeded!")
            logger.info(f"Configure WireGuard client endpoint to: 127.0.0.1:{self.local_wg_port}")
        else:
            logger.warning("Hole punch timed out - waiting for peer packets...")


async def main():
    parser = argparse.ArgumentParser(description='WireGuard Requester - UDP Forwarder')
    parser.add_argument('--server', '-s', required=True, help='Server address (host:port)')
    parser.add_argument('--room', '-r', required=True, help='Room name')
    parser.add_argument('--name', '-n', default='requester', help='Client name')
    parser.add_argument('--port', '-p', type=int, default=51821, help='Local WireGuard port')
    parser.add_argument('--interface', '-i', default=None, 
                        help='Bind to interface (e.g. eth0) to bypass WireGuard tunnel. Required for AllowedIPs=0.0.0.0/0')
    parser.add_argument('--debug', '-d', action='store_true', help='Enable debug logging (verbose packet logs)')
    args = parser.parse_args()
    
    # Set log level
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Parse server address
    parts = args.server.split(':')
    server_addr = (parts[0], int(parts[1]))
    
    requester = WireGuardRequester(
        server_addr=server_addr,
        room=args.room,
        name=args.name,
        local_wg_port=args.port,
        bind_interface=args.interface
    )
    
    # Handle signals
    loop = asyncio.get_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: setattr(requester, '_running', False))
    
    await requester.start()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
