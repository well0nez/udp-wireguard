#!/usr/bin/env python3
"""
Provider Client - WireGuard UDP Forwarder

Simple UDP hole punching + forwarding to local WireGuard server.
The provider forwards all UDP packets from the tunnel to the local WireGuard.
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


class WireGuardProvider:
    """
    Provider that forwards UDP packets between tunnel peer and local WireGuard.
    
    Flow:
    1. Connect to rendezvous server
    2. Wait for peer (requester)
    3. Hole punch to establish UDP path
    4. Forward all packets between peer and WireGuard
    """
    
    def __init__(
        self,
        server_addr: Address,
        room: str,
        name: str = "provider",
        wireguard_addr: Address = ("127.0.0.1", 51820)
    ):
        self.server_addr = server_addr
        self.room = room
        self.name = name
        self.wireguard_addr = wireguard_addr
        
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._connected = False
        
        self._peer_addr: Optional[Address] = None
        self._go_start_at: Optional[float] = None
        
        self._loop: Optional[asyncio.AbstractEventLoop] = None
    
    async def start(self):
        """Start the provider"""
        self._loop = asyncio.get_event_loop()
        self._running = True
        
        logger.info(f"Provider '{self.name}' starting...")
        logger.info(f"Server: {self.server_addr}")
        logger.info(f"Room: {self.room}")
        logger.info(f"WireGuard: {self.wireguard_addr}")
        
        # Create UDP socket
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
        self._sock.setblocking(False)
        self._sock.bind(('0.0.0.0', 0))
        
        local_port = self._sock.getsockname()[1]
        logger.info(f"Bound to local port {local_port}")
        
        # Register with server
        await self._send_to_server({"type": "hello", "room": self.room, "name": self.name})
        logger.info("Sent hello to server, waiting for peer...")
        
        # Start tasks
        recv_task = asyncio.create_task(self._receive_loop())
        keepalive_task = asyncio.create_task(self._keepalive_loop())
        
        try:
            while self._running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            self._running = False
            recv_task.cancel()
            keepalive_task.cancel()
            try:
                await recv_task
                await keepalive_task
            except asyncio.CancelledError:
                pass
            self._sock.close()
            logger.info("Provider stopped")
    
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
        """Main receive loop - handle all incoming UDP packets"""
        logger.debug("Receive loop started")
        while self._running:
            try:
                data, addr = await self._loop.sock_recvfrom(self._sock, 65535)
                logger.debug(f"RECV: {len(data)} bytes from {addr}")
                
                # From server?
                if addr == self.server_addr:
                    await self._handle_server_message(data)
                
                # From peer? Forward to WireGuard (but not punch packets)
                elif self._connected and addr == self._peer_addr:
                    if len(data) > 16:  # Real WireGuard packets are > 16 bytes
                        logger.debug(f"📥 Forwarding {len(data)} bytes to WireGuard")
                        await self._loop.sock_sendto(self._sock, data, self.wireguard_addr)
                    else:
                        logger.debug(f"Ignoring punch packet ({len(data)} bytes)")
                
                # From WireGuard? Forward to peer
                elif self._connected and addr == self.wireguard_addr:
                    logger.debug(f"📤 Forwarding {len(data)} bytes to peer")
                    await self._loop.sock_sendto(self._sock, data, self._peer_addr)
                
                # During hole punching - any packet from peer confirms connection
                elif not self._connected and self._peer_addr and addr == self._peer_addr:
                    self._connected = True
                    logger.info(f"✅ Tunnel established with peer {addr}")
                    # Forward this packet to WireGuard if it's a real packet
                    if len(data) > 16:
                        await self._loop.sock_sendto(self._sock, data, self.wireguard_addr)
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._running:
                    logger.error(f"Receive error: {e}")
    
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
                else:
                    logger.debug(f"Peer confirmed: {self._peer_addr}")
        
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
        else:
            logger.warning("Hole punch timed out - waiting for peer packets...")


async def main():
    parser = argparse.ArgumentParser(description='WireGuard Provider - UDP Forwarder')
    parser.add_argument('--server', '-s', required=True, help='Server address (host:port)')
    parser.add_argument('--room', '-r', required=True, help='Room name')
    parser.add_argument('--name', '-n', default='provider', help='Client name')
    parser.add_argument('--wireguard', '-w', default='127.0.0.1:51820', help='WireGuard address')
    parser.add_argument('--debug', '-d', action='store_true', help='Enable debug logging (verbose packet logs)')
    args = parser.parse_args()
    
    # Set log level
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Parse addresses
    parts = args.server.split(':')
    server_addr = (parts[0], int(parts[1]))
    
    wg_parts = args.wireguard.split(':')
    wg_addr = (wg_parts[0], int(wg_parts[1]))
    
    provider = WireGuardProvider(
        server_addr=server_addr,
        room=args.room,
        name=args.name,
        wireguard_addr=wg_addr
    )
    
    # Handle signals
    loop = asyncio.get_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: setattr(provider, '_running', False))
    
    await provider.start()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
