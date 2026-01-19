#!/usr/bin/env python3
"""
Requester Client - WireGuard UDP Forwarder (Windows Version)

Simple UDP hole punching + local port for WireGuard client.
"""

import asyncio
import socket
import json
import time
import logging
import argparse
from typing import Optional, Tuple

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

Address = Tuple[str, int]
PUNCH_DURATION = 20.0
PUNCH_RATE = 15.0
KEEPALIVE_INTERVAL = 25.0
SOCKET_BUFFER_SIZE = 2 * 1024 * 1024  # 2 MB buffer


class WireGuardRequester:
    def __init__(self, server_addr: Address, room: str, name: str = "requester",
                 local_wg_port: int = 51821):
        self.server_addr = server_addr
        self.room = room
        self.name = name
        self.local_wg_port = local_wg_port
        
        self._sock: Optional[socket.socket] = None
        self._wg_sock: Optional[socket.socket] = None
        self._running = False
        self._connected = False
        self._peer_addr: Optional[Address] = None
        self._wg_client_addr: Optional[Address] = None
        self._go_start_at: Optional[float] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
    
    def _recv_blocking(self):
        try:
            self._sock.settimeout(0.5)
            return self._sock.recvfrom(65535)
        except socket.timeout:
            return None, None
        except:
            return None, None
    
    def _wg_recv_blocking(self):
        try:
            self._wg_sock.settimeout(0.5)
            return self._wg_sock.recvfrom(65535)
        except socket.timeout:
            return None, None
        except:
            return None, None
    
    def _send_blocking(self, sock, data: bytes, addr: Address):
        try:
            sock.sendto(data, addr)
        except:
            pass
    
    async def start(self):
        self._loop = asyncio.get_event_loop()
        self._running = True
        
        logger.info(f"Requester '{self.name}' starting...")
        logger.info(f"Server: {self.server_addr}")
        logger.info(f"Room: {self.room}")
        logger.info(f"Local WireGuard port: {self.local_wg_port}")
        
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
        self._sock.bind(('0.0.0.0', 0))
        
        local_port = self._sock.getsockname()[1]
        logger.info(f"Bound to local port {local_port}")
        
        self._wg_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        self._wg_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
        self._wg_sock.bind(('127.0.0.1', self.local_wg_port))
        
        logger.info(f"WireGuard endpoint ready at 127.0.0.1:{self.local_wg_port}")
        
        # Send hello
        hello = json.dumps({"type": "hello", "room": self.room, "name": self.name}).encode()
        await self._loop.run_in_executor(None, self._send_blocking, self._sock, hello, self.server_addr)
        logger.info("Sent hello to server, waiting for peer...")
        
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
            self._sock.close()
            self._wg_sock.close()
            logger.info("Requester stopped")
    
    async def _keepalive_loop(self):
        while self._running:
            try:
                await asyncio.sleep(KEEPALIVE_INTERVAL)
                # Stop keepalives after tunnel is established
                if not self._connected:
                    data = json.dumps({"type": "keepalive", "room": self.room, "name": self.name}).encode()
                    await self._loop.run_in_executor(None, self._send_blocking, self._sock, data, self.server_addr)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Keepalive error: {e}")
    
    async def _receive_loop(self):
        while self._running:
            try:
                data, addr = await self._loop.run_in_executor(None, self._recv_blocking)
                if data is None:
                    continue
                
                if addr == self.server_addr:
                    await self._handle_server_message(data)
                elif self._connected and addr == self._peer_addr:
                    if self._wg_client_addr:
                        await self._loop.run_in_executor(None, self._send_blocking, 
                                                         self._wg_sock, data, self._wg_client_addr)
                elif not self._connected and self._peer_addr and addr == self._peer_addr:
                    self._connected = True
                    logger.info(f"✅ Tunnel established with peer {addr}")
                    if self._wg_client_addr:
                        await self._loop.run_in_executor(None, self._send_blocking,
                                                         self._wg_sock, data, self._wg_client_addr)
                    
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._running:
                    logger.error(f"Receive error: {e}")
    
    async def _wg_receive_loop(self):
        while self._running:
            try:
                data, addr = await self._loop.run_in_executor(None, self._wg_recv_blocking)
                if data is None:
                    continue
                
                if self._wg_client_addr != addr:
                    self._wg_client_addr = addr
                    logger.info(f"WireGuard client connected from {addr}")
                
                if self._connected and self._peer_addr:
                    logger.debug(f"📤 Forwarding {len(data)} bytes to peer")
                    await self._loop.run_in_executor(None, self._send_blocking,
                                                     self._sock, data, self._peer_addr)
                else:
                    logger.warning(f"Cannot forward: connected={self._connected}, peer={self._peer_addr}")
                    
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._running:
                    logger.error(f"WireGuard receive error: {e}")
    
    async def _handle_server_message(self, data: bytes):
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
                return
            start_at = msg.get("start_at")
            if start_at:
                self._go_start_at = float(start_at)
                logger.info("GO signal received")
                asyncio.create_task(self._do_hole_punch())
        elif mtype == "peer_left":
            logger.warning("Peer left")
            self._connected = False
            self._peer_addr = None
        elif mtype == "error":
            logger.error(f"Server error: {msg.get('error')}")
    
    async def _do_hole_punch(self):
        if not self._peer_addr or not self._go_start_at:
            return
        
        now = time.time()
        if self._go_start_at > now:
            await asyncio.sleep(self._go_start_at - now)
        
        logger.info(f"Starting hole punch to {self._peer_addr}")
        
        interval = 1.0 / PUNCH_RATE
        end_time = time.time() + PUNCH_DURATION
        punch_data = b'\x00' * 8
        
        while time.time() < end_time and self._running and not self._connected:
            await self._loop.run_in_executor(None, self._send_blocking, self._sock, punch_data, self._peer_addr)
            await asyncio.sleep(interval)
        
        if self._connected:
            logger.info("Hole punch succeeded!")
            logger.info(f"Configure WireGuard endpoint to: 127.0.0.1:{self.local_wg_port}")


async def main():
    parser = argparse.ArgumentParser(description='WireGuard Requester (Windows)')
    parser.add_argument('--server', '-s', required=True, help='Server (host:port)')
    parser.add_argument('--room', '-r', required=True, help='Room name')
    parser.add_argument('--name', '-n', default='requester', help='Client name')
    parser.add_argument('--port', '-p', type=int, default=51821, help='Local WireGuard port')
    parser.add_argument('--debug', '-d', action='store_true', help='Enable debug logging')
    args = parser.parse_args()
    
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    parts = args.server.split(':')
    server_addr = (parts[0], int(parts[1]))
    
    requester = WireGuardRequester(server_addr=server_addr, room=args.room,
                                    name=args.name, local_wg_port=args.port)
    try:
        await requester.start()
    except KeyboardInterrupt:
        requester._running = False


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
