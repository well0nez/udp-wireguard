#!/usr/bin/env python3
"""
Rendezvous Server for UDP Hole Punching

This server coordinates peer discovery and synchronized hole punching.
NO relay functionality - direct P2P connection only.

Features:
- Room-based peer matching
- Public endpoint discovery (STUN-like)
- Synchronized GO signal for hole punching
- Keepalive monitoring
- Automatic cleanup of stale rooms
"""

import asyncio
import json
import time
import logging
import argparse
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

Address = Tuple[str, int]

# Configuration
DEFAULT_PORT = 9999
ROOM_TTL_SEC = 180           # Room/Slots expire if no keepalive
GO_DELAY_SEC = 2.0           # Synchronized punching starts in GO_DELAY_SEC seconds
CLEANUP_INTERVAL_SEC = 30    # How often to clean up stale rooms


def now() -> float:
    return time.time()


def jdump(obj: dict) -> bytes:
    return json.dumps(obj).encode("utf-8")


def jload(data: bytes) -> Optional[dict]:
    try:
        return json.loads(data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


@dataclass
class ClientInfo:
    """Information about a connected client"""
    addr: Address
    last_seen: float = field(default_factory=now)
    name: str = ""


@dataclass
class RoomState:
    """State of a room with two peer slots"""
    a: Optional[ClientInfo] = None
    b: Optional[ClientInfo] = None
    last_activity: float = field(default_factory=now)
    go_sent_at: Optional[float] = None  # When GO was last sent (prevents spam)
    paired_count: int = 0  # How many times both peers were present


class RendezvousServer(asyncio.DatagramProtocol):
    """
    UDP Rendezvous Server for hole punching coordination.
    
    Message Types (JSON over UDP):
    - hello: Register in a room
    - keepalive: Keep registration alive
    - leave: Leave a room
    
    Response Types:
    - your_endpoint: Tell client their public IP:port
    - peer: Tell client their peer's IP:port
    - go: Synchronized start signal for hole punching
    - error: Error message
    - room_status: Current room state
    """
    
    def __init__(self):
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.rooms: Dict[str, RoomState] = {}
        self._cleanup_task: Optional[asyncio.Task] = None
    
    def connection_made(self, transport):
        self.transport = transport
        sock = transport.get_extra_info('socket')
        local_addr = sock.getsockname()
        logger.info(f"Rendezvous server listening on {local_addr[0]}:{local_addr[1]}")
        
        # Start cleanup task
        loop = asyncio.get_event_loop()
        self._cleanup_task = loop.create_task(self._cleanup_loop())
    
    def connection_lost(self, exc):
        logger.info("Server connection lost")
        if self._cleanup_task:
            self._cleanup_task.cancel()
    
    def datagram_received(self, data: bytes, addr: Address):
        msg = jload(data)
        if msg is None:
            return
        
        room = msg.get("room")
        mtype = msg.get("type")
        
        if not isinstance(room, str) or not room:
            self._send_error(addr, "", "missing_room")
            return
        
        if mtype == "hello":
            self._handle_hello(room, addr, msg)
        elif mtype == "keepalive":
            self._handle_keepalive(room, addr, msg)
        elif mtype == "leave":
            self._handle_leave(room, addr, msg)
        elif mtype == "status":
            self._handle_status(room, addr)
        else:
            self._send_error(addr, room, "unknown_type")
    
    def _send(self, addr: Address, payload: dict):
        """Send a JSON message to an address"""
        if self.transport:
            self.transport.sendto(jdump(payload), addr)
    
    def _send_error(self, addr: Address, room: str, error: str):
        """Send an error message"""
        self._send(addr, {"type": "error", "room": room, "error": error})
    
    def _get_room(self, room: str) -> RoomState:
        """Get or create a room"""
        if room not in self.rooms:
            self.rooms[room] = RoomState()
            logger.info(f"Room '{room}' created")
        return self.rooms[room]
    
    def _handle_hello(self, room: str, addr: Address, msg: dict):
        """Handle hello message - register client in room"""
        st = self._get_room(room)
        st.last_activity = now()
        name = msg.get("name", "")
        
        # Check if client is already in a slot
        if st.a and st.a.addr == addr:
            st.a.last_seen = now()
            st.a.name = name
        elif st.b and st.b.addr == addr:
            st.b.last_seen = now()
            st.b.name = name
        elif st.a is None:
            # Assign to slot A
            st.a = ClientInfo(addr=addr, name=name)
            logger.info(f"Room '{room}': Slot A assigned to {addr} ({name})")
        elif st.b is None:
            # Assign to slot B
            st.b = ClientInfo(addr=addr, name=name)
            logger.info(f"Room '{room}': Slot B assigned to {addr} ({name})")
        else:
            # Room is full
            self._send_error(addr, room, "room_full")
            logger.warning(f"Room '{room}': Rejected {addr} - room full")
            return
        
        # Tell client their public endpoint (STUN-like)
        self._send(addr, {
            "type": "your_endpoint",
            "room": room,
            "public": [addr[0], addr[1]]
        })
        
        # If both peers present, send peer info and GO signal
        if st.a and st.b:
            self._send_peer_info_and_go(room, st)
    
    def _handle_keepalive(self, room: str, addr: Address, msg: dict):
        """Handle keepalive message - refresh registration"""
        st = self.rooms.get(room)
        if not st:
            self._send_error(addr, room, "room_not_found")
            return
        
        st.last_activity = now()
        
        # Update last_seen for the client's slot
        if st.a and st.a.addr == addr:
            st.a.last_seen = now()
        elif st.b and st.b.addr == addr:
            st.b.last_seen = now()
        else:
            # Client not in room, treat as hello
            self._handle_hello(room, addr, msg)
            return
        
        # Send current endpoint (may have changed due to NAT rebinding)
        self._send(addr, {
            "type": "your_endpoint",
            "room": room,
            "public": [addr[0], addr[1]]
        })
        
        # If both peers present, send peer info
        if st.a and st.b:
            self._send_peer_info_and_go(room, st)
    
    def _handle_leave(self, room: str, addr: Address, msg: dict):
        """Handle leave message - remove client from room"""
        st = self.rooms.get(room)
        if not st:
            return
        
        removed = False
        if st.a and st.a.addr == addr:
            logger.info(f"Room '{room}': Slot A ({st.a.name}) left")
            st.a = None
            st.go_sent_at = None
            removed = True
        elif st.b and st.b.addr == addr:
            logger.info(f"Room '{room}': Slot B ({st.b.name}) left")
            st.b = None
            st.go_sent_at = None
            removed = True
        
        if removed:
            self._send(addr, {"type": "left", "room": room})
            
            # Notify remaining peer
            remaining = st.a or st.b
            if remaining:
                self._send(remaining.addr, {
                    "type": "peer_left",
                    "room": room
                })
    
    def _handle_status(self, room: str, addr: Address):
        """Handle status request - return room state"""
        st = self.rooms.get(room)
        
        if not st:
            self._send(addr, {
                "type": "room_status",
                "room": room,
                "exists": False,
                "peers": 0
            })
            return
        
        peers = 0
        if st.a:
            peers += 1
        if st.b:
            peers += 1
        
        self._send(addr, {
            "type": "room_status",
            "room": room,
            "exists": True,
            "peers": peers,
            "paired_count": st.paired_count
        })
    
    def _send_peer_info_and_go(self, room: str, st: RoomState):
        """Send peer info and GO signal to both peers"""
        if not st.a or not st.b:
            return
        
        a_addr = st.a.addr
        b_addr = st.b.addr
        
        # Send peer info to both
        self._send(a_addr, {
            "type": "peer",
            "room": room,
            "peer": [b_addr[0], b_addr[1]],
            "peer_name": st.b.name
        })
        self._send(b_addr, {
            "type": "peer",
            "room": room,
            "peer": [a_addr[0], a_addr[1]],
            "peer_name": st.a.name
        })
        
        # Send GO only once per pairing (with cooldown)
        if st.go_sent_at is None or (now() - st.go_sent_at) > 10:
            start_at = now() + GO_DELAY_SEC
            st.go_sent_at = now()
            st.paired_count += 1
            
            go_msg = {
                "type": "go",
                "room": room,
                "start_at": start_at
            }
            self._send(a_addr, go_msg)
            self._send(b_addr, go_msg)
            
            logger.info(f"Room '{room}': GO signal sent (start_at={start_at:.3f})")
    
    async def _cleanup_loop(self):
        """Periodically clean up stale rooms"""
        while True:
            try:
                await asyncio.sleep(CLEANUP_INTERVAL_SEC)
                self._cleanup_rooms()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Cleanup error: {e}")
    
    def _cleanup_rooms(self):
        """Remove expired slots and empty rooms"""
        t = now()
        to_delete = []
        
        for room, st in self.rooms.items():
            # Check slot A
            if st.a and (t - st.a.last_seen) > ROOM_TTL_SEC:
                logger.info(f"Room '{room}': Slot A ({st.a.name}) expired")
                st.a = None
                st.go_sent_at = None
            
            # Check slot B
            if st.b and (t - st.b.last_seen) > ROOM_TTL_SEC:
                logger.info(f"Room '{room}': Slot B ({st.b.name}) expired")
                st.b = None
                st.go_sent_at = None
            
            # Mark empty rooms for deletion
            if st.a is None and st.b is None:
                if (t - st.last_activity) > ROOM_TTL_SEC:
                    to_delete.append(room)
        
        # Delete empty rooms
        for room in to_delete:
            del self.rooms[room]
            logger.info(f"Room '{room}' deleted (empty)")
    
    def get_stats(self) -> dict:
        """Get server statistics"""
        total_rooms = len(self.rooms)
        active_rooms = sum(
            1 for st in self.rooms.values()
            if st.a is not None or st.b is not None
        )
        paired_rooms = sum(
            1 for st in self.rooms.values()
            if st.a is not None and st.b is not None
        )
        
        return {
            "total_rooms": total_rooms,
            "active_rooms": active_rooms,
            "paired_rooms": paired_rooms
        }


async def main():
    parser = argparse.ArgumentParser(description='UDP Hole Punching Rendezvous Server')
    parser.add_argument('--port', '-p', type=int, default=DEFAULT_PORT,
                        help=f'Port to listen on (default: {DEFAULT_PORT})')
    parser.add_argument('--bind', '-b', default='0.0.0.0',
                        help='Address to bind to (default: 0.0.0.0)')
    args = parser.parse_args()
    
    loop = asyncio.get_running_loop()
    
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: RendezvousServer(),
        local_addr=(args.bind, args.port)
    )
    
    logger.info(f"Server started on {args.bind}:{args.port}")
    logger.info("Press Ctrl+C to stop")
    
    try:
        # Run forever, periodically log stats
        while True:
            await asyncio.sleep(60)
            stats = protocol.get_stats()
            logger.info(f"Stats: {stats}")
    except asyncio.CancelledError:
        pass
    finally:
        transport.close()
        logger.info("Server stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
