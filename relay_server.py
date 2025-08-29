#!/usr/bin/env python3
import argparse
import json
import selectors
import socket
import struct
from collections import defaultdict

HEADER = struct.Struct("!I")  # 4-byte big-endian length prefix

class RelayServer:
    def __init__(self, host: str, port: int):
        self.sel = selectors.DefaultSelector()
        self.rooms = defaultdict(set)   # room -> {sock, ...}
        self.info = {}                  # sock -> {"room": str, "addr": (host,port), "buf": bytes}
        self._listen(host, port)

    def _listen(self, host, port):
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((host, port))
        lsock.listen(100)
        lsock.setblocking(False)
        self.sel.register(lsock, selectors.EVENT_READ, self._accept)
        print(f"[+] Relay listening on {host}:{port}")

    def _accept(self, lsock):
        conn, addr = lsock.accept()
        conn.setblocking(False)
        self.sel.register(conn, selectors.EVENT_READ, self._read)
        self.info[conn] = {"room": None, "addr": addr, "buf": b""}
        print(f"[+] Connection from {addr}")

    def _read(self, conn):
        try:
            chunk = conn.recv(4096)
        except ConnectionResetError:
            chunk = b""
        if not chunk:
            self._close(conn)
            return

        st = self.info[conn]
        st["buf"] += chunk

        # Parse length-prefixed frames
        while len(st["buf"]) >= HEADER.size:
            (length,) = HEADER.unpack_from(st["buf"], 0)
            if len(st["buf"]) < HEADER.size + length:
                break
            payload = st["buf"][HEADER.size:HEADER.size+length]
            st["buf"] = st["buf"][HEADER.size+length:]
            try:
                msg = json.loads(payload.decode("utf-8"))
            except json.JSONDecodeError:
                continue

            if msg.get("type") == "hello":
                room = msg.get("room")
                if not room:
                    continue
                st["room"] = room
                self.rooms[room].add(conn)
                self._broadcast(room, {"type":"system","event":"join"}, exclude=None)
                print(f"[+] {st['addr']} joined room {room}")
                continue

            room = st.get("room")
            if not room:
                continue

            # Blind relay to peers in the room (E2E: server doesn't decrypt)
            self._broadcast(room, msg, exclude=conn)

    def _broadcast(self, room, msg, exclude=None):
        raw = json.dumps(msg).encode("utf-8")
        frame = HEADER.pack(len(raw)) + raw
        dead = []
        for peer in list(self.rooms[room]):
            if peer is exclude:
                continue
            try:
                peer.sendall(frame)
            except OSError:
                dead.append(peer)
        for d in dead:
            self._close(d)

    def _close(self, conn):
        st = self.info.pop(conn, None)
        if not st:
            return
        room = st.get("room")
        try:
            self.sel.unregister(conn)
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        if room and conn in self.rooms[room]:
            self.rooms[room].remove(conn)
            if not self.rooms[room]:
                del self.rooms[room]
        print(f"[-] Disconnected {st.get('addr')} from room {room}")

    def run(self):
        try:
            while True:
                for key, _ in self.sel.select(timeout=1):
                    callback = key.data
                    callback(key.fileobj)
        except KeyboardInterrupt:
            print("\n[!] Shutting down relay...")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="E2E Chat Relay Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    RelayServer(args.host, args.port).run()
