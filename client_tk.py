#!/usr/bin/env python3
import json
import socket
import struct
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from typing import Optional

from crypto_utils import (
    rsa_generate, rsa_decrypt, rsa_encrypt,
    aes_keygen, aes_encrypt, aes_decrypt,
    b64e, b64d,
)

HEADER = struct.Struct("!I")

class E2EClientGUI:
    def __init__(self, master: tk.Tk):
        self.master = master
        master.title("🔐 Secure Chat (E2E, Tkinter)")
        master.geometry("640x520")

        # ---- Top controls ----
        top = ttk.Frame(master)
        top.pack(fill="x", padx=10, pady=8)

        ttk.Label(top, text="Name:").pack(side="left")
        self.name_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.name_var, width=16).pack(side="left", padx=(4,10))

        ttk.Label(top, text="Room:").pack(side="left")
        self.room_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.room_var, width=16).pack(side="left", padx=(4,10))

        ttk.Label(top, text="Host:").pack(side="left")
        self.host_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(top, textvariable=self.host_var, width=14).pack(side="left", padx=(4,10))

        ttk.Label(top, text="Port:").pack(side="left")
        self.port_var = tk.IntVar(value=5000)
        ttk.Entry(top, textvariable=self.port_var, width=7).pack(side="left", padx=(4,10))

        self.btn_connect = ttk.Button(top, text="Connect", command=self.connect)
        self.btn_connect.pack(side="left")

        # ---- Chat area ----
        self.chat = scrolledtext.ScrolledText(master, wrap="word", state="disabled", height=20)
        self.chat.pack(fill="both", expand=True, padx=10, pady=(0,8))

        # ---- Message input ----
        bottom = ttk.Frame(master)
        bottom.pack(fill="x", padx=10, pady=8)

        self.msg_var = tk.StringVar()
        self.entry = ttk.Entry(bottom, textvariable=self.msg_var)
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda e: self.send_message())

        self.btn_send = ttk.Button(bottom, text="Send", command=self.send_message, state="disabled")
        self.btn_send.pack(side="left", padx=(8,0))

        # ---- Networking/crypto state ----
        self.sock: Optional[socket.socket] = None
        self.recv_buf = b""

        # Per-client RSA keypair
        self._priv_pem, self._pub_pem = rsa_generate(2048)

        # ....
        self.sent_pubkey_once = False  

        # Peer identity and session
        self.peer_name: Optional[str] = None
        self.peer_pub_pem: Optional[bytes] = None
        self.aes_key: Optional[bytes] = None
        self.nonce_counter = 0
        self.lock = threading.Lock()

    # ---------- UI helpers ----------
    def log(self, text: str):
        self.chat.configure(state="normal")
        self.chat.insert("end", text + "\n")
        self.chat.see("end")
        self.chat.configure(state="disabled")

    # ---------- Networking ----------
    def connect(self):
        if self.sock:
            messagebox.showinfo("Info", "Already connected.")
            return
        name = self.name_var.get().strip()
        room = self.room_var.get().strip()
        host = self.host_var.get().strip()
        port = self.port_var.get()
        if not name or not room:
            messagebox.showerror("Error", "Enter Name and Room.")
            return
        try:
            self.sock = socket.create_connection((host, port))
        except OSError as e:
            messagebox.showerror("Error", f"Connection failed: {e}")
            self.sock = None
            return

        self.log(f"🟢 Connected to {host}:{port}. Joining room '{room}' as {name}...")
        self._send_json({"type": "hello", "room": room, "name": name})
        #self._send_json({"type": "pubkey", "from": name, "pub": self._pub_pem.decode("utf-8")})
        self._broadcast_pubkey()    # send once on connect

        # enable UI
        self.btn_connect.configure(state="disabled")
        self.btn_send.configure(state="normal")
        self.entry.focus_set()

        # start receiver thread
        threading.Thread(target=self._recv_loop, daemon=True).start()

    def _send_json(self, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.sock.sendall(HEADER.pack(len(raw)) + raw)

    def _recv_loop(self):
        while True:
            try:
                data = self.sock.recv(4096)
            except OSError:
                self._safe_log("[!] Disconnected.")
                break
            if not data:
                self._safe_log("[!] Server closed connection.")
                break
            self.recv_buf += data
            # parse frames
            while len(self.recv_buf) >= HEADER.size:
                (length,) = HEADER.unpack_from(self.recv_buf, 0)
                if len(self.recv_buf) < HEADER.size + length:
                    break
                payload = self.recv_buf[HEADER.size:HEADER.size+length]
                self.recv_buf = self.recv_buf[HEADER.size+length:]
                try:
                    msg = json.loads(payload.decode("utf-8"))
                except json.JSONDecodeError:
                    continue
                self._handle_message(msg)

    def _safe_log(self, text: str):
        self.master.after(0, lambda: self.log(text))

    # ---------- Protocol handlers (E2E) ----------
    def _handle_message(self, m: dict):
        t = m.get("type")
        if t == "system":
            return
        if t == "pubkey":
            # peer's RSA public key
            if m.get("from") == self.name_var.get().strip():
                return
            self.peer_name = m.get("from")
            self.peer_pub_pem = m.get("pub").encode("utf-8")
            self._safe_log(f"🔑 Received peer public key from {self.peer_name}")
            self._maybe_initiate_session()
        elif t == "session_key":
            # encrypted AES key for me
            if m.get("to") != self.name_var.get().strip():
                return
            enc = b64d(m["enc"])
            try:
                blob = rsa_decrypt(self._priv_pem, enc)
                data = json.loads(blob.decode("utf-8"))
                self.aes_key = b64d(data["key"])
                self.nonce_counter = 0
                self._safe_log(f"🔐 Session established with {m.get('from')} (AES-256-GCM)")
            except Exception as e:
                self._safe_log(f"[!] Failed to decrypt session key: {e}")
        
        elif t == "ciphertext":
            if not self.aes_key:
                self._safe_log("[!] Received ciphertext before session established.")
                return
            try:
                nonce = b64d(m["nonce"])
                ct = b64d(m["ct"])
                tag = b64d(m["tag"])
                pt = aes_decrypt(self.aes_key, nonce, ct, tag)
                sender = m.get("from", "?")
                self._safe_log(f"{sender}: {pt.decode('utf-8')}")
            except Exception as e:
                self._safe_log(f"[!] Decryption failed: {e}")

    def _maybe_initiate_session(self):
        if self.peer_pub_pem is None or self.aes_key is not None:
            return
        me = self.name_var.get().strip()
        peer = self.peer_name or ""
        # deterministic initiator: lexicographically smaller name
        if me <= peer:
            key = aes_keygen()
            self.aes_key = key
            blob = json.dumps({"key": b64e(key)}).encode("utf-8")
            enc = rsa_encrypt(self.peer_pub_pem, blob)
            self._send_json({
                "type": "session_key",
                "room": self.room_var.get().strip(),
                "from": me,
                "to": peer,
                "enc": b64e(enc),
            })
            self._safe_log("📤 Sent AES session key (RSA-OAEP wrapped)")
            self.nonce_counter = 0

    # ---------- Sending messages ----------
    def _next_nonce(self) -> bytes:
        with self.lock:
            n = self.nonce_counter
            self.nonce_counter += 1
        # 12-byte IV: 4 zero bytes + 8-byte counter (big-endian)
        return (0).to_bytes(4, 'big') + n.to_bytes(8, 'big')

    def send_message(self):
        msg = self.msg_var.get().strip()
        if not msg or not self.sock:
            return
        if self.aes_key is None:
            self.log("[!] Session not established yet.")
            return
        try:
            nonce = self._next_nonce()
            ct, tag = aes_encrypt(self.aes_key, nonce, msg.encode("utf-8"))
            self._send_json({
                "type": "ciphertext",
                "room": self.room_var.get().strip(),
                "from": self.name_var.get().strip(),
                "nonce": b64e(nonce),
                "ct": b64e(ct),
                "tag": b64e(tag),
            })
            self.log(f"You: {msg}")
            self.msg_var.set("")
        except Exception as e:
            self.log(f"[send error] {e}")

    def _broadcast_pubkey(self):
        if self.sock is None:
            return
        self._send_json({"type": "pubkey",
                         "from": self.name_var.get().strip(),
                         "pub": self._pub_pem.decode("utf-8")})
        self.sent_pubkey_once = True        

if __name__ == "__main__":
    root = tk.Tk()
    # native theme if available
    try:
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass
    app = E2EClientGUI(root)
    root.mainloop()
