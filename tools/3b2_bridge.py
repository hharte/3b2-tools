#!/usr/bin/env python3
"""Persistent TCP bridge to SIMH 3b2-700 console on 14321, serving RPC on 14322."""
import json
import socket
import sys
import threading
import time

SIMH_PORT = 14321
RPC_PORT = 14322


class Bridge:
    def __init__(self):
        self.simh = socket.create_connection(("127.0.0.1", SIMH_PORT), timeout=10)
        self.simh.settimeout(0.2)
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.alive = True
        t = threading.Thread(target=self._reader, daemon=True)
        t.start()

    def _reader(self):
        while self.alive:
            try:
                chunk = self.simh.recv(4096)
                if not chunk:
                    self.alive = False
                    break
                out = bytearray()
                i = 0
                while i < len(chunk):
                    if chunk[i] == 0xFF and i + 2 < len(chunk):
                        i += 3
                    else:
                        out.append(chunk[i])
                        i += 1
                with self.lock:
                    self.buf.extend(out)
            except socket.timeout:
                pass
            except OSError:
                self.alive = False
                break

    def send_slow(self, data, delay=0.0005):
        # Send in 16-byte chunks to avoid overflowing DUART RX FIFO while staying fast
        for i in range(0, len(data), 16):
            self.simh.sendall(data[i : i + 16])
            if delay:
                time.sleep(delay * 4)

    def run_cmd(self, command, timeout=60):
        tag = f"{int(time.time()*1000)%1000000}"
        marker = f"__DONE_{tag}__".encode("ascii")
        with self.lock:
            self.buf.clear()
        self.send_slow(f"{command}; echo __DONE''_{tag}__\r".encode("latin-1"))
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                idx = self.buf.find(marker)
                if idx >= 0:
                    raw = bytes(self.buf[:idx]).decode("latin-1", "replace")
                    self.buf.clear()
                    if "\n" in raw:
                        raw = raw.split("\n", 1)[1]
                    return raw.replace("\r", "")
            time.sleep(0.05)
        with self.lock:
            tail = bytes(self.buf[-300:]).decode("latin-1", "replace")
        raise TimeoutError(f"Timeout; tail={tail!r}")

    def put_text(self, text, remote_path):
        text = text.replace("\r\n", "\n")
        marker = b"__PUT_DONE__"
        with self.lock:
            self.buf.clear()
        self.send_slow(f"cat > {remote_path} << '__EOF_PUT__'\r".encode("ascii"))
        time.sleep(0.05)
        for line in text.splitlines():
            self.send_slow((line + "\r").encode("latin-1"), delay=0.0004)
        self.send_slow(b"__EOF_PUT__\recho __PUT''_DONE__\r")
        deadline = time.time() + 120
        while time.time() < deadline:
            with self.lock:
                if marker in self.buf:
                    self.buf.clear()
                    return "OK"
            time.sleep(0.05)
        raise TimeoutError("put_text timeout")


def serve():
    b = Bridge()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", RPC_PORT))
    srv.listen(4)
    print(f"Bridge ready on 127.0.0.1:{RPC_PORT}", flush=True)
    while b.alive:
        conn, _ = srv.accept()
        try:
            raw = b""
            while b"\n" not in raw:
                c = conn.recv(65536)
                if not c:
                    break
                raw += c
            req = json.loads(raw.decode("utf-8"))
            if req["op"] == "cmd":
                res = b.run_cmd(req["cmd"], req.get("timeout", 60))
                conn.sendall(json.dumps({"ok": True, "out": res}).encode("utf-8"))
            elif req["op"] == "put":
                res = b.put_text(req["text"], req["path"])
                conn.sendall(json.dumps({"ok": True, "out": res}).encode("utf-8"))
        except Exception as ex:
            conn.sendall(json.dumps({"ok": False, "err": str(ex)}).encode("utf-8"))
        finally:
            conn.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve()
    else:
        req = {"op": sys.argv[1]}
        if req["op"] == "cmd":
            req["cmd"] = " ".join(sys.argv[2:])
        elif req["op"] == "put":
            req["text"] = open(sys.argv[2], "r", encoding="latin-1", newline="").read()
            req["path"] = sys.argv[3]
        s = socket.create_connection(("127.0.0.1", RPC_PORT), timeout=120)
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        chunks = []
        while True:
            c = s.recv(65536)
            if not c:
                break
            chunks.append(c)
        s.close()
        resp = json.loads(b"".join(chunks).decode("utf-8"))
        if resp["ok"]:
            sys.stdout.write(resp["out"])
        else:
            sys.stderr.write("ERR: " + resp["err"] + "\n")
            sys.exit(1)
