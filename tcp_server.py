#!/usr/bin/env python3
import argparse, os, socket, ssl, threading, time
from datetime import datetime
from typing import Optional

OEM7_SYNC = b"\xAA\x44\x12"  # quick signature for visibility

def _hex_preview(b: bytes, n: int = 48) -> str:
    s = b[:n].hex(" ")
    return s + (" …" if len(b) > n else "")

def _safe_ascii(b: bytes) -> str:
    try:
        return b.decode("ascii", "ignore")
    except Exception:
        return ""

class ClientHandler(threading.Thread):
    def __init__(self, conn: socket.socket, addr, args, out_dir: Optional[str] = None):
        super().__init__(daemon=True)
        self.conn = conn
        self.addr = addr
        self.args = args
        self.out_dir = out_dir
        self._stop = threading.Event()
        self._buf_line = bytearray()
        self.bytes_total = 0
        self.oem7_hits = 0
        self.start_ts = time.time()
        self._file = None
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            fname = f"capture_{addr[0]}_{addr[1]}_{int(self.start_ts)}.bin"
            self._file = open(os.path.join(out_dir, fname), "ab", buffering=0)

    def run(self):
        host, port = self.addr
        if self.args.debug:
            print(f"[srv] client {host}:{port} connected", flush=True)
        try:
            self.conn.settimeout(1.0)
            last_stats = time.time()
            while not self._stop.is_set():
                try:
                    chunk = self.conn.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                self.bytes_total += len(chunk)
                self.oem7_hits += chunk.count(OEM7_SYNC)

                if self._file:
                    try:
                        self._file.write(chunk)
                    except Exception:
                        pass

                # optional echo back to sender
                if self.args.echo:
                    try:
                        self.conn.sendall(chunk)
                    except Exception:
                        pass

                # NMEA line sniff (non-intrusive)
                self._buf_line.extend(chunk)
                while True:
                    i = self._buf_line.find(b"\n")
                    if i < 0:
                        break
                    line = bytes(self._buf_line[:i+1])
                    del self._buf_line[:i+1]
                    s = _safe_ascii(line).strip()
                    if s.startswith("$"):
                        print(f"[nmea] {s}", flush=True)

                # debug hexdump on raw chunks
                if self.args.debug:
                    ts = datetime.utcnow().strftime("%H:%M:%S.%f")[:-3]
                    print(f"[{ts}] [raw {host}:{port}] +{len(chunk)}B  { _hex_preview(chunk) }",
                          flush=True)

                # periodic stats
                if self.args.debug and (time.time() - last_stats) > 5.0:
                    print(f"[srv] stats {host}:{port}: bytes={self.bytes_total} "
                          f"oem7_sync={self.oem7_hits}", flush=True)
                    last_stats = time.time()
        finally:
            try:
                self.conn.close()
            except Exception:
                pass
            if self._file:
                try:
                    self._file.close()
                except Exception:
                    pass
            if self.args.debug:
                dur = time.time() - self.start_ts
                print(f"[srv] client {host}:{port} closed  "
                      f"bytes={self.bytes_total}  oem7_sync={self.oem7_hits}  "
                      f"dur={dur:.1f}s", flush=True)

def serve(args):
    # base socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.listen(args.backlog)
    print(f"TCP server listening on {args.host}:{args.port}"
          f"{' (TLS)' if args.tls else ''}  "
          f"{'(echo)' if args.echo else ''}")
    if args.save:
        print(f"saving raw bytes under: {args.save}")

    # TLS wrap if requested
    if args.tls:
        if not args.cert or not args.key:
            raise SystemExit("TLS requires --cert and --key")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
        # optionally be strict about ciphers/versions here if needed
        def wrap(conn):  # small indirection so accept loop is clean
            return ctx.wrap_socket(conn, server_side=True)
    else:
        def wrap(conn):
            return conn

    clients = []
    try:
        while True:
            conn, addr = sock.accept()
            try:
                conn = wrap(conn)
            except ssl.SSLError as e:
                print(f"[srv] TLS handshake failed from {addr}: {e}", flush=True)
                try: conn.close()
                except Exception: pass
                continue
            h = ClientHandler(conn, addr, args, out_dir=args.save)
            h.start()
            clients.append(h)
    except KeyboardInterrupt:
        print("\nshutting down…")
    finally:
        try:
            sock.close()
        except Exception:
            pass
        for h in clients:
            h._stop.set()
        for h in clients:
            h.join(timeout=1.0)

def main():
    ap = argparse.ArgumentParser(description="Tiny TCP sink to accept OEM7/NMEA data")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=3001)
    ap.add_argument("--backlog", type=int, default=64)
    ap.add_argument("--echo", action="store_true", help="echo back whatever is received")
    ap.add_argument("--save", default="", help="directory to save raw captures (one file per connection)")
    ap.add_argument("--tls", action="store_true", help="enable TLS server mode")
    ap.add_argument("--cert", default="", help="server certificate (PEM) for TLS")
    ap.add_argument("--key", default="", help="server private key (PEM) for TLS")
    ap.add_argument("--debug", action="store_true", help="verbose logs & hexdumps")
    args = ap.parse_args()
    serve(args)

if __name__ == "__main__":
    main()

