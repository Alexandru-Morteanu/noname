#!/usr/bin/env python3
"""Fake "vulnerable" services for the netcheck hotspot lab.

Each one only sends the banner nmap uses to recognise it, answers every command
with "login incorrect" and hangs up. No login, no shell, no files, no data:
"simulate, do not expose".

  python3 fake_services.py                 # telnet :2323, ftp :2121, ssh :2222
  python3 fake_services.py ssh             # only the fake SSH (the "after" state)
Stop with Ctrl+C.
"""

import argparse
import socket
import socketserver
import threading

SERVICES = {
    # name: (port, banner sent on connect, reply to anything the client sends)
    "telnet": (2323, b"\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x01\xff\xfb\x03", b"\r\nLogin incorrect\r\n"),
    "ftp": (2121, b"220 (vsFTPd 2.3.4)\r\n", b"530 Login incorrect.\r\n"),
    "ssh": (2222, b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n", b""),
}


def handler_for(banner: bytes, reply: bytes):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(10)
            try:
                sock.sendall(banner)
                for _ in range(5):  # answer a few probes, then hang up
                    if not sock.recv(1024):
                        break
                    if reply:
                        sock.sendall(reply)
            except (socket.timeout, OSError):
                pass
    return Handler


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("services", nargs="*", help="which services to start: telnet, ftp, ssh (default: all)")
    ap.add_argument("--host", default="0.0.0.0", help="address to listen on (default: all)")
    args = ap.parse_args()
    names = args.services or list(SERVICES)
    unknown = [n for n in names if n not in SERVICES]
    if unknown:
        ap.error(f"unknown service(s): {', '.join(unknown)} - choose from {', '.join(SERVICES)}")

    servers = []
    for name in names:
        port, banner, reply = SERVICES[name]
        srv = Server((args.host, port), handler_for(banner, reply))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print(f"fake {name:<6} listening on port {port}")
    print("Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for srv in servers:
            srv.shutdown()
        print("stopped.")


if __name__ == "__main__":
    main()
