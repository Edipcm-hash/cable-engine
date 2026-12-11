#!/usr/bin/env python3
"""Local outbound servers for the Cable Engine egress tests.

Listeners on loopback, no external dependency:
  echo        - returns every byte it receives (the payload checker target)
  socks5      - RFC 1928 CONNECT, with optional RFC 1929 username/password
  socks5-auth - same, always asking for the configured credentials
  http        - HTTP CONNECT, plain or with Basic proxy auth
  vless       - the Xray VLESS header, plain TCP or TLS, relaying to the real target

The engine is then pointed at these with `cable.exe --egress-test <uri> --target`.
"""
import argparse
import base64
import select
import socket
import ssl
import struct
import sys
import threading
import uuid as uuidlib


def resolve(host):
    # getaddrinfo("localhost") costs seconds on some Windows boxes; the client still
    # exercises the domain ATYP path, only the test server resolves it locally.
    return "127.0.0.1" if host == "localhost" else host


def relay(a, b):
    sockets = [a, b]
    try:
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 30)
            if errored or not readable:
                return
            for source in readable:
                try:
                    data = source.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                (b if source is a else a).sendall(data)
    except OSError:
        return


def recv_exact(conn, count):
    chunks = []
    remaining = count
    while remaining > 0:
        data = conn.recv(remaining)
        if not data:
            raise ConnectionError("closed")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def echo_loop(conn, cfg):
    while True:
        data = conn.recv(65536)
        if not data:
            return
        conn.sendall(data)


def socks5_loop(conn, cfg):
    version, count = recv_exact(conn, 2)
    if version != 5:
        return
    methods = recv_exact(conn, count)
    need_auth = bool(cfg.socks_user)
    if need_auth:
        if 2 not in methods:
            conn.sendall(b"\x05\xff")
            return
        conn.sendall(b"\x05\x02")
        _, ulen = recv_exact(conn, 2)
        user = recv_exact(conn, ulen).decode()
        plen = recv_exact(conn, 1)[0]
        password = recv_exact(conn, plen).decode()
        ok = user == cfg.socks_user and password == cfg.socks_pass
        conn.sendall(b"\x01\x00" if ok else b"\x01\x01")
        if not ok:
            return
    else:
        conn.sendall(b"\x05\x00")

    _, command, _, atyp = recv_exact(conn, 4)
    if command != 1:
        conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
        return
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(conn, 4))
    elif atyp == 3:
        host = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
    else:
        return
    port = struct.unpack("!H", recv_exact(conn, 2))[0]

    upstream = socket.create_connection((resolve(host), port), timeout=10)
    conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    relay(conn, upstream)
    upstream.close()


def http_loop(conn, cfg):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return
        data += chunk
        if len(data) > 65536:
            return
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    parts = lines[0].split()
    if len(parts) < 2 or parts[0].upper() != "CONNECT":
        conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
        return
    host, _, port = parts[1].rpartition(":")

    if cfg.http_user:
        expected = "Basic " + base64.b64encode(
            (cfg.http_user + ":" + cfg.http_pass).encode()).decode()
        supplied = ""
        for line in lines[1:]:
            if line.lower().startswith("proxy-authorization:"):
                supplied = line.split(":", 1)[1].strip()
        if supplied != expected:
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            return

    upstream = socket.create_connection((resolve(host), int(port)), timeout=10)
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    relay(conn, upstream)
    upstream.close()


def vless_loop(conn, cfg):
    version = recv_exact(conn, 1)[0]
    user = recv_exact(conn, 16)
    addon_length = recv_exact(conn, 1)[0]
    if addon_length:
        recv_exact(conn, addon_length)
    command = recv_exact(conn, 1)[0]
    port = struct.unpack("!H", recv_exact(conn, 2))[0]
    atyp = recv_exact(conn, 1)[0]
    if version != 0 or command != 1:
        return
    if cfg.uuid and uuidlib.UUID(bytes=user) != uuidlib.UUID(cfg.uuid):
        return
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(conn, 4))
    elif atyp == 2:
        host = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
    elif atyp == 3:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
    else:
        return

    upstream = socket.create_connection((resolve(host), port), timeout=10)
    conn.sendall(b"\x00\x00")  # version 0, no addons
    relay(conn, upstream)
    upstream.close()


def handle(conn, handler, cfg):
    try:
        handler(conn, cfg)
    except (OSError, ConnectionError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve(port, handler, cfg, tls_context=None):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)

    def accept_loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            if tls_context is not None:
                try:
                    conn = tls_context.wrap_socket(conn, server_side=True)
                except OSError:
                    conn.close()
                    continue
            threading.Thread(target=handle, args=(conn, handler, cfg), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    print("LISTEN %d" % port, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--echo", type=int, default=9001)
    parser.add_argument("--socks", type=int, default=1080)
    parser.add_argument("--socks-auth", type=int, default=0)
    parser.add_argument("--http", type=int, default=8080)
    parser.add_argument("--http-auth", type=int, default=0)
    parser.add_argument("--vless", type=int, default=8443)
    parser.add_argument("--vless-plain", type=int, default=8444)
    parser.add_argument("--socks-user", default="")
    parser.add_argument("--socks-pass", default="")
    parser.add_argument("--http-user", default="")
    parser.add_argument("--http-pass", default="")
    parser.add_argument("--uuid", default="")
    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")
    args = parser.parse_args()

    anonymous = argparse.Namespace(socks_user="", socks_pass="", http_user="", http_pass="", uuid=args.uuid)
    secured = argparse.Namespace(socks_user=args.socks_user, socks_pass=args.socks_pass,
                                 http_user=args.http_user, http_pass=args.http_pass, uuid=args.uuid)

    serve(args.echo, echo_loop, anonymous)
    serve(args.socks, socks5_loop, anonymous)
    serve(args.http, http_loop, anonymous)
    if args.socks_auth:
        serve(args.socks_auth, socks5_loop, secured)
    if args.http_auth:
        serve(args.http_auth, http_loop, secured)

    context = None
    if args.tls_cert and args.tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.tls_cert, args.tls_key)
    serve(args.vless, vless_loop, anonymous, context)
    serve(args.vless_plain, vless_loop, anonymous)
    print("READY", flush=True)

    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
