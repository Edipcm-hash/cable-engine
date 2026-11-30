#!/usr/bin/env python3
"""A tiny independent WireGuard responder for interoperability tests.

It speaks Noise_IKpsk2 (responder side) using pure-Python X25519 + ChaCha20-Poly1305 from
reference_wg.py, answers a handshake, then echoes any transport packet back on the same
session. `cable.exe --wgtest 127.0.0.1:<port> <pubkey> --echo` must succeed against it.

Usage: python wg_responder.py [--port 51821]
"""
import base64
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference_wg as ref  # noqa: E402


def aead_open(key, nonce, data, aad):
    ciphertext, tag = data[:-16], data[-16:]
    poly_key = ref.chacha20_block(key, 0, nonce)[:32]
    mac_data = aad
    if len(aad) % 16:
        mac_data += b"\x00" * (16 - len(aad) % 16)
    mac_data += ciphertext
    if len(ciphertext) % 16:
        mac_data += b"\x00" * (16 - len(ciphertext) % 16)
    mac_data += len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little")
    if ref.poly1305(poly_key, mac_data) != tag:
        return None
    return ref.chacha20_xor(key, 1, nonce, ciphertext)


def respond(server_private, initiation):
    server_public = ref.public_key(server_private)
    ck = ref.blake2s(ref.CONSTRUCTION)
    h = ref.blake2s(ck + ref.IDENTIFIER)
    h = ref.blake2s(h + server_public)

    client_index = int.from_bytes(initiation[4:8], "little")
    ephemeral = initiation[8:40]
    encrypted_static = initiation[40:88]
    encrypted_timestamp = initiation[88:116]

    h = ref.blake2s(h + ephemeral)
    ck = ref.kdf(ck, ephemeral, 1)[0]

    ck, key = ref.kdf(ck, ref.x25519(server_private, ephemeral), 2)
    client_public = aead_open(key, ref.ZERO_NONCE, encrypted_static, h)
    if client_public is None:
        raise ValueError("static cozulemedi")
    h = ref.blake2s(h + encrypted_static)

    ck, key = ref.kdf(ck, ref.x25519(server_private, client_public), 2)
    timestamp = aead_open(key, ref.ZERO_NONCE, encrypted_timestamp, h)
    if timestamp is None:
        raise ValueError("timestamp cozulemedi")
    h = ref.blake2s(h + encrypted_timestamp)

    server_index = int.from_bytes(os.urandom(4), "little") or 7
    ephemeral_private = os.urandom(32)
    ephemeral_public = ref.public_key(ephemeral_private)

    response = bytearray([2, 0, 0, 0])
    response += server_index.to_bytes(4, "little")
    response += client_index.to_bytes(4, "little")
    response += ephemeral_public
    response += b"\x00" * 16  # placeholder for encrypted_nothing

    h = ref.blake2s(h + ephemeral_public)
    ck = ref.kdf(ck, ephemeral_public, 1)[0]
    ck, _ = ref.kdf(ck, ref.x25519(ephemeral_private, ephemeral), 2)
    ck, _ = ref.kdf(ck, ref.x25519(ephemeral_private, client_public), 2)
    ck, tau, key = ref.kdf(ck, b"\x00" * 32, 3)
    h = ref.blake2s(h + tau)
    encrypted_nothing = ref.aead_seal(key, ref.ZERO_NONCE, b"", h)
    response[44:60] = encrypted_nothing
    h = ref.blake2s(h + encrypted_nothing)

    mac1_key = ref.blake2s(ref.LABEL_MAC1 + client_public)
    response += ref.blake2s(bytes(response), key=mac1_key, size=16)
    response += b"\x00" * 16

    receive_key, send_key = ref.kdf(ck, b"", 2)
    return bytes(response), receive_key, send_key, client_index, server_index, timestamp, client_public


def main():
    port = 51821
    if "--port" in sys.argv:
        port = int(sys.argv[sys.argv.index("--port") + 1])
    server_private = os.urandom(32)
    server_public = ref.public_key(server_private)
    print("public %s" % base64.b64encode(server_public).decode(), flush=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(30)
    print("listening 127.0.0.1:%d" % port, flush=True)

    receive_key = send_key = None
    server_index = 0
    client_index = 0
    send_counter = 0
    try:
        while True:
            data, peer = sock.recvfrom(65535)
            if not data:
                continue
            message_type = data[0]
            if message_type == 1:
                response, receive_key, send_key, client_index, server_index, timestamp, client_public = respond(
                    server_private, data)
                sock.sendto(response, peer)
                print("handshake ok · istemci %s · ts %s" % (
                    base64.b64encode(client_public).decode(), timestamp.hex()), flush=True)
                send_counter = 0
            elif message_type == 4:
                if receive_key is None:
                    continue
                key_index = int.from_bytes(data[4:8], "little")
                counter = int.from_bytes(data[8:16], "little")
                encrypted = data[16:]
                plaintext = aead_open(receive_key, counter.to_bytes(8, "little").rjust(12, b"\x00"), encrypted, b"")
                if plaintext is None:
                    print("transport cozulemedi (sayaç %d)" % counter, flush=True)
                    continue
                print("veri alindi · %d bayt · sayaç %d" % (len(plaintext), counter), flush=True)
                if key_index != server_index:
                    print("indeks uyusmuyor: %d != %d" % (key_index, server_index), flush=True)
                if plaintext:
                    nonce = send_counter.to_bytes(8, "little").rjust(12, b"\x00")
                    sealed = ref.aead_seal(send_key, nonce, plaintext, b"")
                    header = bytearray([4, 0, 0, 0]) + client_index.to_bytes(4, "little") + send_counter.to_bytes(8, "little")
                    sock.sendto(bytes(header) + sealed, peer)
                    send_counter += 1
    except socket.timeout:
        print("zaman asimi", flush=True)
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
