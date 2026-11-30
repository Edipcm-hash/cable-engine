#!/usr/bin/env python3
"""Independent WireGuard initiation reference, used to cross-check the C# engine.

Written from the WireGuard protocol description with only hashlib/hmac plus pure-Python
X25519 and ChaCha20-Poly1305 (RFC 7748 / RFC 8439). It exists so a coding slip in the C#
transcript cannot hide: `cable.exe --init-vector ...` must produce the same 148 bytes.

Usage:
    python reference_wg.py <clientPrivHex> <serverPubHex> <ephemeralPrivHex> <timestampHex> <reserved a,b,c>
"""
import hashlib
import hmac
import sys

P = 2 ** 255 - 19
A24 = 121665
MASK = (1 << 256) - 1


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(scalar, point):
    k = int.from_bytes(clamp(scalar), "little")
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_key(private):
    return x25519(private, (9).to_bytes(32, "little"))


# ----------------------------------------------------------------- BLAKE2s ----
def blake2s(data, key=None, size=32):
    if key is None:
        return hashlib.blake2s(data, digest_size=size).digest()
    return hashlib.blake2s(data, key=key, digest_size=size).digest()


def mac(key, data, size=32):
    return hmac.new(key, data, hashlib.blake2s).digest() if size == 32 else None


def hm(key, data, size=32):
    full = hmac.new(key, data, hashlib.blake2s).digest()
    return full[:size]


def kdf(chaining_key, data, count):
    secret = hm(chaining_key, data)
    out = [hm(secret, b"\x01")]
    if count > 1:
        out.append(hm(secret, out[0] + b"\x02"))
    if count > 2:
        out.append(hm(secret, out[1] + b"\x03"))
    return out


# -------------------------------------------------------- ChaCha20-Poly1305 ---
def chacha20_block(key, counter, nonce):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    state.append(counter)
    state += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    work = state[:]

    def qr(a, b, c, d):
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = ((work[d] ^ work[a]) << 16 | (work[d] ^ work[a]) >> 16) & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = ((work[b] ^ work[c]) << 12 | (work[b] ^ work[c]) >> 20) & 0xFFFFFFFF
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] = ((work[d] ^ work[a]) << 8 | (work[d] ^ work[a]) >> 24) & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] = ((work[b] ^ work[c]) << 7 | (work[b] ^ work[c]) >> 25) & 0xFFFFFFFF

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return b"".join(((work[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, "little") for i in range(16))


def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        out.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = (acc + n) * r % (2 ** 130 - 5)
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_seal(key, nonce, plaintext, aad):
    poly_key = chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad
    if len(aad) % 16:
        mac_data += b"\x00" * (16 - len(aad) % 16)
    mac_data += ciphertext
    if len(ciphertext) % 16:
        mac_data += b"\x00" * (16 - len(ciphertext) % 16)
    mac_data += len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little")
    return ciphertext + poly1305(poly_key, mac_data)


# ------------------------------------------------------------------ Noise ----
CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"
ZERO_NONCE = b"\x00" * 12


def handshake_init(server_public):
    ck = blake2s(CONSTRUCTION)
    h = blake2s(ck + IDENTIFIER)
    h = blake2s(h + server_public)
    return ck, h


def initiation(client_private, server_public, ephemeral_private, timestamp, reserved):
    ck, h = handshake_init(server_public)
    client_public = public_key(client_private)
    ephemeral_public = public_key(ephemeral_private)

    h = blake2s(h + ephemeral_public)
    ck = kdf(ck, ephemeral_public, 1)[0]

    ck, key = kdf(ck, x25519(ephemeral_private, server_public), 2)
    encrypted_static = aead_seal(key, ZERO_NONCE, client_public, h)
    h = blake2s(h + encrypted_static)

    ck, key = kdf(ck, x25519(client_private, server_public), 2)
    encrypted_timestamp = aead_seal(key, ZERO_NONCE, timestamp, h)
    h = blake2s(h + encrypted_timestamp)

    packet = bytearray()
    packet += bytes([1, reserved[0], reserved[1], reserved[2]])
    packet += (0x12345678).to_bytes(4, "little")
    packet += ephemeral_public
    packet += encrypted_static
    packet += encrypted_timestamp
    mac1_key = blake2s(LABEL_MAC1 + server_public)
    packet += blake2s(bytes(packet), key=mac1_key, size=16)
    packet += b"\x00" * 16
    return bytes(packet), ck, h


def main():
    if len(sys.argv) != 6:
        print(__doc__)
        return 2
    client_private = bytes.fromhex(sys.argv[1])
    server_public = bytes.fromhex(sys.argv[2])
    ephemeral_private = bytes.fromhex(sys.argv[3])
    timestamp = bytes.fromhex(sys.argv[4])
    reserved = [int(part) for part in sys.argv[5].split(",")]
    packet, ck, h = initiation(client_private, server_public, ephemeral_private, timestamp, reserved)
    print("clientPublic", public_key(client_private).hex())
    print("ephemeralPublic", public_key(ephemeral_private).hex())
    print("packet", packet.hex())
    print("ck", ck.hex())
    print("hash", h.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())


