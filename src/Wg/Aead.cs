using System;

namespace Cable.Wg
{
    /// <summary>
    /// ChaCha20-Poly1305 AEAD (RFC 8439). WireGuard's nonce is 4 zero bytes followed by
    /// the 64-bit little-endian counter, so the 12-byte nonce is used as-is.
    /// Managed on purpose: it must work on every Windows 10 build and on ARM64, and the
    /// RFC vectors keep it honest. (CNG also offers this algorithm; profiling can decide
    /// later whether a P/Invoke fast path is worth it.)
    /// </summary>
    internal static class Aead
    {
        public const int KeySize = 32;
        public const int NonceSize = 12;
        public const int TagSize = 16;

        public static byte[] Seal(byte[] key, byte[] nonce, byte[] plaintext, int offset, int count, byte[] aad)
        {
            byte[] output = new byte[count + TagSize];
            byte[] polyKey = new byte[32];
            ChaCha20Xor(key, nonce, 0, null, 0, 32, polyKey, 0);

            ChaCha20Xor(key, nonce, 1, plaintext, offset, count, output, 0);

            uint[] state = new uint[16];
            InitState(key, nonce, state);
            var poly = new Poly1305(polyKey);
            if (aad != null && aad.Length > 0) poly.Update(aad, 0, aad.Length);
            poly.Pad16();
            poly.Update(output, 0, count);
            poly.Pad16();
            byte[] lengths = new byte[16];
            Store64(lengths, 0, (ulong)(aad == null ? 0 : aad.Length));
            Store64(lengths, 8, (ulong)count);
            poly.Update(lengths, 0, 16);
            byte[] tag = poly.Finish();
            Buffer.BlockCopy(tag, 0, output, count, TagSize);
            return output;
        }

        /// <summary>Returns the plaintext, or null when authentication fails.</summary>
        public static byte[] Open(byte[] key, byte[] nonce, byte[] ciphertext, int offset, int count, byte[] aad)
        {
            if (count < TagSize) return null;
            int bodyLen = count - TagSize;
            byte[] polyKey = new byte[32];
            ChaCha20Xor(key, nonce, 0, null, 0, 32, polyKey, 0);

            var poly = new Poly1305(polyKey);
            if (aad != null && aad.Length > 0) poly.Update(aad, 0, aad.Length);
            poly.Pad16();
            poly.Update(ciphertext, offset, bodyLen);
            poly.Pad16();
            byte[] lengths = new byte[16];
            Store64(lengths, 0, (ulong)(aad == null ? 0 : aad.Length));
            Store64(lengths, 8, (ulong)bodyLen);
            poly.Update(lengths, 0, 16);
            byte[] tag = poly.Finish();

            byte[] received = new byte[TagSize];
            Buffer.BlockCopy(ciphertext, offset + bodyLen, received, 0, TagSize);
            if (!ConstantTimeEquals(tag, received)) return null;

            byte[] plaintext = new byte[bodyLen];
            ChaCha20Xor(key, nonce, 1, ciphertext, offset, bodyLen, plaintext, 0);
            return plaintext;
        }

        public static byte[] CounterNonce(ulong counter)
        {
            byte[] nonce = new byte[12];
            for (int i = 0; i < 8; i++) nonce[4 + i] = (byte)(counter >> (8 * i));
            return nonce;
        }

        internal static bool ConstantTimeEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length) return false;
            int diff = 0;
            for (int i = 0; i < left.Length; i++) diff |= left[i] ^ right[i];
            return diff == 0;
        }

        // ------------------------------------------------------------ ChaCha20 --

        /// <summary>XORs input into output; a null input produces raw keystream.</summary>
        internal static void ChaCha20Xor(byte[] key, byte[] nonce, uint initialCounter, byte[] input, int offset, int count, byte[] output, int outputOffset)
        {
            uint[] state = new uint[16];
            uint[] work = new uint[16];
            byte[] stream = new byte[64];
            InitState(key, nonce, state);
            uint counter = initialCounter;
            int index = offset;
            int written = 0;
            int remaining = count;

            while (remaining > 0)
            {
                state[12] = counter++;
                Array.Copy(state, work, 16);
                for (int round = 0; round < 10; round++)
                {
                    QuarterRound(work, 0, 4, 8, 12);
                    QuarterRound(work, 1, 5, 9, 13);
                    QuarterRound(work, 2, 6, 10, 14);
                    QuarterRound(work, 3, 7, 11, 15);
                    QuarterRound(work, 0, 5, 10, 15);
                    QuarterRound(work, 1, 6, 11, 12);
                    QuarterRound(work, 2, 7, 8, 13);
                    QuarterRound(work, 3, 4, 9, 14);
                }
                for (int i = 0; i < 16; i++) Store32(stream, i * 4, unchecked(work[i] + state[i]));
                int take = remaining < 64 ? remaining : 64;
                for (int i = 0; i < take; i++)
                {
                    byte value = stream[i];
                    output[outputOffset + written + i] = input == null ? value : (byte)(input[index + i] ^ value);
                }
                index += take;
                written += take;
                remaining -= take;
            }
        }

        private static void InitState(byte[] key, byte[] nonce, uint[] state)
        {
            state[0] = 0x61707865u; state[1] = 0x3320646Eu; state[2] = 0x79622D32u; state[3] = 0x6B206574u;
            for (int i = 0; i < 8; i++) state[4 + i] = Load32(key, i * 4);
            state[12] = 0;
            for (int i = 0; i < 3; i++) state[13 + i] = Load32(nonce, i * 4);
        }

        private static void QuarterRound(uint[] x, int a, int b, int c, int d)
        {
            x[a] = x[a] + x[b]; x[d] = RotateLeft(x[d] ^ x[a], 16);
            x[c] = x[c] + x[d]; x[b] = RotateLeft(x[b] ^ x[c], 12);
            x[a] = x[a] + x[b]; x[d] = RotateLeft(x[d] ^ x[a], 8);
            x[c] = x[c] + x[d]; x[b] = RotateLeft(x[b] ^ x[c], 7);
        }

        private static uint RotateLeft(uint value, int bits)
        {
            return (value << bits) | (value >> (32 - bits));
        }

        internal static uint Load32(byte[] data, int offset)
        {
            return (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));
        }

        internal static void Store32(byte[] data, int offset, uint value)
        {
            data[offset] = (byte)value;
            data[offset + 1] = (byte)(value >> 8);
            data[offset + 2] = (byte)(value >> 16);
            data[offset + 3] = (byte)(value >> 24);
        }

        internal static void Store64(byte[] data, int offset, ulong value)
        {
            for (int i = 0; i < 8; i++) data[offset + i] = (byte)(value >> (8 * i));
        }

        internal static ulong Load64(byte[] data, int offset)
        {
            ulong value = 0;
            for (int i = 0; i < 8; i++) value |= (ulong)data[offset + i] << (8 * i);
            return value;
        }
    }

    /// <summary>
    /// Poly1305 one-time authenticator, 5x26-bit limbs (poly1305-donna layout).
    /// AEAD usage feeds the aad and the ciphertext as separate segments, so the caller
    /// pads each segment to 16 bytes with <see cref="Pad16"/> before the next one.
    /// </summary>
    internal sealed class Poly1305
    {
        private readonly uint[] _r = new uint[5];
        private readonly uint[] _h = new uint[5];
        private readonly uint[] _pad = new uint[4];
        private readonly byte[] _buffer = new byte[16];
        private int _bufferLen;

        public Poly1305(byte[] key)
        {
            _r[0] = Aead.Load32(key, 0) & 0x3FFFFFFu;
            _r[1] = (Aead.Load32(key, 3) >> 2) & 0x3FFFF03u;
            _r[2] = (Aead.Load32(key, 6) >> 4) & 0x3FFC0FFu;
            _r[3] = (Aead.Load32(key, 9) >> 6) & 0x3F03FFFu;
            _r[4] = (Aead.Load32(key, 12) >> 8) & 0x00FFFFFu;
            for (int i = 0; i < 4; i++) _pad[i] = Aead.Load32(key, 16 + i * 4);
        }

        public void Update(byte[] data, int offset, int count)
        {
            int index = offset;
            int remaining = count;
            if (_bufferLen > 0)
            {
                int take = Math.Min(16 - _bufferLen, remaining);
                Buffer.BlockCopy(data, index, _buffer, _bufferLen, take);
                _bufferLen += take;
                index += take;
                remaining -= take;
                if (_bufferLen == 16)
                {
                    ProcessBlock(_buffer, 0, 1u << 24);
                    _bufferLen = 0;
                }
            }
            while (remaining >= 16)
            {
                ProcessBlock(data, index, 1u << 24);
                index += 16;
                remaining -= 16;
            }
            if (remaining > 0)
            {
                Buffer.BlockCopy(data, index, _buffer, _bufferLen, remaining);
                _bufferLen += remaining;
            }
        }

        /// <summary>Zero-pads the current partial block to 16 bytes and authenticates it.</summary>
        public void Pad16()
        {
            if (_bufferLen == 0) return;
            for (int i = _bufferLen; i < 16; i++) _buffer[i] = 0;
            ProcessBlock(_buffer, 0, 1u << 24);
            _bufferLen = 0;
        }

        private void ProcessBlock(byte[] block, int offset, uint hibit)
        {
            uint r0 = _r[0], r1 = _r[1], r2 = _r[2], r3 = _r[3], r4 = _r[4];
            uint s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
            uint h0 = _h[0], h1 = _h[1], h2 = _h[2], h3 = _h[3], h4 = _h[4];

            h0 += Aead.Load32(block, offset) & 0x3FFFFFFu;
            h1 += (Aead.Load32(block, offset + 3) >> 2) & 0x3FFFFFFu;
            h2 += (Aead.Load32(block, offset + 6) >> 4) & 0x3FFFFFFu;
            h3 += (Aead.Load32(block, offset + 9) >> 6) & 0x3FFFFFFu;
            h4 += (Aead.Load32(block, offset + 12) >> 8) | hibit;

            ulong d0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
            ulong d1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
            ulong d2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
            ulong d3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
            ulong d4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;

            ulong c;
            c = d0 >> 26; h0 = (uint)d0 & 0x3FFFFFFu; d1 += c;
            c = d1 >> 26; h1 = (uint)d1 & 0x3FFFFFFu; d2 += c;
            c = d2 >> 26; h2 = (uint)d2 & 0x3FFFFFFu; d3 += c;
            c = d3 >> 26; h3 = (uint)d3 & 0x3FFFFFFu; d4 += c;
            c = d4 >> 26; h4 = (uint)d4 & 0x3FFFFFFu; h0 += (uint)c * 5;
            c = h0 >> 26; h0 &= 0x3FFFFFFu; h1 += (uint)c;

            _h[0] = h0; _h[1] = h1; _h[2] = h2; _h[3] = h3; _h[4] = h4;
        }

        public byte[] Finish()
        {
            uint h0 = _h[0], h1 = _h[1], h2 = _h[2], h3 = _h[3], h4 = _h[4];
            uint c;

            c = h1 >> 26; h1 &= 0x3FFFFFFu; h2 += c;
            c = h2 >> 26; h2 &= 0x3FFFFFFu; h3 += c;
            c = h3 >> 26; h3 &= 0x3FFFFFFu; h4 += c;
            c = h4 >> 26; h4 &= 0x3FFFFFFu; h0 += c * 5;
            c = h0 >> 26; h0 &= 0x3FFFFFFu; h1 += c;

            uint g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3FFFFFFu;
            uint g1 = h1 + c; c = g1 >> 26; g1 &= 0x3FFFFFFu;
            uint g2 = h2 + c; c = g2 >> 26; g2 &= 0x3FFFFFFu;
            uint g3 = h3 + c; c = g3 >> 26; g3 &= 0x3FFFFFFu;
            uint g4 = h4 + c - (1u << 26);

            uint mask = (g4 >> 31) - 1;
            g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
            mask = ~mask;
            h0 = (h0 & mask) | g0;
            h1 = (h1 & mask) | g1;
            h2 = (h2 & mask) | g2;
            h3 = (h3 & mask) | g3;
            h4 = (h4 & mask) | g4;

            h0 = (h0 | (h1 << 26)) & 0xFFFFFFFFu;
            h1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFFu;
            h2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFFu;
            h3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFFu;

            ulong f = (ulong)h0 + _pad[0]; h0 = (uint)f;
            f = (ulong)h1 + _pad[1] + (f >> 32); h1 = (uint)f;
            f = (ulong)h2 + _pad[2] + (f >> 32); h2 = (uint)f;
            f = (ulong)h3 + _pad[3] + (f >> 32); h3 = (uint)f;

            byte[] tag = new byte[16];
            Aead.Store32(tag, 0, h0);
            Aead.Store32(tag, 4, h1);
            Aead.Store32(tag, 8, h2);
            Aead.Store32(tag, 12, h3);
            return tag;
        }
    }
}
