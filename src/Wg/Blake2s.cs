using System;

namespace Cable.Wg
{
    /// <summary>
    /// BLAKE2s (RFC 7693): 32-bit, 64-byte block, 32-byte digest. Supports keyed mode
    /// (WireGuard MAC1) and truncated output; also provides HMAC-BLAKE2s, which is the
    /// hash WireGuard's KDF uses.
    /// </summary>
    internal sealed class Blake2sState
    {
        private static readonly uint[] Iv = new uint[]
        {
            0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
            0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
        };

        private static readonly byte[] Sigma = new byte[]
        {
             0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
            14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3,
            11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4,
             7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8,
             9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13,
             2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9,
            12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11,
            13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10,
             6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5,
            10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0
        };

        private readonly uint[] _h = new uint[8];
        private readonly byte[] _buffer = new byte[64];
        private readonly byte[] _block = new byte[64];
        private int _bufferLen;
        private ulong _counter;
        private readonly int _outLen;
        private bool _finished;

        public Blake2sState(int outLen) : this(outLen, null) { }

        public Blake2sState(int outLen, byte[] key)
        {
            if (outLen < 1 || outLen > 32) throw new ArgumentOutOfRangeException("outLen");
            int keyLen = key == null ? 0 : key.Length;
            if (keyLen > 32) throw new ArgumentException("BLAKE2s key is at most 32 bytes", "key");
            _outLen = outLen;
            Array.Copy(Iv, _h, 8);
            _h[0] ^= (uint)(0x01010000 ^ (keyLen << 8) ^ outLen);
            if (keyLen > 0)
            {
                // The key is the first block, zero-padded to 64 bytes.
                Array.Copy(key, _buffer, keyLen);
                _bufferLen = 64;
            }
        }

        public void Update(byte[] data) { Update(data, 0, data.Length); }

        public void Update(byte[] data, int offset, int count)
        {
            if (_finished) throw new InvalidOperationException("BLAKE2s already finished");
            if (count <= 0) return;
            int index = offset;
            int remaining = count;
            while (remaining > 0)
            {
                if (_bufferLen == 64)
                {
                    _counter += 64;
                    Compress(_buffer, false);
                    _bufferLen = 0;
                }
                int take = 64 - _bufferLen;
                if (take > remaining) take = remaining;
                Buffer.BlockCopy(data, index, _buffer, _bufferLen, take);
                _bufferLen += take;
                index += take;
                remaining -= take;
            }
        }

        public byte[] Finish()
        {
            if (_finished) throw new InvalidOperationException("BLAKE2s already finished");
            _finished = true;
            for (int i = _bufferLen; i < 64; i++) _buffer[i] = 0;
            _counter += (ulong)_bufferLen;
            Compress(_buffer, true);
            byte[] output = new byte[_outLen];
            for (int i = 0; i < _outLen; i++)
                output[i] = (byte)(_h[i >> 2] >> ((i & 3) * 8));
            return output;
        }

        private uint Load32(byte[] data, int offset)
        {
            return (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));
        }

        private static uint RotateRight(uint value, int bits)
        {
            return (value >> bits) | (value << (32 - bits));
        }

        private void Compress(byte[] block, bool final)
        {
            uint[] m = new uint[16];
            for (int i = 0; i < 16; i++) m[i] = Load32(block, i * 4);

            uint[] v = new uint[16];
            Array.Copy(_h, 0, v, 0, 8);
            Array.Copy(Iv, 0, v, 8, 8);
            v[12] ^= (uint)_counter;
            v[13] ^= (uint)(_counter >> 32);
            if (final) v[14] ^= 0xFFFFFFFFu;

            for (int round = 0; round < 10; round++)
            {
                int s = round * 16;
                G(v, 0, 4, 8, 12, m[Sigma[s + 0]], m[Sigma[s + 1]]);
                G(v, 1, 5, 9, 13, m[Sigma[s + 2]], m[Sigma[s + 3]]);
                G(v, 2, 6, 10, 14, m[Sigma[s + 4]], m[Sigma[s + 5]]);
                G(v, 3, 7, 11, 15, m[Sigma[s + 6]], m[Sigma[s + 7]]);
                G(v, 0, 5, 10, 15, m[Sigma[s + 8]], m[Sigma[s + 9]]);
                G(v, 1, 6, 11, 12, m[Sigma[s + 10]], m[Sigma[s + 11]]);
                G(v, 2, 7, 8, 13, m[Sigma[s + 12]], m[Sigma[s + 13]]);
                G(v, 3, 4, 9, 14, m[Sigma[s + 14]], m[Sigma[s + 15]]);
            }

            for (int i = 0; i < 8; i++) _h[i] ^= v[i] ^ v[i + 8];
            Array.Clear(_block, 0, _block.Length);
        }

        private static void G(uint[] v, int a, int b, int c, int d, uint x, uint y)
        {
            v[a] = v[a] + v[b] + x;
            v[d] = RotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = RotateRight(v[b] ^ v[c], 12);
            v[a] = v[a] + v[b] + y;
            v[d] = RotateRight(v[d] ^ v[a], 8);
            v[c] = v[c] + v[d];
            v[b] = RotateRight(v[b] ^ v[c], 7);
        }

        public static byte[] Hash(byte[] data)
        {
            var state = new Blake2sState(32);
            state.Update(data);
            return state.Finish();
        }

        public static byte[] Hash(byte[] data, int offset, int count)
        {
            var state = new Blake2sState(32);
            state.Update(data, offset, count);
            return state.Finish();
        }

        public static byte[] Hash(byte[] left, byte[] right)
        {
            var state = new Blake2sState(32);
            state.Update(left);
            state.Update(right);
            return state.Finish();
        }

        public static byte[] Hash(byte[] left, byte[] right, byte[] more)
        {
            var state = new Blake2sState(32);
            state.Update(left);
            state.Update(right);
            state.Update(more);
            return state.Finish();
        }

        public static byte[] KeyedHash(byte[] key, byte[] data, int offset, int count, int outLen)
        {
            var state = new Blake2sState(outLen, key);
            state.Update(data, offset, count);
            return state.Finish();
        }

        // ------------------------------------------------------------- HMAC ----
        /// <summary>HMAC-BLAKE2s with a 64-byte block, as used by WireGuard's KDF.</summary>
        public static byte[] Hmac(byte[] key, byte[] data)
        {
            return Hmac(key, data, 0, data.Length);
        }

        public static byte[] Hmac(byte[] key, byte[] data, int offset, int count)
        {
            byte[] keyBlock = new byte[64];
            if (key.Length > 64) keyBlock = Pad(Blake2sState.Hash(key), 64);
            else Buffer.BlockCopy(key, 0, keyBlock, 0, key.Length);

            byte[] inner = new byte[64];
            byte[] outer = new byte[64];
            for (int i = 0; i < 64; i++)
            {
                inner[i] = (byte)(keyBlock[i] ^ 0x36);
                outer[i] = (byte)(keyBlock[i] ^ 0x5C);
            }

            var state = new Blake2sState(32);
            state.Update(inner);
            state.Update(data, offset, count);
            byte[] innerHash = state.Finish();

            var final = new Blake2sState(32);
            final.Update(outer);
            final.Update(innerHash);
            return final.Finish();
        }

        public static byte[] Hmac(byte[] key, byte[] data, int offset, int count, byte[] extra)
        {
            byte[] keyBlock = new byte[64];
            if (key.Length > 64) keyBlock = Pad(Blake2sState.Hash(key), 64);
            else Buffer.BlockCopy(key, 0, keyBlock, 0, key.Length);

            byte[] inner = new byte[64];
            byte[] outer = new byte[64];
            for (int i = 0; i < 64; i++)
            {
                inner[i] = (byte)(keyBlock[i] ^ 0x36);
                outer[i] = (byte)(keyBlock[i] ^ 0x5C);
            }

            var state = new Blake2sState(32);
            state.Update(inner);
            state.Update(data, offset, count);
            if (extra != null) state.Update(extra);
            byte[] innerHash = state.Finish();

            var final = new Blake2sState(32);
            final.Update(outer);
            final.Update(innerHash);
            return final.Finish();
        }

        private static byte[] Pad(byte[] data, int length)
        {
            if (data.Length == length) return data;
            byte[] padded = new byte[length];
            Buffer.BlockCopy(data, 0, padded, 0, Math.Min(data.Length, length));
            return padded;
        }
    }
}
