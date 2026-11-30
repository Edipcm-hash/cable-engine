using System;
using System.Security.Cryptography;
using System.Text;

namespace Cable.Wg
{
    internal static class WgConstants
    {
        public static readonly byte[] Construction = Encoding.ASCII.GetBytes("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        public static readonly byte[] Identifier = Encoding.ASCII.GetBytes("WireGuard v1 zx2c4 Jason@zx2c4.com");
        public static readonly byte[] LabelMac1 = Encoding.ASCII.GetBytes("mac1----");
        public static readonly byte[] LabelCookie = Encoding.ASCII.GetBytes("cookie--");
        public static readonly byte[] Empty = new byte[0];
        public static readonly byte[] ZeroNonce = new byte[12];
        public static readonly byte[] ZeroPsk = new byte[32];
    }

    /// <summary>WireGuard's HKDF, exactly as the reference implementation's `kdf()`.</summary>
    internal static class NoiseKdf
    {
        public static byte[] Derive1(byte[] chainingKey, byte[] data)
        {
            byte[] secret = Blake2sState.Hmac(chainingKey, data == null ? WgConstants.Empty : data);
            return Blake2sState.Hmac(secret, new byte[] { 1 });
        }

        public static void Derive2(byte[] chainingKey, byte[] data, out byte[] first, out byte[] second)
        {
            byte[] secret = Blake2sState.Hmac(chainingKey, data == null ? WgConstants.Empty : data);
            first = Blake2sState.Hmac(secret, new byte[] { 1 });
            byte[] input = new byte[33];
            Buffer.BlockCopy(first, 0, input, 0, 32);
            input[32] = 2;
            second = Blake2sState.Hmac(secret, input);
        }

        public static void Derive3(byte[] chainingKey, byte[] data, out byte[] first, out byte[] second, out byte[] third)
        {
            byte[] secret = Blake2sState.Hmac(chainingKey, data == null ? WgConstants.Empty : data);
            first = Blake2sState.Hmac(secret, new byte[] { 1 });
            byte[] input = new byte[33];
            Buffer.BlockCopy(first, 0, input, 0, 32);
            input[32] = 2;
            second = Blake2sState.Hmac(secret, input);
            Buffer.BlockCopy(second, 0, input, 0, 32);
            input[32] = 3;
            third = Blake2sState.Hmac(secret, input);
        }
    }

    /// <summary>
    /// Noise_IKpsk2 handshake for WireGuard. Supports both roles so the transport layer can
    /// be tested on loopback without a network; against Cloudflare WARP we are the initiator.
    /// </summary>
    internal sealed class NoiseHandshake
    {
        private readonly byte[] _localPrivate;
        private readonly byte[] _localPublic;
        private readonly byte[] _remotePublic;
        private readonly bool _isResponder;
        private byte[] _chainingKey;
        private byte[] _hash;
        private byte[] _ephemeralPrivate;
        private byte[] _ephemeralPublic;
        private byte[] _remoteEphemeral;
        private byte[] _remoteStatic;
        private byte[] _precomputedStaticStatic;

        public uint LocalIndex;
        public uint RemoteIndex;
        public byte[] Reserved = new byte[3];
        public bool AwaitingResponse;
        public byte[] TestEphemeralPrivate;
        public byte[] TestTimestamp;
        public byte[] LastChainingKey;
        public byte[] LastHash;
        public byte[] EphemeralPublic { get { return _ephemeralPublic; } }
        public byte[] LatestTimestamp = new byte[12];
        public string LastError = "";

        public NoiseHandshake(byte[] localPrivate, byte[] localPublic, byte[] remotePublic) : this(localPrivate, localPublic, remotePublic, false) { }

        public NoiseHandshake(byte[] localPrivate, byte[] localPublic, byte[] remotePublic, bool isResponder)
        {
            if (localPrivate == null || localPrivate.Length != 32) throw new ArgumentException("local private key", "localPrivate");
            if (localPublic == null || localPublic.Length != 32) throw new ArgumentException("local public key", "localPublic");
            if (remotePublic == null || remotePublic.Length != 32) throw new ArgumentException("remote public key", "remotePublic");
            _localPrivate = localPrivate;
            _localPublic = localPublic;
            _remotePublic = remotePublic;
            _isResponder = isResponder;
            Reset();
        }

        public void Reset()
        {
            _chainingKey = Blake2sState.Hash(WgConstants.Construction);
            _hash = Blake2sState.Hash(_chainingKey, WgConstants.Identifier);
            // The responder mixes its own static public key, the initiator the peer's;
            // both are the responder's static key, which is what the Noise_IK transcript needs.
            _hash = Blake2sState.Hash(_hash, _isResponder ? _localPublic : _remotePublic);
            _ephemeralPrivate = null;
            _ephemeralPublic = null;
            _remoteEphemeral = null;
            _remoteStatic = null;
            AwaitingResponse = false;
            RemoteIndex = 0;
            _precomputedStaticStatic = Curve25519.ScalarMult(_localPrivate, _remotePublic);
        }

        public static byte[] RandomBytes(int count)
        {
            byte[] buffer = new byte[count];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(buffer);
            return buffer;
        }

        // ------------------------------------------------------------ initiator --
        public byte[] CreateInitiation(bool writeReserved)
        {
            if (TestEphemeralPrivate != null)
            {
                _ephemeralPrivate = TestEphemeralPrivate;
                _ephemeralPublic = Curve25519.PublicKey(_ephemeralPrivate);
            }
            else if (_ephemeralPrivate == null)
            {
                _ephemeralPrivate = RandomBytes(32);
                _ephemeralPublic = Curve25519.PublicKey(_ephemeralPrivate);
            }

            byte[] packet = new byte[148];
            packet[0] = 1;
            if (writeReserved)
            {
                packet[1] = Reserved[0];
                packet[2] = Reserved[1];
                packet[3] = Reserved[2];
            }
            Aead.Store32(packet, 4, LocalIndex);
            Buffer.BlockCopy(_ephemeralPublic, 0, packet, 8, 32);

            MixHash(_ephemeralPublic);
            _chainingKey = NoiseKdf.Derive1(_chainingKey, _ephemeralPublic);

            byte[] key;
            MixKeyDh(_ephemeralPrivate, _remotePublic, out key);

            byte[] encryptedStatic = Aead.Seal(key, WgConstants.ZeroNonce, _localPublic, 0, 32, _hash);
            Buffer.BlockCopy(encryptedStatic, 0, packet, 40, 48);
            MixHash(encryptedStatic);

            MixKeyDh(_localPrivate, _remotePublic, out key);
            byte[] encryptedTimestamp = Aead.Seal(key, WgConstants.ZeroNonce, Tai64n(), 0, 12, _hash);
            Buffer.BlockCopy(encryptedTimestamp, 0, packet, 88, 28);
            MixHash(encryptedTimestamp);

            byte[] mac1 = Mac1(_remotePublic, packet, 116);
            Buffer.BlockCopy(mac1, 0, packet, 116, 16);
            AwaitingResponse = true;
            LastChainingKey = _chainingKey;
            LastHash = _hash;
            return packet;
        }

        public bool ConsumeResponse(byte[] packet, out byte[] sendKey, out byte[] receiveKey)
        {
            sendKey = null;
            receiveKey = null;
            if (packet == null || packet.Length != 92 || packet[0] != 2) return false;
            uint sender = Aead.Load32(packet, 4);
            uint receiver = Aead.Load32(packet, 8);
            if (receiver != LocalIndex) return false;
            if (!Mac1Equals(_localPublic, packet, 60)) return false;

            byte[] ephemeral = new byte[32];
            Buffer.BlockCopy(packet, 12, ephemeral, 0, 32);
            byte[] encryptedNothing = new byte[16];
            Buffer.BlockCopy(packet, 44, encryptedNothing, 0, 16);

            MixHash(ephemeral);
            _chainingKey = NoiseKdf.Derive1(_chainingKey, ephemeral);

            byte[] key;
            MixKeyDh(_ephemeralPrivate, ephemeral, out key);
            MixKeyDh(_localPrivate, ephemeral, out key);

            byte[] chaining, tau, pskKey;
            NoiseKdf.Derive3(_chainingKey, WgConstants.ZeroPsk, out chaining, out tau, out pskKey);
            _chainingKey = chaining;
            MixHash(tau);

            byte[] empty = Aead.Open(pskKey, WgConstants.ZeroNonce, encryptedNothing, 0, 16, _hash);
            if (empty == null || empty.Length != 0) return false;
            MixHash(encryptedNothing);

            byte[] first, second;
            NoiseKdf.Derive2(_chainingKey, WgConstants.Empty, out first, out second);
            sendKey = first;
            receiveKey = second;
            RemoteIndex = sender;
            AwaitingResponse = false;
            return true;
        }

        // ------------------------------------------------------------ responder --
        public bool ConsumeInitiation(byte[] packet)
        {
            LastError = "";
            if (packet == null || packet.Length != 148 || packet[0] != 1) { LastError = "uzunluk/tip"; return false; }
            if (!Mac1Equals(_localPublic, packet, 116)) { LastError = "mac1"; return false; }
            RemoteIndex = Aead.Load32(packet, 4);

            byte[] ephemeral = new byte[32];
            Buffer.BlockCopy(packet, 8, ephemeral, 0, 32);
            byte[] encryptedStatic = new byte[48];
            Buffer.BlockCopy(packet, 40, encryptedStatic, 0, 48);
            byte[] encryptedTimestamp = new byte[28];
            Buffer.BlockCopy(packet, 88, encryptedTimestamp, 0, 28);

            MixHash(ephemeral);
            _chainingKey = NoiseKdf.Derive1(_chainingKey, ephemeral);

            byte[] key;
            MixKeyDh(_localPrivate, ephemeral, out key);

            byte[] staticPlain = Aead.Open(key, WgConstants.ZeroNonce, encryptedStatic, 0, 48, _hash);
            if (staticPlain == null) { LastError = "static sifre cozulemedi"; return false; }
            MixHash(encryptedStatic);
            _remoteStatic = staticPlain;
            if (!Aead.ConstantTimeEquals(_remoteStatic, _remotePublic)) { LastError = "static eslesmedi"; return false; }

            MixKeyDh(_localPrivate, _remotePublic, out key);
            byte[] timestamp = Aead.Open(key, WgConstants.ZeroNonce, encryptedTimestamp, 0, 28, _hash);
            if (timestamp == null || timestamp.Length != 12) { LastError = "timestamp sifre cozulemedi"; return false; }
            MixHash(encryptedTimestamp);
            if (Compare(timestamp, LatestTimestamp) <= 0) { LastError = "timestamp eski"; return false; }

            _remoteEphemeral = ephemeral;
            LatestTimestamp = timestamp;
            return true;
        }

        public byte[] CreateResponse(out byte[] sendKey, out byte[] receiveKey)
        {
            _ephemeralPrivate = RandomBytes(32);
            _ephemeralPublic = Curve25519.PublicKey(_ephemeralPrivate);

            byte[] packet = new byte[92];
            packet[0] = 2;
            Aead.Store32(packet, 4, LocalIndex);
            Aead.Store32(packet, 8, RemoteIndex);
            Buffer.BlockCopy(_ephemeralPublic, 0, packet, 12, 32);

            MixHash(_ephemeralPublic);
            _chainingKey = NoiseKdf.Derive1(_chainingKey, _ephemeralPublic);

            byte[] ignored;
            MixKeyDh(_ephemeralPrivate, _remoteEphemeral, out ignored);
            MixKeyDh(_ephemeralPrivate, _remoteStatic, out ignored);

            byte[] chaining, tau, pskKey;
            NoiseKdf.Derive3(_chainingKey, WgConstants.ZeroPsk, out chaining, out tau, out pskKey);
            _chainingKey = chaining;
            MixHash(tau);

            byte[] encryptedNothing = Aead.Seal(pskKey, WgConstants.ZeroNonce, WgConstants.Empty, 0, 0, _hash);
            Buffer.BlockCopy(encryptedNothing, 0, packet, 44, 16);
            MixHash(encryptedNothing);

            byte[] mic = Mac1(_remoteStatic, packet, 60);
            Buffer.BlockCopy(mic, 0, packet, 60, 16);

            byte[] first, second;
            NoiseKdf.Derive2(_chainingKey, WgConstants.Empty, out first, out second);
            receiveKey = first;
            sendKey = second;
            return packet;
        }

        // -------------------------------------------------------------- helpers --
        private void MixHash(byte[] data)
        {
            _hash = Blake2sState.Hash(_hash, data);
        }

        private void MixKeyDh(byte[] privateKey, byte[] publicKey, out byte[] key)
        {
            byte[] dh = Curve25519.ScalarMult(privateKey, publicKey);
            byte[] chaining;
            NoiseKdf.Derive2(_chainingKey, dh, out chaining, out key);
            _chainingKey = chaining;
        }

        private static byte[] Mac1(byte[] receiverPublic, byte[] packet, int length)
        {
            byte[] key = Blake2sState.Hash(WgConstants.LabelMac1, receiverPublic);
            return Blake2sState.KeyedHash(key, packet, 0, length, 16);
        }

        private static bool Mac1Equals(byte[] receiverPublic, byte[] packet, int macOffset)
        {
            byte[] expected = Mac1(receiverPublic, packet, macOffset);
            byte[] actual = new byte[16];
            Buffer.BlockCopy(packet, macOffset, actual, 0, 16);
            return Aead.ConstantTimeEquals(expected, actual);
        }

        private static int Compare(byte[] left, byte[] right)
        {
            for (int i = 0; i < 12; i++)
            {
                if (left[i] < right[i]) return -1;
                if (left[i] > right[i]) return 1;
            }
            return 0;
        }

        private byte[] Tai64n()
        {
            if (TestTimestamp != null) return TestTimestamp;
            byte[] output = new byte[12];
            long ticks = DateTime.UtcNow.Ticks;
            long unixSeconds = (ticks - 621355968000000000L) / 10000000L;
            long nanos = (ticks % 10000000L) * 100L;
            ulong seconds = 0x400000000000000aUL + (ulong)unixSeconds;
            for (int i = 0; i < 8; i++) output[i] = (byte)(seconds >> (8 * (7 - i)));
            for (int i = 0; i < 4; i++) output[8 + i] = (byte)(nanos >> (8 * (3 - i)));
            return output;
        }
    }
}


