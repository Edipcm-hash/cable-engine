using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;

namespace Cable
{
    /// <summary>
    /// Deterministic checks that must pass before anything touches the network:
    /// RFC 7693 (BLAKE2s), RFC 8439 (ChaCha20-Poly1305), RFC 7748 (X25519), WireGuard's
    /// HKDF, and a full Noise handshake between two local instances plus transport AEAD.
    /// </summary>
    internal static class SelfTest
    {
        private static int _passed;
        private static int _failed;
        private static readonly List<string> Failures = new List<string>();

        public static int Run(bool verbose)
        {
            _passed = 0;
            _failed = 0;
            Failures.Clear();

            Console.WriteLine("Cable Engine selftest");
            Blake2sVectors(verbose);
            AeadVectors(verbose);
            CurveVectors(verbose);
            KdfVectors(verbose);
            HandshakeLoopback(verbose);
            WireVectors(verbose);
            Ipv6Vectors(verbose);
            Ipv6UdpLoopback(verbose);
            WarpV6Vectors(verbose);
            new Cable.Tcp.TcpSelfTest().Run(delegate(string name, bool ok, string detail) { Check(name, ok, detail); });
            AeadBench(verbose);

            Console.WriteLine();
            Console.WriteLine("sonuç: {0}/{1} geçti", _passed, _passed + _failed);
            foreach (string failure in Failures) Console.WriteLine("  BAŞARISIZ: " + failure);
            return _failed == 0 ? 0 : 1;
        }

        private static void Check(string name, bool condition, string detail)
        {
            if (condition)
            {
                _passed++;
                if (detail != null) Console.WriteLine("  ok   " + name);
            }
            else
            {
                _failed++;
                Failures.Add(name + (string.IsNullOrEmpty(detail) ? "" : " — " + detail));
                Console.WriteLine("  FAIL " + name + (string.IsNullOrEmpty(detail) ? "" : " — " + detail));
            }
        }

        private static bool EqualHex(byte[] actual, string expected)
        {
            return string.Equals(Hex(actual), expected.Replace(" ", "").ToLowerInvariant(), StringComparison.Ordinal);
        }

        internal static string Hex(byte[] data)
        {
            if (data == null) return "(null)";
            var builder = new StringBuilder(data.Length * 2);
            foreach (byte b in data) builder.Append(b.ToString("x2"));
            return builder.ToString();
        }

        internal static byte[] FromHex(string hex)
        {
            string clean = hex.Replace(" ", "").Replace("\n", "").Trim();
            byte[] result = new byte[clean.Length / 2];
            for (int i = 0; i < result.Length; i++)
                result[i] = Convert.ToByte(clean.Substring(i * 2, 2), 16);
            return result;
        }

        private static byte[] Range(int count)
        {
            byte[] data = new byte[count];
            for (int i = 0; i < count; i++) data[i] = (byte)i;
            return data;
        }

        /// <summary>
        /// The IPv6 block has to be provable without a TUN: parse a captured packet and check
        /// that the refusal we send back is well formed, including its checksum.
        /// </summary>
        private static void Ipv6Vectors(bool verbose)
        {
            byte[] syn = V6Tcp(1234, 443, 0x12345678);
            Cable.Net.IpPacket parsed;
            Check("ipv6: SYN ayrıştırma",
                Cable.Net.Ipv6.TryParse(syn, syn.Length, out parsed) && parsed != null &&
                parsed.SourcePort == 1234 && parsed.DestinationPort == 443 && parsed.Protocol == 6, null);

            byte[] rst = Cable.Net.Ipv6.BuildReject(syn, syn.Length);
            Check("ipv6: TCP RST üretildi", rst != null && rst.Length == 60 && rst[6] == 6, null);
            if (rst != null)
            {
                Check("ipv6: RST portları takas",
                    ((rst[40] << 8) | rst[41]) == 443 && ((rst[42] << 8) | rst[43]) == 1234, null);
                Check("ipv6: RST bayrakları", (rst[53] & 0x04) != 0 && (rst[53] & 0x10) != 0, null);
                Check("ipv6: RST checksum", V6ChecksumValid(rst, 6), null);
            }

            byte[] udp = V6Udp(5353, 53, new byte[] { 0xde, 0xad, 0xbe, 0xef });
            byte[] unreachable = Cable.Net.Ipv6.BuildReject(udp, udp.Length);
            Check("ipv6: ICMPv6 port unreachable",
                unreachable != null && unreachable[6] == 58 && unreachable[40] == 1 && unreachable[41] == 4, null);
            if (unreachable != null) Check("ipv6: ICMPv6 checksum", V6ChecksumValid(unreachable, 58), null);

            byte[] udp6 = Cable.Net.Ipv6.BuildUdp(System.Net.IPAddress.Parse("2001:db8::2"), 53,
                System.Net.IPAddress.Parse("fd00:cab1:e::1"), 5353, new byte[] { 1, 2, 3, 4 });
            Check("ipv6: UDP checksum", V6ChecksumValid(udp6, 17), null);

            Check("ipv6: uzantı başlığı reddedilir",
                Cable.Net.Ipv6.BuildReject(V6WithHopByHop(), 40) == null, null);
        }

        /// <summary>
        /// The v6 datagram path without a v6 line: a real UdpRelay against a real server on
        /// ::1, with the reply captured where the TUN injection would happen.
        /// </summary>
        /// <summary>
        /// WARP's inner v6, without a WARP endpoint: the relay must rewrite the source to the
        /// WARP v6 address, carry the datagram to WireGuard, and map the reply back.
        /// </summary>
        private static void WarpV6Vectors(bool verbose)
        {
            var appV6 = System.Net.IPAddress.Parse("fd00:cab1:e::1");
            var warpV6 = System.Net.IPAddress.Parse("fd00::2");
            var remoteV6 = System.Net.IPAddress.Parse("2001:db8::53");
            var upstream = new List<byte[]>();
            var injected = new List<byte[]>();
            var gate = new object();
            var relay = new Cable.Net.UdpRelay(appV6, null, warpV6, null,
                delegate(byte[] packet) { lock (gate) injected.Add(packet); },
                delegate(byte[] packet, int length) { lock (gate) upstream.Add(packet); }, null);

            try
            {
                byte[] payload = Encoding.ASCII.GetBytes("dns-v6");
                byte[] query = Cable.Net.Ipv6.BuildUdp(appV6, 5000, remoteV6, 5300, payload);
                Cable.Net.IpPacket ip;
                Cable.Net.Ipv6.TryParse(query, query.Length, out ip);
                relay.HandleFromTun(query, query.Length, ip);

                byte[] outbound = null;
                lock (gate) { if (upstream.Count > 0) outbound = upstream[0]; }
                Cable.Net.IpPacket outIp = null;
                bool parsed = outbound != null && Cable.Net.Ipv6.TryParse(outbound, outbound.Length, out outIp);
                Check("warp6: paket WG'ye gitti", parsed && outIp.Destination.Equals(remoteV6), null);
                Check("warp6: kaynak WARP v6", parsed && outIp.Source.Equals(warpV6), null);
                Check("warp6: port eşlemesi", parsed && outIp.DestinationPort == 5300 && outIp.SourcePort >= 40000, null);
                if (parsed)
                {
                    Check("warp6: yük korunuyor",
                        Encoding.ASCII.GetString(outbound, 48, payload.Length) == "dns-v6", null);
                    Check("warp6: UDP checksum", V6ChecksumValid(outbound, 17), null);

                    byte[] reply = Cable.Net.Ipv6.BuildUdp(remoteV6, 5300, warpV6, outIp.SourcePort, payload);
                    Cable.Net.IpPacket replyIp;
                    Cable.Net.Ipv6.TryParse(reply, reply.Length, out replyIp);
                    relay.HandleFromWireGuard(reply, reply.Length, replyIp);

                    byte[] toApp = null;
                    lock (gate) { if (injected.Count > 0) toApp = injected[0]; }
                    Cable.Net.IpPacket appIp = null;
                    bool appParsed = toApp != null && Cable.Net.Ipv6.TryParse(toApp, toApp.Length, out appIp);
                    Check("warp6: yanıt uygulamaya döndü",
                        appParsed && appIp.Destination.Equals(appV6) && appIp.DestinationPort == 5000, null);
                    Check("warp6: yanıt checksum", toApp != null && V6ChecksumValid(toApp, 17), null);
                }
            }
            finally
            {
                relay.Dispose();
            }
        }

        private static void Ipv6UdpLoopback(bool verbose)
        {
            System.Net.Sockets.UdpClient server = null;
            var relay = (Cable.Net.UdpRelay)null;
            try
            {
                server = new System.Net.Sockets.UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Loopback, 0));
                int port = ((System.Net.IPEndPoint)server.Client.LocalEndPoint).Port;
                var echo = new System.Threading.Thread(delegate()
                {
                    try
                    {
                        while (true)
                        {
                            System.Net.IPEndPoint from = null;
                            byte[] data = server.Receive(ref from);
                            server.Send(data, data.Length, from);
                        }
                    }
                    catch { }
                });
                echo.IsBackground = true;
                echo.Start();

                var injects = new List<byte[]>();
                var gate = new object();
                relay = new Cable.Net.UdpRelay(System.Net.IPAddress.Parse("fd00:cab1:e::1"), null, null, null,
                    delegate(byte[] captured) { lock (gate) injects.Add(captured); }, null, null);

                byte[] payload = Encoding.ASCII.GetBytes("v6-dgram");
                byte[] packet = Cable.Net.Ipv6.BuildUdp(System.Net.IPAddress.Parse("fd00:cab1:e::1"), 5000,
                    System.Net.IPAddress.Parse("::1"), port, payload);
                Cable.Net.IpPacket ip;
                Check("ipv6: UDP paketi ayrıştırma", Cable.Net.Ipv6.TryParse(packet, packet.Length, out ip), null);
                relay.HandleFromTun(packet, packet.Length, ip);

                byte[] reply = null;
                for (int i = 0; i < 100 && reply == null; i++)
                {
                    System.Threading.Thread.Sleep(20);
                    lock (gate) { if (injects.Count > 0) reply = injects[0]; }
                }

                Cable.Net.IpPacket replyIp = null;
                bool parsed = reply != null && Cable.Net.Ipv6.TryParse(reply, reply.Length, out replyIp);
                Check("ipv6: UDP yankısı tünelden döndü", parsed && replyIp != null && replyIp.DestinationPort == 5000, null);
                if (parsed)
                {
                    string text = Encoding.ASCII.GetString(reply, 48, reply.Length - 48);
                    Check("ipv6: UDP yükü aynı", text == "v6-dgram", text);
                    Check("ipv6: UDP yanıt checksum", V6ChecksumValid(reply, 17), null);
                }
            }
            finally
            {
                if (relay != null) relay.Dispose();
                if (server != null) { try { server.Close(); } catch { } }
            }
        }

        private static byte[] V6Tcp(int sourcePort, int destinationPort, int sequence)
        {
            var packet = new byte[60];
            packet[0] = 0x60; packet[4] = 0; packet[5] = 20; packet[6] = 6; packet[7] = 64;
            packet[8] = 0x20; packet[9] = 0x01; packet[10] = 0x0d; packet[11] = 0xb8; packet[23] = 0x01;
            packet[24] = 0x20; packet[25] = 0x01; packet[26] = 0x0d; packet[27] = 0xb8; packet[39] = 0x02;
            packet[40] = (byte)(sourcePort >> 8); packet[41] = (byte)sourcePort;
            packet[42] = (byte)(destinationPort >> 8); packet[43] = (byte)destinationPort;
            packet[44] = (byte)(sequence >> 24); packet[45] = (byte)(sequence >> 16);
            packet[46] = (byte)(sequence >> 8); packet[47] = (byte)sequence;
            packet[52] = 0x50; packet[53] = 0x02;
            return packet;
        }

        private static byte[] V6Udp(int sourcePort, int destinationPort, byte[] payload)
        {
            var packet = new byte[48 + payload.Length];
            packet[0] = 0x60; packet[4] = 0; packet[5] = (byte)(8 + payload.Length); packet[6] = 17; packet[7] = 64;
            packet[8] = 0x20; packet[9] = 0x01; packet[10] = 0x0d; packet[11] = 0xb8; packet[23] = 0x01;
            packet[24] = 0x20; packet[25] = 0x01; packet[26] = 0x0d; packet[27] = 0xb8; packet[39] = 0x02;
            packet[40] = (byte)(sourcePort >> 8); packet[41] = (byte)sourcePort;
            packet[42] = (byte)(destinationPort >> 8); packet[43] = (byte)destinationPort;
            packet[44] = (byte)((8 + payload.Length) >> 8); packet[45] = (byte)(8 + payload.Length);
            Buffer.BlockCopy(payload, 0, packet, 48, payload.Length);
            return packet;
        }

        private static byte[] V6WithHopByHop()
        {
            var packet = new byte[40];
            packet[0] = 0x60; packet[6] = 0;   // next header 0 = hop-by-hop
            return packet;
        }

        /// <summary>One's complement sum over pseudo header + upper layer must fold to 0xFFFF.</summary>
        private static bool V6ChecksumValid(byte[] packet, int nextHeader)
        {
            int offset = 40;
            int length = packet.Length - offset;
            long sum = 0;
            for (int i = 0; i < 16; i += 2)
            {
                sum += (packet[8 + i] << 8) | packet[9 + i];
                sum += (packet[24 + i] << 8) | packet[25 + i];
            }
            sum += length;
            sum += nextHeader;
            for (int i = 0; i < length; i += 2)
            {
                int high = packet[offset + i];
                int low = i + 1 < length ? packet[offset + i + 1] : 0;
                sum += (high << 8) | low;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (sum & 0xFFFF) == 0xFFFF;
        }

        private static void Blake2sVectors(bool verbose)
        {
            var sw = Stopwatch.StartNew();
            Check("blake2s(\"abc\")", EqualHex(Wg.Blake2sState.Hash(Encoding.ASCII.GetBytes("abc")),
                "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"), verbose ? "RFC 7693" : null);
            Check("blake2s(\"\")", EqualHex(Wg.Blake2sState.Hash(new byte[0]),
                "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"), null);
            Check("blake2s(0..63)", EqualHex(Wg.Blake2sState.Hash(Range(64)),
                "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e"), null);

            byte[] key = Range(32);
            Check("blake2s keyed 16 (mac1 shape)", EqualHex(
                Wg.Blake2sState.KeyedHash(key, Range(64), 0, 64, 16),
                "f1efa90d2547036841ecd3627fafbc36"), null);
            Check("blake2s keyed 32 (empty input)", EqualHex(
                Wg.Blake2sState.KeyedHash(key, new byte[0], 0, 0, 32),
                "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"), null);

            Check("hmac-blake2s", EqualHex(Wg.Blake2sState.Hmac(key, Range(64)),
                "3b35e945d05ac982850451ac8b6cdfffb98e56f50b95272fab665de081691056"), null);
            Check("hmac-blake2s empty", EqualHex(Wg.Blake2sState.Hmac(key, new byte[0]),
                "e2641d24dfa8dd89e8cb77f1cdc77d8c006e5bebdfc4d6a3a3a6f8d5b7586fb0"), null);

            // Multi-block streaming must equal one-shot.
            var state = new Wg.Blake2sState(32);
            byte[] big = Range(200);
            state.Update(big, 0, 37);
            state.Update(big, 37, 100);
            state.Update(big, 137, 63);
            Check("blake2s streaming 200B", EqualHex(state.Finish(), Hex(Wg.Blake2sState.Hash(big))), null);
            Console.WriteLine("  ({0} ms)", sw.ElapsedMilliseconds);
        }

        private static void AeadVectors(bool verbose)
        {
            // RFC 8439 §2.8.2
            byte[] key = FromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
            byte[] nonce = FromHex("070000004041424344454647");
            byte[] aad = FromHex("50515253c0c1c2c3c4c5c6c7");
            string plaintextText = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
            byte[] plaintext = Encoding.ASCII.GetBytes(plaintextText);

            byte[] sealedPacket = Wg.Aead.Seal(key, nonce, plaintext, 0, plaintext.Length, aad);
            string expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
                              "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
                              "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
                              "3ff4def08e4b7a9de576d26586cec64b6116" +
                              "1ae10b594f09e26a7e902ecbd0600691";
            Check("chacha20-poly1305 seal (RFC 8439)", EqualHex(sealedPacket, expected),
                verbose ? "2.8.2" : null);

            byte[] opened = Wg.Aead.Open(key, nonce, sealedPacket, 0, sealedPacket.Length, aad);
            Check("chacha20-poly1305 open", opened != null && Encoding.ASCII.GetString(opened) == plaintextText, null);

            sealedPacket[20] ^= 0x01;
            byte[] tampered = Wg.Aead.Open(key, nonce, sealedPacket, 0, sealedPacket.Length, aad);
            Check("chacha20-poly1305 tamper rejected", tampered == null, null);

            // Nonce shape used by WireGuard: 4 zero bytes then LE64 counter.
            byte[] counterNonce = Wg.Aead.CounterNonce(0x0102030405060708UL);
            Check("wireguard nonce layout", EqualHex(counterNonce, "000000000807060504030201"), null);
        }

        private static void CurveVectors(bool verbose)
        {
            // RFC 7748 §5.2 first vector
            Check("x25519 scalar mult (RFC 7748)", EqualHex(
                Wg.Curve25519.ScalarMult(
                    FromHex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                    FromHex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")),
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), verbose ? "RFC 7748" : null);

            // RFC 7748 §6.1 Diffie-Hellman
            byte[] alicePrivate = FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            byte[] bobPrivate = FromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
            byte[] alicePublic = Wg.Curve25519.PublicKey(alicePrivate);
            byte[] bobPublic = Wg.Curve25519.PublicKey(bobPrivate);
            Check("x25519 public key", EqualHex(alicePublic,
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), null);
            Check("x25519 shared secret", EqualHex(
                Wg.Curve25519.ScalarMult(alicePrivate, bobPublic),
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"), null);
            Check("x25519 symmetric", EqualHex(
                Wg.Curve25519.ScalarMult(alicePrivate, bobPublic),
                Hex(Wg.Curve25519.ScalarMult(bobPrivate, alicePublic))), null);
        }

        private static void KdfVectors(bool verbose)
        {
            byte[] chaining = new byte[32];
            for (int i = 0; i < 32; i++) chaining[i] = 0xAA;
            byte[] data = new byte[32];
            for (int i = 0; i < 32; i++) data[i] = 0x55;

            byte[] first, second, third;
            Wg.NoiseKdf.Derive3(chaining, data, out first, out second, out third);
            Check("kdf3 t1", EqualHex(first, "73495a622207deaa671dc65fb98c2948530ea05bc244763859843b6c04aa7238"), null);
            Check("kdf3 t2", EqualHex(second, "21d9b34609198700501fefd25380ce6c2f7811fff54aff3130236e52e53b8dbf"), null);
            Check("kdf3 t3", EqualHex(third, "28758fcec602c8438a41fb773bf6685b390757a0eb2fc4d492388ffd743c28d2"), null);

            byte[] emptyFirst, emptySecond;
            Wg.NoiseKdf.Derive2(chaining, Wg.WgConstants.Empty, out emptyFirst, out emptySecond);
            Check("kdf2 empty t1", EqualHex(emptyFirst, "b4a6b30c50a6b51ce06b5a7c77c9df7a9914fb4a3ce87c1bcfccc294fe6e1904"), null);
            Check("kdf2 empty t2", EqualHex(emptySecond, "0a8c4789cdc6abaee887fbcb06f52a930bf3a3719a8fd0feead10de88d451233"), null);
        }

        private static void HandshakeLoopback(bool verbose)
        {
            var watch = Stopwatch.StartNew();
            byte[] alicePrivate = Wg.NoiseHandshake.RandomBytes(32);
            byte[] alicePublic = Wg.Curve25519.PublicKey(alicePrivate);
            byte[] bobPrivate = Wg.NoiseHandshake.RandomBytes(32);
            byte[] bobPublic = Wg.Curve25519.PublicKey(bobPrivate);

            var initiator = new Wg.NoiseHandshake(alicePrivate, alicePublic, bobPublic);
            initiator.LocalIndex = 0x11223344;
            initiator.Reserved = new byte[] { 7, 8, 9 };

            var responder = new Wg.NoiseHandshake(bobPrivate, bobPublic, alicePublic, true);
            responder.LocalIndex = 0x55667788;

            byte[] initiation = initiator.CreateInitiation(true);
            Check("initiation size", initiation != null && initiation.Length == 148, null);
            Check("initiation reserved", initiation[1] == 7 && initiation[2] == 8 && initiation[3] == 9, null);
            bool consumed = responder.ConsumeInitiation(initiation);
            Check("responder consumes initiation", consumed, consumed ? null : responder.LastError);

            byte[] sendKey, receiveKey;
            byte[] response = responder.CreateResponse(out sendKey, out receiveKey);
            Check("response size", response != null && response.Length == 92, null);

            byte[] initiatorSend, initiatorReceive;
            Check("initiator consumes response", initiator.ConsumeResponse(response, out initiatorSend, out initiatorReceive), null);
            Check("session keys agree (a->b)", EqualHex(initiatorSend, Hex(receiveKey)), null);
            Check("session keys agree (b->a)", EqualHex(initiatorReceive, Hex(sendKey)), null);

            byte[] packet = Encoding.ASCII.GetBytes("merhaba cable engine");
            byte[] sealedPacket = Wg.Aead.Seal(initiatorSend, Wg.Aead.CounterNonce(0), packet, 0, packet.Length, null);
            byte[] opened = Wg.Aead.Open(receiveKey, Wg.Aead.CounterNonce(0), sealedPacket, 0, sealedPacket.Length, null);
            Check("transport packet", opened != null && Encoding.ASCII.GetString(opened) == "merhaba cable engine", null);

            byte[] again = Wg.Aead.Seal(initiatorSend, Wg.Aead.CounterNonce(1), packet, 0, packet.Length, null);
            byte[] reopened = Wg.Aead.Open(receiveKey, Wg.Aead.CounterNonce(1), again, 0, again.Length, null);
            Check("transport counter replay", reopened != null, null);

            Console.WriteLine("  (el sıkışma {0} ms)", watch.ElapsedMilliseconds);
        }

        private static void WireVectors(bool verbose)
        {
            // ---- TLS ClientHello: the cut must land inside the SNI ----
            byte[] hello = BuildClientHello("discord.com");
            byte[] first;
            byte[] second;
            bool split = Cable.Net.TlsFrag.TrySplit(hello, hello.Length, out first, out second);
            Check("tls: clienthello iki kayda bölündü", split && first != null && second != null, null);
            if (split)
            {
                Check("tls: kayıt uzunlukları tutarlı",
                    ((first[3] << 8) | first[4]) == first.Length - 5 &&
                    ((second[3] << 8) | second[4]) == second.Length - 5, null);
                Check("tls: bayt kaybı yok", first.Length + second.Length - 10 == hello.Length - 5, null);
                string left = Encoding.ASCII.GetString(first);
                string right = Encoding.ASCII.GetString(second);
                Check("tls: SNI tek kayıtta görünmüyor", !left.Contains("discord.com") && !right.Contains("discord.com"), null);
                Check("tls: düz kayıt bölünmüyor", !Cable.Net.TlsFrag.TrySplit(new byte[] { 0x17, 0x03, 0x03, 0, 5, 1, 2, 3, 4, 5 }, 10, out first, out second), null);
            }

            // ---- DNS wire ----
            byte[] query = Cable.Net.DnsProbe.BuildQuery("discord.com", 0x1234);
            Cable.Dns.DnsQuestion question;
            Check("dns: soru ayrıştırma", Cable.Dns.DnsWire.TryParseQuestion(query, query.Length, out question) &&
                question.Name == "discord.com" && question.Type == 1 && question.Id == 0x1234, null);

            byte[] answer = BuildDnsAnswer("discord.com", "162.159.137.232", 120, 0x1234);
            int ttl;
            var addresses = Cable.Dns.DnsWire.ReadAddresses(answer, answer.Length, out ttl);
            Check("dns: A kaydı okuma", addresses.Count == 1 && addresses[0].ToString() == "162.159.137.232", null);
            Check("dns: TTL okuma", ttl == 120, null);
            Check("dns: ID yeniden yazma", Cable.Dns.DnsWire.ReadId(Cable.Dns.DnsWire.WithId(answer, 0x0077), answer.Length) == 0x0077, null);
        }

        private static byte[] BuildClientHello(string host)
        {
            byte[] name = Encoding.ASCII.GetBytes(host);
            int extData = 5 + name.Length;              // list length(2) + type(1) + name length(2) + name
            int extensions = 4 + extData;               // extension header + data
            int body = 2 + 32 + 1 + 4 + 2 + 2 + extensions;
            byte[] packet = new byte[5 + 4 + body];
            int offset = 0;
            packet[offset++] = 0x16; packet[offset++] = 0x03; packet[offset++] = 0x01;
            int recordLength = 4 + body;
            packet[offset++] = (byte)(recordLength >> 8); packet[offset++] = (byte)recordLength;
            packet[offset++] = 0x01;
            packet[offset++] = (byte)(body >> 16); packet[offset++] = (byte)(body >> 8); packet[offset++] = (byte)body;
            packet[offset++] = 0x03; packet[offset++] = 0x03;      // client version
            for (int i = 0; i < 32; i++) packet[offset++] = (byte)i; // random
            packet[offset++] = 0;                                   // session id length
            packet[offset++] = 0x00; packet[offset++] = 0x02;       // cipher suites length
            packet[offset++] = 0x13; packet[offset++] = 0x01;       // TLS_AES_128_GCM_SHA256
            packet[offset++] = 0x01; packet[offset++] = 0x00;       // compression: null
            packet[offset++] = (byte)(extensions >> 8); packet[offset++] = (byte)extensions;
            packet[offset++] = 0x00; packet[offset++] = 0x00;       // server_name
            packet[offset++] = (byte)(extData >> 8); packet[offset++] = (byte)extData;
            int listLength = 1 + 2 + name.Length;
            packet[offset++] = (byte)(listLength >> 8); packet[offset++] = (byte)listLength;
            packet[offset++] = 0x00;                                 // host_name
            packet[offset++] = (byte)(name.Length >> 8); packet[offset++] = (byte)name.Length;
            Buffer.BlockCopy(name, 0, packet, offset, name.Length);
            return packet;
        }

        private static byte[] BuildDnsAnswer(string host, string address, int ttl, int id)
        {
            byte[] name = EncodeName(host);
            byte[] ip = System.Net.IPAddress.Parse(address).GetAddressBytes();
            byte[] packet = new byte[12 + name.Length + 4 + name.Length + 14];
            int offset = 0;
            packet[offset++] = (byte)(id >> 8); packet[offset++] = (byte)id;
            packet[offset++] = 0x81; packet[offset++] = 0x80;   // response, recursion available
            packet[offset++] = 0; packet[offset++] = 1;         // qdcount
            packet[offset++] = 0; packet[offset++] = 1;         // ancount
            offset += 4;                                        // nscount + arcount
            Buffer.BlockCopy(name, 0, packet, offset, name.Length);
            offset += name.Length;
            packet[offset++] = 0; packet[offset++] = 1;         // type A
            packet[offset++] = 0; packet[offset++] = 1;         // class IN
            Buffer.BlockCopy(name, 0, packet, offset, name.Length);
            offset += name.Length;
            packet[offset++] = 0; packet[offset++] = 1;         // type A
            packet[offset++] = 0; packet[offset++] = 1;         // class IN
            packet[offset++] = (byte)(ttl >> 24); packet[offset++] = (byte)(ttl >> 16);
            packet[offset++] = (byte)(ttl >> 8); packet[offset++] = (byte)ttl;
            packet[offset++] = 0; packet[offset++] = 4;         // rdlength
            Buffer.BlockCopy(ip, 0, packet, offset, 4);
            return packet;
        }

        private static byte[] EncodeName(string host)
        {
            string[] parts = host.Split('.');
            int length = 1;
            foreach (string part in parts) length += 1 + part.Length;
            byte[] encoded = new byte[length];
            int offset = 0;
            foreach (string part in parts)
            {
                encoded[offset++] = (byte)part.Length;
                for (int i = 0; i < part.Length; i++) encoded[offset++] = (byte)part[i];
            }
            return encoded;
        }

        private static void AeadBench(bool verbose)        {
            if (!verbose) return;
            byte[] key = Wg.NoiseHandshake.RandomBytes(32);
            byte[] nonce = new byte[12];
            byte[] data = new byte[1400];
            var watch = Stopwatch.StartNew();
            int iterations = 2000;
            for (int i = 0; i < iterations; i++) Wg.Aead.Seal(key, nonce, data, 0, data.Length, null);
            watch.Stop();
            double megabytes = iterations * (double)data.Length / (1024 * 1024);
            Console.WriteLine("  AEAD: {0:F1} MB/s ({1} paket)", megabytes / watch.Elapsed.TotalSeconds, iterations);
        }
    }
}




