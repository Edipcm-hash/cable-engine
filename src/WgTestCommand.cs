using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using Cable.Net;
using Cable.Wg;

namespace Cable
{
    /// <summary>
    /// Handshake test against any WireGuard peer: proves the Noise implementation against a
    /// foreign stack (for example the public demo server), independent of WARP availability.
    /// </summary>
    internal static class WgTestCommand
    {
        public static int Run(string[] args)
        {
            if (args.Length < 3)
            {
                Console.Error.WriteLine("kullanım: cable.exe --wgtest <host:port> <peerPublicKeyBase64> [--reserved r,g,b] [--private keyBase64] [--seconds N]");
                return 2;
            }

            string target = args[1];
            string peerKeyText = args[2];
            byte[] reserved = new byte[3];
            byte[] privateKey = null;
            int seconds = 5;
            bool echo = false;

            for (int i = 3; i < args.Length; i++)
            {
                if (args[i] == "--reserved" && i + 1 < args.Length)
                {
                    string[] parts = args[++i].Split(',');
                    for (int j = 0; j < 3 && j < parts.Length; j++)
                        reserved[j] = (byte)int.Parse(parts[j], CultureInfo.InvariantCulture);
                }
                else if (args[i] == "--private" && i + 1 < args.Length)
                {
                    privateKey = Convert.FromBase64String(args[++i]);
                }
                else if (args[i] == "--seconds" && i + 1 < args.Length)
                {
                    int.TryParse(args[++i], out seconds);
                }
                else if (args[i] == "--echo")
                {
                    echo = true;
                }
            }

            IPEndPoint endpoint;
            if (!TryParseEndpoint(target, out endpoint))
            {
                Console.Error.WriteLine("uç çözümlenemedi: " + target);
                return 2;
            }
            byte[] peerKey;
            try { peerKey = Convert.FromBase64String(peerKeyText); }
            catch { Console.Error.WriteLine("peer anahtarı base64 değil"); return 2; }
            if (peerKey.Length != 32) { Console.Error.WriteLine("peer anahtarı 32 bayt olmalı"); return 2; }
            if (privateKey == null) privateKey = NoiseHandshake.RandomBytes(32);
            if (privateKey.Length != 32) { Console.Error.WriteLine("özel anahtar 32 bayt olmalı"); return 2; }

            PhysicalInterface physical = Interfaces.Find();
            Console.WriteLine("Cable Engine --wgtest");
            Console.WriteLine("  uç        : " + endpoint);
            Console.WriteLine("  arayüz    : " + (physical == null ? "yok" : physical.ToString()));
            Console.WriteLine("  istemci   : " + Convert.ToBase64String(Curve25519.PublicKey(privateKey)));
            Console.WriteLine("  sunucu    : " + Convert.ToBase64String(peerKey));

            if (physical == null) { Console.Error.WriteLine("fiziksel arayüz yok"); return 7; }

            var config = new WireGuardConfig();
            config.LocalPrivateKey = privateKey;
            config.PeerPublicKey = peerKey;
            config.Reserved = reserved;
            config.Interface = physical;
            config.Endpoints.Add(endpoint);

            using (var tunnel = new WireGuardTunnel(config))
            {
                var watch = System.Diagnostics.Stopwatch.StartNew();
                tunnel.Start();
                bool ok = tunnel.HandshakeBlocking(seconds * 1000);
                watch.Stop();
                Console.WriteLine(ok
                    ? string.Format("  sonuç     : el sıkışma TAMAM ({0} ms, ham paket {1})", tunnel.HandshakeRttMs, tunnel.RawDatagrams)
                    : string.Format("  sonuç     : yanıt yok ({0} ms, ham paket {1}, hata: {2})",
                        watch.ElapsedMilliseconds, tunnel.RawDatagrams, string.IsNullOrEmpty(tunnel.LastError) ? "-" : tunnel.LastError));
                if (!ok) return 7;
                if (!echo) return 0;

                var received = new System.Threading.ManualResetEvent(false);
                byte[] echoed = null;
                tunnel.OnPacket = delegate(byte[] inner)
                {
                    echoed = inner;
                    received.Set();
                };
                byte[] payload = new byte[48];
                for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0x40 + i);
                bool sent = tunnel.Send(payload);
                bool back = received.WaitOne(3000);
                Console.WriteLine("  yankı     : " + (back ? "OK " + Cable.SelfTest.Hex(echoed) : "yanıt yok") + (sent ? "" : " (gönderim başarısız)"));
                return back ? 0 : 7;
            }
        }

        private static bool TryParseEndpoint(string value, out IPEndPoint endpoint)
        {
            endpoint = null;
            int colon = value.LastIndexOf(':');
            if (colon <= 0) return false;
            string host = value.Substring(0, colon);
            int port;
            if (!int.TryParse(value.Substring(colon + 1), out port)) return false;
            IPAddress address;
            if (!IPAddress.TryParse(host, out address))
            {
                try
                {
                    IPAddress[] addresses = System.Net.Dns.GetHostAddresses(host);
                    foreach (IPAddress candidate in addresses)
                    {
                        if (candidate.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            address = candidate;
                            break;
                        }
                    }
                }
                catch { return false; }
            }
            if (address == null) return false;
            endpoint = new IPEndPoint(address, port);
            return true;
        }
    }
}

