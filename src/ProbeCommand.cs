using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Cable.Net;
using Cable.Wg;

namespace Cable
{
    /// <summary>
    /// Measures WARP endpoints without launching any process: handshake, then a real DNS
    /// query through the tunnel. This replaces spawning sing-box per candidate (~5 s and
    /// 80 MB each) with a few milliseconds inside this process.
    /// </summary>
    internal static class ProbeCommand
    {
        internal sealed class Account
        {
            public byte[] PrivateKey;
            public byte[] PeerPublicKey;
            public byte[] Reserved = new byte[3];
            public string AddressV4 = "";
        }

        private const string AnycastList =
            "162.159.192.1,162.159.192.2,162.159.193.1,162.159.195.1,188.114.96.1,188.114.97.1";

        public static int Run(string[] args)
        {
            string accountPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NestOfNET", "account.json");
            bool json = false;
            int limit = 4;
            int[] ports = new int[] { 2408 };
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--json") { json = true; continue; }
                if (args[i] == "--account" && i + 1 < args.Length) { accountPath = args[++i]; continue; }
                if (args[i] == "--limit" && i + 1 < args.Length) { int.TryParse(args[++i], out limit); continue; }
                if (args[i] == "--ports" && i + 1 < args.Length)
                {
                    var parsed = new List<int>();
                    foreach (string part in args[++i].Split(',')) { int value; if (int.TryParse(part.Trim(), out value) && value > 0) parsed.Add(value); }
                    if (parsed.Count > 0) ports = parsed.ToArray();
                    continue;
                }
            }

            if (!File.Exists(accountPath))
            {
                Console.Error.WriteLine("WARP hesabı yok: " + accountPath);
                return 9;
            }

            Account account = ParseAccount(File.ReadAllText(accountPath));
            if (account == null)
            {
                Console.Error.WriteLine("account.json okunamadı (privateKey/peerPublicKey/addressV4)");
                return 6;
            }

            PhysicalInterface physical = Interfaces.Find();
            if (physical == null)
            {
                Console.Error.WriteLine("fiziksel ağ arayüzü bulunamadı (varsayılan rota yok?)");
                return 7;
            }

            var endpoints = new List<IPEndPoint>();
            foreach (string address in AnycastList.Split(','))
            {
                if (endpoints.Count >= limit) break;
                IPAddress parsed;
                if (!IPAddress.TryParse(address.Trim(), out parsed)) continue;
                foreach (int port in ports)
                {
                    if (endpoints.Count >= limit) break;
                    endpoints.Add(new IPEndPoint(parsed, port));
                }
            }

            if (!json)
            {
                Console.WriteLine("Cable Engine --probe");
                Console.WriteLine("  hesap     : " + accountPath);
                Console.WriteLine("  adres     : " + account.AddressV4);
                Console.WriteLine("  arayüz    : " + physical);
                Console.WriteLine("  uçlar     : " + endpoints.Count);
                Console.WriteLine();
                Console.WriteLine("  {0,-22} {1,-8} {2,-10} {3}", "uç", "el sıkışma", "DNS", "yanıt");
            }

            var rows = new List<string>();
            int ok = 0;
            foreach (IPEndPoint endpoint in endpoints)
            {
                var config = new WireGuardConfig();
                config.LocalPrivateKey = account.PrivateKey;
                config.PeerPublicKey = account.PeerPublicKey;
                config.Reserved = account.Reserved;
                config.Interface = physical;
                config.Endpoints.Add(endpoint);

                int handshakeMs = -1;
                int dnsMs = -1;
                string answer = "";
                string error = "";
                bool success = false;

                using (var tunnel = new WireGuardTunnel(config))
                {
                    try
                    {
                        tunnel.Start();
                        if (!tunnel.HandshakeBlocking(5000))
                        {
                            error = (string.IsNullOrEmpty(tunnel.LastError) ? "yanıt yok" : tunnel.LastError) + " · ham=" + tunnel.RawDatagrams;
                        }
                        else
                        {
                            handshakeMs = tunnel.HandshakeRttMs;
                            success = ProbeDns(tunnel, account, out dnsMs, out answer, out error);
                        }
                    }
                    catch (Exception ex)
                    {
                        error = ex.GetType().Name + ": " + ex.Message;
                    }
                }

                if (success) ok++;
                if (json)
                {
                    rows.Add("    { \"address\": \"" + endpoint.Address + "\", \"port\": " + endpoint.Port +
                             ", \"ok\": " + (success ? "true" : "false") +
                             ", \"handshakeMs\": " + handshakeMs +
                             ", \"dnsMs\": " + dnsMs +
                             ", \"answer\": \"" + answer + "\", \"error\": \"" + Escape(error) + "\" }");
                }
                else
                {
                    Console.WriteLine("  {0,-22} {1,-8} {2,-10} {3}",
                        endpoint.Address + ":" + endpoint.Port,
                        handshakeMs >= 0 ? handshakeMs + " ms" : "-",
                        dnsMs >= 0 ? dnsMs + " ms" : "-",
                        success ? answer : "yok (" + error + ")");
                }
            }

            if (json)
            {
                Console.WriteLine("[");
                Console.WriteLine(string.Join(",\n", rows.ToArray()));
                Console.WriteLine("]");
            }
            return ok > 0 ? 0 : 7;
        }

        private static bool ProbeDns(WireGuardTunnel tunnel, Account account, out int dnsMs, out string answer, out string error)
        {
            dnsMs = -1;
            answer = "";
            error = "";

            IPAddress source = IPAddress.Parse(account.AddressV4);
            int sourcePort = new Random().Next(30000, 60000);
            ushort queryId = (ushort)new Random().Next(1, 65000);
            byte[] query = DnsProbe.BuildQuery("discord.com", queryId);
            byte[] packet = Ipv4.BuildUdp(source, sourcePort, IPAddress.Parse("1.1.1.1"), 53, query);

            var received = new ManualResetEvent(false);
            bool gotAnswer = false;
            int rcode = -1;
            int answers = 0;
            string address = "";

            tunnel.OnPacket = delegate(byte[] inner)
            {
                IpPacket ip;
                if (!Ipv4.TryParse(inner, inner.Length, out ip)) return;
                if (ip.Protocol != Ipv4.ProtocolUdp) return;
                if (ip.SourcePort != 53 || ip.DestinationPort != sourcePort) return;
                if (ip.Destination.ToString() != account.AddressV4) return;
                int r;
                int count;
                string first;
                if (!DnsProbe.TryReadAnswer(inner, ip.PayloadOffset + 8, ip.PayloadLength - 8, out r, out count, out first)) return;
                rcode = r;
                answers = count;
                address = first;
                gotAnswer = true;
                received.Set();
            };

            var watch = System.Diagnostics.Stopwatch.StartNew();
            if (!tunnel.Send(packet))
            {
                error = "paket gönderilemedi";
                return false;
            }
            if (!received.WaitOne(4000))
            {
                error = "DNS yanıtı yok";
                return false;
            }
            watch.Stop();
            dnsMs = (int)watch.ElapsedMilliseconds;
            tunnel.OnPacket = null;

            if (!gotAnswer) { error = "yanıt ayrıştırılamadı"; return false; }
            if (rcode != 0) { error = "DNS rcode " + rcode; return false; }
            if (answers <= 0) { error = "A kaydı yok"; return false; }
            answer = address;
            return true;
        }

        private static Account ParseAccount(string text)
        {
            var account = new Account();
            account.AddressV4 = Field(text, "addressV4");
            string privateKey = Field(text, "privateKey");
            string peerKey = Field(text, "peerPublicKey");
            if (string.IsNullOrEmpty(privateKey) || string.IsNullOrEmpty(peerKey) || string.IsNullOrEmpty(account.AddressV4))
                return null;
            try
            {
                account.PrivateKey = Convert.FromBase64String(privateKey);
                account.PeerPublicKey = Convert.FromBase64String(peerKey);
            }
            catch { return null; }
            if (account.PrivateKey.Length != 32 || account.PeerPublicKey.Length != 32) return null;

            Match reserved = Regex.Match(text, "\"reserved\"\\s*:\\s*\\[([^\\]]*)\\]", RegexOptions.IgnoreCase);
            if (reserved.Success)
            {
                var numbers = Regex.Matches(reserved.Groups[1].Value, "(\\d+)");
                for (int i = 0; i < 3 && i < numbers.Count; i++)
                    account.Reserved[i] = (byte)int.Parse(numbers[i].Groups[1].Value, CultureInfo.InvariantCulture);
            }
            return account;
        }

        private static string Field(string json, string name)
        {
            Match match = Regex.Match(json, "\"" + name + "\"\\s*:\\s*\"([^\"]*)\"", RegexOptions.IgnoreCase);
            return match.Success ? match.Groups[1].Value : "";
        }

        private static string Escape(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }
}





