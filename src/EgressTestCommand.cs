using System;
using System.Diagnostics;
using System.Net;
using System.Threading;
using Cable.Net;

namespace Cable
{
    /// <summary>
    /// Proves one outbound end to end without touching the TUN, the routes or WireGuard:
    /// connect through the chosen dialer to an echo server, push a payload, require it back.
    /// This is what makes SOCKS5/HTTP/VLESS testable in CI on a runner with no admin rights.
    /// </summary>
    internal static class EgressTestCommand
    {
        public static int Run(string[] args)
        {
            string uri = null;
            string target = null;
            int count = 1;
            int timeoutMs = 8000;
            var fallbacks = new System.Collections.Generic.List<string>();
            string file = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--egress-test" && i + 1 < args.Length) { uri = args[++i]; continue; }
                if (args[i] == "--outbound-file" && i + 1 < args.Length) { file = args[++i]; continue; }
                if (args[i] == "--target" && i + 1 < args.Length) { target = args[++i]; continue; }
                if (args[i] == "--count" && i + 1 < args.Length) { int.TryParse(args[++i], out count); continue; }
                if (args[i] == "--timeout" && i + 1 < args.Length) { int.TryParse(args[++i], out timeoutMs); continue; }
                if (args[i] == "--fallback" && i + 1 < args.Length) { fallbacks.Add(args[++i]); continue; }
            }
            if ((string.IsNullOrEmpty(uri) && string.IsNullOrEmpty(file)) || string.IsNullOrEmpty(target))
            {
                Console.Error.WriteLine(CliText.T("kullanım: cable.exe --egress-test <çıkış-uri> --target <host:port> [--count N] [--fallback uri]",
                    "usage: cable.exe --egress-test <outbound-uri> --target <host:port> [--count N] [--fallback uri]"));
                return 2;
            }

            OutboundSpec spec = null;
            string error = "";
            if (string.IsNullOrEmpty(file) && !OutboundSpec.TryParse(uri, out spec, out error))
            {
                Console.Error.WriteLine(CliText.T("çıkış geçersiz: ", "invalid outbound: ") + error);
                return 2;
            }

            string host;
            int port;
            if (!SplitTarget(target, out host, out port))
            {
                Console.Error.WriteLine(CliText.T("hedef geçersiz: ", "invalid target: ") + target);
                return 2;
            }

            IPAddress remote = Resolve(host);
            if (remote == null)
            {
                Console.Error.WriteLine(CliText.T("hedef çözülemedi: ", "cannot resolve target: ") + host);
                return 2;
            }

            IDialer dialer;
            string display;
            if (!string.IsNullOrEmpty(file))
            {
                System.Collections.Generic.List<OutboundSpec> specs;
                string fileError;
                if (!OutboundSpec.ParseFile(file, out specs, out fileError))
                {
                    Console.Error.WriteLine(CliText.T("çıkış dosyası geçersiz: ", "invalid outbound file: ") + fileError);
                    return 2;
                }
                var chain = new OutboundChain();
                foreach (OutboundSpec item in specs)
                    chain.Add(OutboundSpec.CreateDialer(item, null, timeoutMs, null), item.Display);
                dialer = chain;
                display = chain.Display;
            }
            else if (fallbacks.Count > 0)
            {
                var chain = new OutboundChain();
                chain.Add(OutboundSpec.CreateDialer(spec, null, timeoutMs, null), spec.Display);
                foreach (string fallback in fallbacks)
                {
                    OutboundSpec extra;
                    string fallbackError;
                    if (!OutboundSpec.TryParse(fallback, out extra, out fallbackError))
                    {
                        Console.Error.WriteLine(CliText.T("yedek çıkış geçersiz: ", "invalid fallback: ") + fallbackError);
                        return 2;
                    }
                    chain.Add(OutboundSpec.CreateDialer(extra, null, timeoutMs, null), extra.Display);
                }
                dialer = chain;
                display = chain.Display;
            }
            else
            {
                dialer = OutboundSpec.CreateDialer(spec, null, timeoutMs, null);
                display = spec.Display;
            }
            Console.WriteLine(CliText.T("çıkış : ", "outbound: ") + display);
            Console.WriteLine(CliText.T("hedef : ", "target  : ") + remote + ":" + port);
            Console.WriteLine(CliText.T("tekrar: ", "rounds  : ") + count);

            int passed = 0;
            for (int i = 0; i < count; i++)
            {
                string detail;
                int ms;
                if (Round(dialer, remote, port, host, timeoutMs, out ms, out detail)) passed++;
                else Console.WriteLine("  " + (i + 1) + "/" + count + CliText.T(" HATA ", " FAIL ") + detail);
            }

            Console.WriteLine(CliText.T("sonuç : ", "result  : ") + passed + "/" + count);
            return passed == count ? 0 : 1;
        }

        private static bool Round(IDialer dialer, IPAddress remote, int port, string host, int timeoutMs,
            out int elapsedMs, out string error)
        {
            elapsedMs = 0;
            error = "";
            var connected = new ManualResetEvent(false);
            var received = new ManualResetEvent(false);
            IEgress egress = null;
            string dialError = null;
            var watch = Stopwatch.StartNew();

            dialer.Connect(remote, port, host, delegate(IEgress result, string failure)
            {
                egress = result;
                dialError = failure;
                connected.Set();
            });

            if (!connected.WaitOne(timeoutMs + 2000))
            {
                error = CliText.T("bağlantı zaman aşımı", "connect timeout");
                return false;
            }
            if (egress == null)
            {
                error = dialError ?? CliText.T("bağlantı kurulamadı", "cannot connect");
                return false;
            }

            byte[] payload = System.Text.Encoding.ASCII.GetBytes("cable-egress-" + Guid.NewGuid().ToString("N"));
            var echoed = new byte[payload.Length];
            int have = 0;
            string bindError = "";
            egress.Bind(delegate(byte[] data, int length)
            {
                int copy = Math.Min(length, echoed.Length - have);
                Buffer.BlockCopy(data, 0, echoed, have, copy);
                have += copy;
                if (have >= echoed.Length) received.Set();
            },
            delegate { received.Set(); },
            delegate(string message) { bindError = message; received.Set(); });

            egress.Send(payload);
            bool ok = received.WaitOne(timeoutMs);
            try { egress.Close(); } catch { }
            watch.Stop();
            elapsedMs = (int)watch.ElapsedMilliseconds;

            if (!ok) { error = bindError.Length > 0 ? bindError : CliText.T("yanıt gelmedi", "no response"); return false; }
            if (have != payload.Length) { error = CliText.T("eksik yanıt (", "short response (") + have + "/" + payload.Length + ")"; return false; }
            for (int i = 0; i < payload.Length; i++)
            {
                if (payload[i] != echoed[i]) { error = CliText.T("yankı bozuk", "echo mismatch"); return false; }
            }
            Console.WriteLine("  " + elapsedMs + " ms · " + payload.Length + CliText.T(" bayt yankı", " bytes echoed"));
            return true;
        }

        private static bool SplitTarget(string target, out string host, out int port)
        {
            host = "";
            port = 0;
            if (string.IsNullOrEmpty(target)) return false;
            int colon = target.LastIndexOf(':');
            if (colon <= 0 || colon == target.Length - 1) return false;
            host = target.Substring(0, colon).Trim('[', ']');
            if (!int.TryParse(target.Substring(colon + 1), out port) || port <= 0 || port > 65535) return false;
            return host.Length > 0;
        }

        private static IPAddress Resolve(string host)
        {
            IPAddress address;
            if (IPAddress.TryParse(host, out address)) return address;
            try
            {
                foreach (IPAddress found in System.Net.Dns.GetHostAddresses(host))
                    if (found.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) return found;
            }
            catch { }
            return null;
        }
    }
}
