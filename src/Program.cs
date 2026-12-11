using System;
using System.Globalization;

namespace Cable
{
    internal static class AppInfo
    {
        public const string Product = "Cable Engine";
        public static readonly string Version = BuildInfo.Version;
        public static readonly string Commit = BuildInfo.Commit;
        public static readonly string BuiltAt = BuildInfo.BuiltAt;
        public const string EngineFile = "cable.exe";
    }

    internal static class Program
    {
        public static int Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            CliText.English = CliText.WantsEnglish(args);
            if (args.Length == 0 || args[0] == "--help" || args[0] == "-h")
            {
                PrintHelp();
                return args.Length == 0 ? 2 : 0;
            }

            try
            {
                switch (args[0].ToLowerInvariant())
                {
                    case "--selftest":
                        return SelfTest.Run(true);
                    case "--status":
                        return StatusCommand.Run(args);
                    case "--version":
                        Console.WriteLine(AppInfo.Product + " " + AppInfo.Version + " (" + AppInfo.Commit + ")");
                        return 0;
                    case "--bench":
                        return Bench.Run(args);
                    case "--probe":
                        return ProbeCommand.Run(args);
                    case "--wgtest":
                        return WgTestCommand.Run(args);
                    case "--init-vector":
                        return InitVectorCommand.Run(args);
                    case "--tun-test":
                        return TunTestCommand.Run(args);
                    case "--dpi-test":
                        return DpiTestCommand.Run(args);
                    case "--tls-test":
                        return TlsTestCommand.Run(args);
                    case "--run":
                        return RunCommand.Run(args);
                    case "run":
                        return Compat.SingBoxCompat.Run(args);
                    case "version":
                        Console.WriteLine(AppInfo.Product + " " + AppInfo.Version + " (" + AppInfo.Commit + ")");
                        return 0;
                    case "check":
                        return Compat.SingBoxCompat.Check(args);
                    case "--host":
                        return HostCommand.Run(args);
                    case "--dns-test":
                        return DnsTestCommand.Run(args);
                    case "--udp-test":
                        return UdpTestCommand.Run(args);
                    case "--egress-test":
                        return EgressTestCommand.Run(args);
                    default:
                        Console.Error.WriteLine("bilinmeyen komut: " + args[0]);
                        PrintHelp();
                        return 2;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("hata: " + ex.GetType().Name + ": " + ex.Message);
                Console.Error.WriteLine(ex.StackTrace);
                return 7;
            }
        }

        private static void PrintHelp()
        {
            if (CliText.English)
            {
                Console.WriteLine(AppInfo.Product + " " + AppInfo.Version + " — our own tunnel engine");
                Console.WriteLine();
                Console.WriteLine("TUNNEL");
                Console.WriteLine("  cable.exe --run [--mode auto|warp|dpi] [--scope Discord.exe,curl.exe]");
                Console.WriteLine("                   [--outbound <uri>]... [--outbound-file <file>]");
                Console.WriteLine("                   [--ipv6 off|block|tunnel] [--fail-closed]");
                Console.WriteLine("  cable.exe --host --port 9098 [--token <secret>] [--scope-file scope.json]");
                Console.WriteLine("                   [--adapter Cable] [--outbound <uri>] [--fail-closed]");
                Console.WriteLine("  cable.exe run   -c config.json      sing-box compatibility");
                Console.WriteLine("  cable.exe check -c config.json      validate only, no system changes");
                Console.WriteLine();
                Console.WriteLine("OUTBOUNDS");
                Console.WriteLine("  socks5://user:pass@host:1080   http://user:pass@host:8080");
                Console.WriteLine("  vless://uuid@host:443?security=tls&sni=host&insecure=0");
                Console.WriteLine("  direct://   dpi://   warp://           several --outbound = failover chain");
                Console.WriteLine();
                Console.WriteLine("TEST / DIAGNOSTICS");
                Console.WriteLine("  cable.exe --selftest                 crypto, TCP and IPv6 vectors");
                Console.WriteLine("  cable.exe --bench [--seconds N]      AEAD/handshake measurement");
                Console.WriteLine("  cable.exe --egress-test <uri> --target host:port [--fallback uri]");
                Console.WriteLine("  cable.exe --probe [--json]           probe WARP endpoints without processes");
                Console.WriteLine("  cable.exe --dns-test <name> [--repeat N] [--parallel N] [--cold]");
                Console.WriteLine("  cable.exe --udp-test <host> <port>   UDP path (STUN style)");
                Console.WriteLine("  cable.exe --tun-test                 adapter, address, route and capture");
                Console.WriteLine("  cable.exe --dpi-test --full          data plane against a pinned target");
                Console.WriteLine("  cable.exe --wgtest <host:port> <peerKey> [--echo]");
                Console.WriteLine("  cable.exe --status [--port 9098]     status of a running host");
                Console.WriteLine("  cable.exe --version                  version and build commit");
                Console.WriteLine();
                Console.WriteLine("Exit codes: 0 ok · 1 test failed · 2 usage · 7 runtime error");
                return;
            }

            Console.WriteLine(AppInfo.Product + " " + AppInfo.Version + " — kendi tünel motorumuz");
            Console.WriteLine();
            Console.WriteLine("TÜNEL");
            Console.WriteLine("  cable.exe --run [--mode auto|warp|dpi] [--scope Discord.exe,curl.exe]");
            Console.WriteLine("                   [--outbound <uri>]... [--outbound-file <dosya>]");
            Console.WriteLine("                   [--ipv6 off|block|tunnel] [--fail-closed]");
            Console.WriteLine("  cable.exe --host --port 9098 [--token <jeton>] [--scope-file scope.json]");
            Console.WriteLine("                   [--adapter Cable] [--outbound <uri>] [--fail-closed]");
            Console.WriteLine("  cable.exe run   -c config.json      sing-box uyumluluğu");
            Console.WriteLine("  cable.exe check -c config.json      config doğrula (sistem değişmez)");
            Console.WriteLine();
            Console.WriteLine("ÇIKIŞLAR");
            Console.WriteLine("  socks5://kullanici:sifre@host:1080   http://kullanici:sifre@host:8080");
            Console.WriteLine("  vless://uuid@host:443?security=tls&sni=host&insecure=0");
            Console.WriteLine("  direct://   dpi://   warp://           birden çok --outbound = yedek zinciri");
            Console.WriteLine();
            Console.WriteLine("TEST / TANI");
            Console.WriteLine("  cable.exe --selftest                 kripto, TCP ve IPv6 vektörleri");
            Console.WriteLine("  cable.exe --bench [--seconds N]      AEAD/el sıkışma ölçümü");
            Console.WriteLine("  cable.exe --egress-test <uri> --target host:port [--fallback uri]");
            Console.WriteLine("  cable.exe --probe [--json]           WARP uçlarını süreç doğurmadan sına");
            Console.WriteLine("  cable.exe --dns-test <ad> [--repeat N] [--parallel N] [--cold]");
            Console.WriteLine("  cable.exe --udp-test <host> <port>   STUN benzeri UDP yolu");
            Console.WriteLine("  cable.exe --tun-test                 adaptör, adres, rota ve yakalama");
            Console.WriteLine("  cable.exe --dpi-test --full          veri düzlemi testi (sabit hedef)");
            Console.WriteLine("  cable.exe --wgtest <host:port> <peerKey> [--echo]");
            Console.WriteLine("  cable.exe --status [--port 9098]     çalışan host'un durumu");
            Console.WriteLine("  cable.exe --version                  sürüm ve derleme commit'i");
            Console.WriteLine();
            Console.WriteLine("Çıkış kodları: 0 ok · 1 test başarısız · 2 kullanım · 7 çalışma zamanı");
        }
    }
}











