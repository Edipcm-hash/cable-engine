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
            Console.WriteLine(AppInfo.Product + " " + AppInfo.Version + " — kendi tünel motorumuz");
            Console.WriteLine();
            Console.WriteLine("  cable.exe --selftest                 kripto/TCP vektörleri ve el sıkışma testleri");
            Console.WriteLine("  cable.exe --bench [--seconds N]      AEAD/el sıkışma ölçümü");
            Console.WriteLine("  cable.exe --probe [--json]           WARP uçlarını süreç doğurmadan sına");
            Console.WriteLine("  cable.exe --version                  sürüm");
            Console.WriteLine();
            Console.WriteLine("Çıkış kodları: 0 ok · 1 test başarısız · 2 kullanım · 7 çalışma zamanı");
        }
    }
}











