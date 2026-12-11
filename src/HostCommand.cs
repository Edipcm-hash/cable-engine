using System;
using System.Collections.Generic;
using Cable.Host;
using Cable.Net;

namespace Cable
{
    internal static class HostCommand
    {
        public static int Run(string[] args)
        {
            int port = 9098;
            string token = "";
            string accountPath = WarpAccountFile.DefaultPath;
            var scope = new List<string>(new string[]
            {
                "Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "Update.exe",
                "chrome.exe", "brave.exe", "msedge.exe", "firefox.exe", "opera.exe", "vivaldi.exe", "browser.exe"
            });
            var domains = new List<string>(new string[]
            {
                "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
                "discordstatus.com", "discord.co", "discordsapp.io", "discordsays.com"
            });

            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--port" && i + 1 < args.Length) { int.TryParse(args[++i], out port); continue; }
                if (args[i] == "--token" && i + 1 < args.Length) { token = args[++i]; continue; }
                if (args[i] == "--account" && i + 1 < args.Length) { accountPath = args[++i]; continue; }
                if (args[i] == "--scope" && i + 1 < args.Length)
                {
                    scope.Clear();
                    foreach (string name in args[++i].Split(',')) if (name.Trim().Length > 0) scope.Add(name.Trim());
                    continue;
                }
                if (args[i] == "--domains" && i + 1 < args.Length)
                {
                    domains.Clear();
                    foreach (string name in args[++i].Split(',')) if (name.Trim().Length > 0) domains.Add(name.Trim());
                    continue;
                }
            }

            string logPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "cable-host.log");
            for (int i = 1; i < args.Length; i++) if (args[i] == "--log" && i + 1 < args.Length) logPath = args[++i];
            string adapter = "Cable";
            string scopeFile = "";
            string outbound = "";
            string outboundFile = "";
            var outboundUris = new System.Collections.Generic.List<string>();
            string ipv6 = "off";
            bool failClosed = false;
            string wintun = "";
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--scope-file" && i + 1 < args.Length) { scopeFile = args[++i]; continue; }
                if (args[i] == "--adapter" && i + 1 < args.Length) { adapter = args[++i]; continue; }
                if (args[i] == "--outbound" && i + 1 < args.Length) { outboundUris.Add(args[++i]); continue; }
                if (args[i] == "--outbound-file" && i + 1 < args.Length) { outboundFile = args[++i]; continue; }
                if (args[i] == "--ipv6" && i + 1 < args.Length) { ipv6 = args[++i]; continue; }
                if (args[i] == "--fail-closed") { failClosed = true; continue; }
                if (args[i] == "--wintun" && i + 1 < args.Length) { wintun = args[++i]; continue; }
            }
            var host = new ControlHost(port, token, accountPath, scope, domains, logPath);
            host.ScopeFile = scopeFile;
            host.AdapterName = adapter;
            host.OutboundUri = outbound;
            host.OutboundUris = outboundUris;
            host.OutboundFile = outboundFile;
            host.IpV6 = ipv6;
            host.FailClosed = failClosed;
            host.WintunPath = wintun;
            host.Run();
            Console.WriteLine("CABLE_READY " + host.Port);
            Console.Out.Flush();

            // The host owns the process until a shutdown command arrives.
            var stop = new System.Threading.ManualResetEvent(false);
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; stop.Set(); };
            stop.WaitOne();
            host.Dispose();
            return 0;
        }
    }
}



