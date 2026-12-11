using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Threading;
using Cable.Engine;
using Cable.Net;
using Cable.Wg;

namespace Cable
{
    /// <summary>
    /// Runs the whole engine for a few seconds and pushes real traffic through it, so the
    /// data plane can be measured as a product, not as a collection of parts.
    /// </summary>
    internal static class RunCommand
    {
        public static int Run(string[] args)
        {
            string mode = "dpi";
            string wintun = @"C:\ProgramData\NestOfNET\wintun.dll";
            int fragPort = 0;
            int seconds = 20;
            string host = "one.one.one.one";
            string ip = "1.1.1.1";
            string path = "/";
            int port = 443;
            string accountPath = WarpAccountFile.DefaultPath;
            bool plain = false;
            int hold = 0;
            string outboundFile = "";
            var outboundUris = new System.Collections.Generic.List<string>();
            string ipv6 = "off";
            bool failClosed = false;
            var extraScope = new System.Collections.Generic.List<string>();

            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--mode" && i + 1 < args.Length) { mode = args[++i]; continue; }
                if (args[i] == "--wintun" && i + 1 < args.Length) { wintun = args[++i]; continue; }
                if (args[i] == "--frag" && i + 1 < args.Length) { int.TryParse(args[++i], out fragPort); continue; }
                if (args[i] == "--seconds" && i + 1 < args.Length) { int.TryParse(args[++i], out seconds); continue; }
                if (args[i] == "--host" && i + 1 < args.Length) { host = args[++i]; continue; }
                if (args[i] == "--ip" && i + 1 < args.Length) { ip = args[++i]; continue; }
                if (args[i] == "--path" && i + 1 < args.Length) { path = args[++i]; continue; }
                if (args[i] == "--port" && i + 1 < args.Length) { int.TryParse(args[++i], out port); continue; }
                if (args[i] == "--account" && i + 1 < args.Length) { accountPath = args[++i]; continue; }
                if (args[i] == "--plain") { plain = true; continue; }
                if (args[i] == "--outbound" && i + 1 < args.Length) { outboundUris.Add(args[++i]); continue; }
                if (args[i] == "--outbound-file" && i + 1 < args.Length) { outboundFile = args[++i]; continue; }
                if (args[i] == "--ipv6" && i + 1 < args.Length) { ipv6 = args[++i]; continue; }
                if (args[i] == "--fail-closed") { failClosed = true; continue; }
                if (args[i] == "--hold" && i + 1 < args.Length) { int.TryParse(args[++i], out hold); continue; }
                if (args[i] == "--scope" && i + 1 < args.Length)
                {
                    foreach (string name in args[++i].Split(',')) extraScope.Add(name.Trim());
                    continue;
                }
            }

            var profile = new CableProfile();
            profile.Mode = mode;
            profile.WintunPath = wintun;
            profile.IpV6 = ipv6;
            profile.FailClosed = failClosed;
            profile.FragPort = fragPort;
            if (!string.IsNullOrEmpty(outboundFile))
            {
                List<OutboundSpec> fromFile;
                string fileError;
                if (!OutboundSpec.ParseFile(outboundFile, out fromFile, out fileError))
                {
                    Console.Error.WriteLine("çıkış dosyası geçersiz: " + fileError);
                    return 2;
                }
                profile.Outbounds.AddRange(fromFile);
            }
            foreach (string uri in outboundUris)
            {
                OutboundSpec spec;
                string outboundError;
                if (!OutboundSpec.TryParse(uri, out spec, out outboundError))
                {
                    Console.Error.WriteLine("çıkış geçersiz: " + outboundError);
                    return 2;
                }
                profile.Outbounds.Add(spec);
            }
            profile.Log = delegate(string message) { Console.WriteLine("  · " + message); };
            SplittingEgress.Trace = delegate(string message) { Console.WriteLine("  » " + message); };
            foreach (string name in extraScope) profile.ProcessNames.Add(name);
            profile.ProcessNames.Add("cable.exe");
            profile.ProcessNames.Add("NestOfNET.exe");
            profile.DomainSuffixes.Add("discord.com");

            profile.UseDnsTagScope = fragPort == 0;
            if (mode == "warp")
            {
                WarpAccountFile account = WarpAccountFile.Load(accountPath);
                if (account == null)
                {
                    Console.Error.WriteLine("WARP hesabı okunamadı: " + accountPath);
                    return 9;
                }
                profile.WarpAddress = IPAddress.Parse(account.AddressV4);
                IPAddress warpV6;
                if (!string.IsNullOrEmpty(account.AddressV6) &&
                    IPAddress.TryParse(account.AddressV6.Split('/')[0], out warpV6)) profile.WarpAddressV6 = warpV6;
                var config = new WireGuardConfig();
                config.LocalPrivateKey = account.PrivateKey;
                config.PeerPublicKey = account.PeerPublicKey;
                config.Reserved = account.Reserved;
                config.Endpoints.Add(new IPEndPoint(IPAddress.Parse("162.159.192.2"), 2408));
                profile.WireGuard = config;
            }

            Console.WriteLine("Cable Engine --run");
            Console.WriteLine("  mod      : " + mode);
            Console.WriteLine("  hedef    : " + host + " (" + ip + ")");
            Console.WriteLine("  adaptör  : Cable 172.20.0.1/30 mtu " + profile.Mtu);

            var engine = new CableEngine(profile);
            int exit = 0;
            try
            {
                var startWatch = Stopwatch.StartNew();
                engine.Start();
                startWatch.Stop();
                Console.WriteLine("  açılış   : " + startWatch.ElapsedMilliseconds + " ms");

                if (hold > 0)
                {
                    Console.WriteLine("  HOLD     : " + hold + " sn (trafiği dışarıdan sürükleyin)");
                    for (int i = 0; i < hold; i++)
                    {
                        Thread.Sleep(1000);
                        CableStatus live = engine.Status;
                        if (i % 5 == 4)
                            Console.WriteLine("  canlı    : akış " + live.ActiveConnections + " · paket " + live.PacketsIn +
                                              " · dns " + (live.ActiveConnections >= 0 ? "" : "") + engine.Status.LastError);
                    }
                    CableStatus finalStatus = engine.Status;
                    Console.WriteLine("  özet     : akış " + finalStatus.ActiveConnections + " · TCP " + finalStatus.TcpConnections +
                                      " · paket " + finalStatus.PacketsIn + "/" + finalStatus.PacketsOut);
                    return 0;
                }
                profile.UseDnsTagScope = fragPort == 0;
            if (mode == "warp")
                {
                    Thread.Sleep(300);
                }
                Thread.Sleep(300);

                WebResult result = plain
                    ? Web.GetPlain(host, IPAddress.Parse(ip), port, path, seconds, null)
                    : Web.GetPinned(host, IPAddress.Parse(ip), port, path, seconds, null);

                Console.WriteLine("  HTTP     : " + (result.Ok ? "200" : "HATA " + result.Error));
                Console.WriteLine("  süre     : " + result.Ms + " ms");
                Console.WriteLine("  yanıt    : " + (result.Body.Length > 80 ? result.Body.Substring(0, 80) + "…" : result.Body));
                CableStatus status = engine.Status;
                Console.WriteLine("  durum    : akış " + status.ActiveConnections + " · TCP " + status.TcpConnections +
                                  " · paket " + status.PacketsIn + "/" + status.PacketsOut +
                                  " · WG el sıkışma " + status.HandshakeMs + " ms");
                exit = result.Ok ? 0 : 7;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("motor hatası: " + ex.GetType().Name + ": " + ex.Message);
                Console.Error.WriteLine(ex.StackTrace);
                exit = 7;
            }
            finally
            {
                engine.Stop();
            }
            return exit;
        }
    }
}




