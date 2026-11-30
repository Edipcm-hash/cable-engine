using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using Cable.Net;
using Cable.Tcp;
using Cable.Tun;

namespace Cable
{
    /// <summary>
    /// End-to-end test of the local data plane without WARP: the app's TCP is captured on
    /// our TUN, terminated by our stack, and dialled through the local TLS-fragmenting proxy
    /// (DPI mode). Only the target's own /32 routes are installed, so nothing else on the
    /// machine is disturbed and the running WarpCord/NestOfNET tunnel is untouched.
    /// </summary>
    internal static class DpiTestCommand
    {
        /// <summary>
        /// Scope by process: our own test process goes through the fragmenting proxy, every
        /// other process dials direct. That is both the real rule and what stops the proxy's
        /// own outbound connections from looping back into this tunnel.
        /// </summary>
        private sealed class ProcessRouter : ITcpRouter
        {
            public IDialer Frag;
            public IDialer Direct;
            public int SelfPid;
            private int _logged;
            public IDialer Route(TcpSegment syn, out string host)
            {
                host = null;
                FlowOwner owner = ProcessLookup.ForTcp(syn.Destination, syn.DestinationPort, syn.SourcePort);
                if (_logged < 6)
                {
                    _logged++;
                    Console.WriteLine("  · owner " + syn.SourcePort + " -> " + (owner == null ? "yok" : owner.ImageName + "#" + owner.Pid) +
                                      " (self " + SelfPid + ")");
                }
                if (owner != null && owner.Pid == SelfPid) return Frag;
                return Direct;
            }
        }

        public static int Run(string[] args)
        {
            string dll = @"C:\ProgramData\NestOfNET\wintun.dll";
            string adapter = "Cable";
            string address = "172.20.0.1";
            string hostName = "discord.com";
            int port = 443;
            int fragPort = 1081;
            int mtu = 1280;
            int seconds = 15;
            string path = "/api/v9/gateway";
            string forcedIp = "";
            bool full = false;
            int hold = 0;
            bool plain = false;
            bool directOnly = false;

            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--dll" && i + 1 < args.Length) { dll = args[++i]; continue; }
                if (args[i] == "--host" && i + 1 < args.Length) { hostName = args[++i]; continue; }
                if (args[i] == "--port" && i + 1 < args.Length) { int.TryParse(args[++i], out port); continue; }
                if (args[i] == "--frag" && i + 1 < args.Length) { int.TryParse(args[++i], out fragPort); continue; }
                if (args[i] == "--path" && i + 1 < args.Length) { path = args[++i]; continue; }
                if (args[i] == "--ip" && i + 1 < args.Length) { forcedIp = args[++i]; continue; }
                if (args[i] == "--full") { full = true; continue; }
                if (args[i] == "--plain") { plain = true; continue; }
                if (args[i] == "--direct") { directOnly = true; continue; }
                if (args[i] == "--hold" && i + 1 < args.Length) { int.TryParse(args[++i], out hold); continue; }
                if (args[i] == "--seconds" && i + 1 < args.Length) { int.TryParse(args[++i], out seconds); continue; }
            }

            IPAddress[] targets;
            try { targets = string.IsNullOrEmpty(forcedIp) ? System.Net.Dns.GetHostAddresses(hostName) : new IPAddress[] { IPAddress.Parse(forcedIp) }; }
            catch (Exception ex)
            {
                Console.Error.WriteLine("DNS çözümlenemedi: " + ex.Message);
                return 2;
            }
            var addresses = new List<IPAddress>();
            foreach (IPAddress candidate in targets)
            {
                if (candidate.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) addresses.Add(candidate);
                if (addresses.Count >= 2) break;
            }
            if (addresses.Count == 0) { Console.Error.WriteLine("IPv4 adres yok"); return 2; }

            PhysicalInterface physical = Interfaces.Find();
            Console.WriteLine("Cable Engine --dpi-test");
            Console.WriteLine("  hedef   : " + hostName + ":" + port + " (" + string.Join(", ", addresses.ConvertAll(a => a.ToString()).ToArray()) + ")");
            Console.WriteLine("  parçala : 127.0.0.1:" + fragPort);
            Console.WriteLine("  adaptör : " + adapter + " " + address + "/30 mtu " + mtu);

            TunDevice tun;
            try { tun = TunDevice.Open(dll, adapter, "Cable Engine Tunnel", 0x200000); }
            catch (Exception ex) { Console.Error.WriteLine("TUN açılamadı: " + ex.Message); return 3; }

            string error = "";
            bool ifaceReady = NetworkConfig.WaitForInterface(adapter, 8000);
            string adapterInfo;
            NetworkConfig.RunPs("Get-NetAdapter | Select-Object Name,InterfaceIndex,Status | Format-Table -AutoSize | Out-String", out adapterInfo);
            Console.WriteLine(adapterInfo.Trim());
            if (hold > 0) { Console.WriteLine("  HOLD " + hold + "s"); Thread.Sleep(hold * 1000); }
            if (!ifaceReady ||
                !NetworkConfig.SetAddress(adapter, address, 30, mtu, out error))
            {
                Console.Error.WriteLine("adres atanamadı: " + error);
                tun.Dispose();
                return 7;
            }

            var routed = new List<IPAddress>();
            if (full)
            {
                // The real tunnel shape: two /1 routes beat every default route without
                // touching it, so every internet-bound packet lands here.
                bool r1 = NetworkConfig.AddRoute(adapter, "0.0.0.0", 1, "172.20.0.2", 1, out error);
                Console.WriteLine("  rota1   : " + (r1 ? "ok" : "HATA " + error));
                bool r2 = NetworkConfig.AddRoute(adapter, "128.0.0.0", 1, "172.20.0.2", 1, out error);
                Console.WriteLine("  rota2   : " + (r2 ? "ok" : "HATA " + error));
                string dump;
                NetworkConfig.Run("interface ipv4 show route", out dump);
                foreach (string line in dump.Split('\n')) { if (line.IndexOf("/1 ") >= 0 || line.IndexOf("/1\t") >= 0) Console.WriteLine("  tablo   : " + line.Trim()); }
                Console.WriteLine("  rota    : 0.0.0.0/1 + 128.0.0.0/1 (tam tünel)");
                if (physical != null && physical.Gateway != null)
                {
                    // Shadow routes: an interface-bound socket (IP_UNICAST_IF) needs a route
                    // through that interface too, or Windows cannot honour the pin.
                    NetworkConfig.AddRoute(physical.Name, "0.0.0.0", 1, physical.Gateway.ToString(), 9000, out error);
                    NetworkConfig.AddRoute(physical.Name, "128.0.0.0", 1, physical.Gateway.ToString(), 9000, out error);
                    Console.WriteLine("  gölge   : " + physical.Name + " üzerinden /1 metric 9000");
                }
            }
            else
            {
                foreach (IPAddress target in addresses)
                {
                    if (NetworkConfig.AddRoute(adapter, target.ToString(), 32, "172.20.0.2", 1, out error)) routed.Add(target);
                    else Console.WriteLine("  uyarı   : rota eklenemedi " + target + ": " + error);
                }
            }

            SocketEgress.CloseTrace = delegate(string frames) { Console.WriteLine("  x close " + frames); };
            var router = new ProcessRouter();
            router.Frag = new FragDialer(fragPort, 8000);
            router.Direct = new DirectDialer(physical, 8000);
            router.SelfPid = directOnly ? -1 : System.Diagnostics.Process.GetCurrentProcess().Id;
            var stack = new TcpStack(IPAddress.Parse(address), router, delegate(byte[] packet) { tun.Send(packet, packet.Length); });
            stack.LogSink = delegate(string message) { Console.WriteLine("  · " + message); };

            var stop = false;
            var timer = new Thread(delegate()
            {
                while (!stop)
                {
                    Thread.Sleep(100);
                    try { stack.Tick(); } catch { }
                }
            });
            timer.IsBackground = true;
            timer.Start();

            int traced = 0;
            tun.Start(delegate(byte[] packet, int length)
            {
                IpPacket ip;
                if (!Ipv4.TryParse(packet, length, out ip)) return;
                if (ip.Protocol != Ipv4.ProtocolTcp) return;
                if (traced < 8)
                {
                    traced++;
                    TcpSegment segment;
                    if (TcpWire.TryParse(packet, length, out segment))
                        Console.WriteLine("  · tcp " + segment.Source + ":" + segment.SourcePort + " -> " +
                                          segment.Destination + ":" + segment.DestinationPort + " flags=" + segment.Flags);
                }
                stack.HandlePacket(packet, length);
            });
            Thread.Sleep(500);

            WebResult result = plain
                ? Web.GetPlain(hostName, addresses[0], port, path, seconds, IPAddress.Parse(address))
                : Web.GetPinned(hostName, addresses[0], port, path, seconds, IPAddress.Parse(address));
            stop = true;
            timer.Join(500);

            if (full)
            {
                NetworkConfig.DeleteRoute(adapter, "0.0.0.0", 1, "172.20.0.2");
                NetworkConfig.DeleteRoute(adapter, "128.0.0.0", 1, "172.20.0.2");
                if (physical != null && physical.Gateway != null)
                {
                    NetworkConfig.DeleteRoute(physical.Name, "0.0.0.0", 1, physical.Gateway.ToString());
                    NetworkConfig.DeleteRoute(physical.Name, "128.0.0.0", 1, physical.Gateway.ToString());
                }
            }
            foreach (IPAddress target in routed) NetworkConfig.DeleteRoute(adapter, target.ToString(), 32, "172.20.0.2");
            int connections = stack.Count;
            long tunPackets = tun.PacketsIn;
            long tcpPackets = stack.PacketsHandled;
            stack.CloseAll();
            tun.Dispose();

            Console.WriteLine();
            Console.WriteLine("  HTTP     : " + (result.Ok ? "200" : "HATA " + result.Error));
            Console.WriteLine("  süre     : " + result.Ms + " ms");
            Console.WriteLine("  yanıt    : " + (result.Body.Length > 90 ? result.Body.Substring(0, 90) + "…" : result.Body));
            Console.WriteLine("  akış     : " + connections + " açık");
            Console.WriteLine("  paket    : TUN " + tunPackets + " · TCP " + tcpPackets);
            return result.Ok ? 0 : 7;
        }
    }
}


















