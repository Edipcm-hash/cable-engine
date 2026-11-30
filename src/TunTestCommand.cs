using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Cable.Net;
using Cable.Tun;

namespace Cable
{
    /// <summary>
    /// Proves the TUN mechanics without a tunnel: create the adapter, give it an address,
    /// route one /32 into it, make a real connection attempt and show the packets the
    /// kernel hands us. Touches only a single host route, so the machine's normal network
    /// (and any running WarpCord/NestOfNET tunnel) is not disturbed.
    /// </summary>
    internal static class TunTestCommand
    {
        public static int Run(string[] args)
        {
            string dll = @"C:\ProgramData\NestOfNET\wintun.dll";
            string adapter = "Cable";
            string target = "1.1.1.1";
            int seconds = 6;
            int mtu = 1280;
            string address = "172.20.0.1";
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--dll" && i + 1 < args.Length) { dll = args[++i]; continue; }
                if (args[i] == "--adapter" && i + 1 < args.Length) { adapter = args[++i]; continue; }
                if (args[i] == "--target" && i + 1 < args.Length) { target = args[++i]; continue; }
                if (args[i] == "--seconds" && i + 1 < args.Length) { int.TryParse(args[++i], out seconds); continue; }
                if (args[i] == "--address" && i + 1 < args.Length) { address = args[++i]; continue; }
                if (args[i] == "--mtu" && i + 1 < args.Length) { int.TryParse(args[++i], out mtu); continue; }
            }

            Console.WriteLine("Cable Engine --tun-test");
            Console.WriteLine("  wintun  : " + dll);
            Console.WriteLine("  adaptör : " + adapter + " " + address + "/30 mtu " + mtu);
            Console.WriteLine("  hedef   : " + target + "/32 -> adaptör");

            TunDevice tun;
            try
            {
                tun = TunDevice.Open(dll, adapter, "Cable Engine Tunnel", 0x200000);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("TUN açılamadı: " + ex.Message + " (yönetici hakkı gerekir)");
                return 3;
            }

            string error;
            if (!NetworkConfig.WaitForInterface(adapter, 8000))
            {
                Console.Error.WriteLine("adaptör IP yığınında görünmedi");
                tun.Dispose();
                return 7;
            }
            if (!NetworkConfig.SetAddress(adapter, address, 30, mtu, out error))
            {
                Console.Error.WriteLine("adres atanamadı: " + error);
                tun.Dispose();
                return 7;
            }

            IPAddress targetAddress;
            if (!IPAddress.TryParse(target, out targetAddress))
            {
                Console.Error.WriteLine("hedef IP geçersiz");
                tun.Dispose();
                return 2;
            }
            string nextHop = "172.20.0.2";
            bool routed = NetworkConfig.AddRoute(adapter, targetAddress.ToString(), 32, nextHop, 1, out error);
            if (!routed) Console.WriteLine("  uyarı   : rota eklenemedi: " + error);

            var seen = new List<string>();
            int synCount = 0;
            int foreignSource = 0;
            tun.Start(delegate(byte[] packet, int length)
            {
                IpPacket ip;
                if (!Ipv4.TryParse(packet, length, out ip)) return;
                string key = ip.Protocol + " " + ip.Source + " -> " + ip.Destination + ":" + ip.DestinationPort;
                if (seen.Count < 12 && !seen.Contains(key)) seen.Add(key);
                if (ip.Protocol == Ipv4.ProtocolTcp && ip.PayloadLength >= 20 && ip.DestinationPort == 443)
                {
                    int flags = packet[ip.PayloadOffset + 13];
                    if ((flags & 0x02) != 0) Interlocked.Increment(ref synCount);
                }
                if (ip.Source.ToString() != address) Interlocked.Increment(ref foreignSource);
            });

            var watch = System.Diagnostics.Stopwatch.StartNew();
            var client = new TcpClient();
            try
            {
                IAsyncResult connecting = client.BeginConnect(targetAddress, 443, null, null);
                // no relay yet: the SYN goes into the TUN and nothing answers it
                connecting.AsyncWaitHandle.WaitOne(seconds * 1000);
            }
            catch { }
            finally
            {
                try { client.Close(); } catch { }
            }
            watch.Stop();

            if (routed) NetworkConfig.DeleteRoute(adapter, targetAddress.ToString(), 32, nextHop);
            int packetsIn = (int)tun.PacketsIn;
            int bytesIn = (int)tun.BytesIn;
            tun.Dispose();

            Console.WriteLine();
            Console.WriteLine("  yakalanan paket : " + packetsIn + " (" + bytesIn + " bayt)");
            Console.WriteLine("  SYN             : " + synCount);
            Console.WriteLine("  yabancı kaynak  : " + foreignSource);
            foreach (string item in seen) Console.WriteLine("    " + item);
            // Foreign sources are expected here: a /32 host route captures that host for the
            // whole machine, including the tunnel that is still running. The real engine
            // uses 0/1 + 128/1 and terminates every captured flow.
            bool ok = packetsIn > 0 && synCount > 0;
            Console.WriteLine(ok ? "  sonuç           : TAMAM" : "  sonuç           : BAŞARISIZ (" + tun.LastError + ")");
            return ok ? 0 : 7;
        }
    }
}



