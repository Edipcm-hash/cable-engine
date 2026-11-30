using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Cable
{
    /// <summary>
    /// Sends a STUN binding request through whatever tunnel is running (this process is in
    /// scope), so the UDP NAT path can be proven the same way voice traffic uses it.
    /// </summary>
    internal static class UdpTestCommand
    {
        public static int Run(string[] args)
        {
            string host = args.Length > 1 ? args[1] : "stun.l.google.com";
            int port = args.Length > 2 ? int.Parse(args[2]) : 19302;
            int timeoutMs = args.Length > 3 ? int.Parse(args[3]) : 5000;

            IPAddress address = null;
            IPAddress[] addresses;
            try { addresses = System.Net.Dns.GetHostAddresses(host); }
            catch (Exception ex)
            {
                Console.Error.WriteLine("DNS: " + ex.Message);
                return 2;
            }
            foreach (IPAddress candidate in addresses)
            {
                if (candidate.AddressFamily == AddressFamily.InterNetwork) { address = candidate; break; }
            }
            if (address == null) { Console.Error.WriteLine("IPv4 yok"); return 2; }

            byte[] transaction = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(transaction);
            byte[] request = new byte[20];
            request[0] = 0x00; request[1] = 0x01;   // binding request
            request[4] = 0x21; request[5] = 0x12; request[6] = 0xA4; request[7] = 0x42;
            Buffer.BlockCopy(transaction, 0, request, 8, 12);

            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                socket.ReceiveTimeout = timeoutMs;
                var watch = System.Diagnostics.Stopwatch.StartNew();
                socket.SendTo(request, new IPEndPoint(address, port));
                var buffer = new byte[512];
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                try
                {
                    int read = socket.ReceiveFrom(buffer, ref remote);
                    watch.Stop();
                    bool ok = read >= 20 && buffer[0] == 0x01 && buffer[1] == 0x01;
                    Console.WriteLine((ok ? "OK " : "beklenmedik ") + read + " bayt · " + watch.ElapsedMilliseconds +
                                      " ms · " + remote);
                    return ok ? 0 : 7;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("UDP yanıt yok: " + ex.Message);
                    return 7;
                }
            }
        }
    }
}
