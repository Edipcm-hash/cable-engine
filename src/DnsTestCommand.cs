using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using Cable.Dns;

namespace Cable
{
    internal static class DnsTestCommand
    {
        public static int Run(string[] args)
        {
            string name = args.Length > 1 && args[1].Length > 0 && args[1][0] != '-' ? args[1] : "discord.com";
            int repeat = 1;
            int parallel = 1;
            bool cold = false;
            for (int i = 1; i < args.Length - 1; i++)
            {
                if (args[i] == "--repeat") int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out repeat);
                else if (args[i] == "--parallel") int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out parallel);
            }
            foreach (string arg in args) if (arg == "--cold") cold = true;
            if (repeat < 1) repeat = 1;
            if (repeat > 1000) repeat = 1000;
            if (parallel < 1) parallel = 1;
            if (parallel > repeat) parallel = repeat;

            var suffixes = new List<string>();
            suffixes.Add("discord.com");
            var resolver = new DnsResolver(suffixes);
            byte[] query = BuildQuery(name, 0x1234);
            string domain;

            var watch = Stopwatch.StartNew();
            byte[] response = resolver.Resolve(query, query.Length, out domain);
            watch.Stop();
            if (response == null)
            {
                Console.WriteLine("dns-test " + name + ": HATA " + DnsResolver.LastError);
                resolver.Dispose();
                return 7;
            }
            int ttl;
            List<IPAddress> addresses = DnsWire.ReadAddresses(response, response.Length, out ttl);
            Console.WriteLine("dns-test " + name + ": " + addresses.Count + " kayıt · ttl " + ttl +
                              " · " + watch.Elapsed.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture) + " ms");
            foreach (IPAddress address in addresses) Console.WriteLine("  " + address + "  etiket=" + (resolver.TagFor(address) ?? "-"));
            if (addresses.Count == 0) Console.WriteLine("  (adres yok, rcode " + (response[3] & 0x0F) + ") " + DnsResolver.LastError);

            if (repeat > 1)
            {
                if (cold) resolver.ClearCache();
                var latency = new double[repeat];
                long hitsBefore = resolver.Hits;
                long missesBefore = resolver.Misses;
                long coalescedBefore = resolver.Coalesced;
                var burst = Stopwatch.StartNew();
                Parallel.For(0, repeat, new ParallelOptions { MaxDegreeOfParallelism = parallel }, delegate(int index)
                {
                    string ignored;
                    byte[] answer = null;
                    var one = Stopwatch.StartNew();
                    try { answer = resolver.Resolve(query, query.Length, out ignored); }
                    catch { }
                    one.Stop();
                    latency[index] = answer == null ? -1 : one.Elapsed.TotalMilliseconds;
                });
                burst.Stop();
                Array.Sort(latency);
                double average = 0;
                int answered = 0;
                foreach (double value in latency)
                {
                    if (value < 0) continue;
                    average += value;
                    answered++;
                }
                if (answered > 0) average /= answered;
                double p95 = latency[Math.Min(latency.Length - 1, (int)(latency.Length * 0.95))];
                Console.WriteLine("  " + repeat + " sorgu · " + parallel + " paralel · " +
                                  (resolver.Hits - hitsBefore) + " isabet · " + (resolver.Misses - missesBefore) + " kaçırma · " +
                                  (resolver.Coalesced - coalescedBefore) + " birleştirme");
                Console.WriteLine("  stats hits=" + (resolver.Hits - hitsBefore) +
                                  " miss=" + (resolver.Misses - missesBefore) +
                                  " coalesced=" + (resolver.Coalesced - coalescedBefore) +
                                  " avg=" + average.ToString("F2", CultureInfo.InvariantCulture) +
                                  "ms p95=" + p95.ToString("F2", CultureInfo.InvariantCulture) +
                                  "ms wall=" + burst.Elapsed.TotalMilliseconds.ToString("F0", CultureInfo.InvariantCulture) +
                                  "ms answered=" + answered + "/" + repeat);
            }

            resolver.Dispose();
            return addresses.Count > 0 ? 0 : 7;
        }

        private static byte[] BuildQuery(string name, int id)
        {
            byte[] labels = EncodeName(name);
            byte[] packet = new byte[12 + labels.Length + 4];
            packet[0] = (byte)(id >> 8); packet[1] = (byte)id;
            packet[2] = 0x01;
            packet[5] = 0x01;
            Buffer.BlockCopy(labels, 0, packet, 12, labels.Length);
            int offset = 12 + labels.Length;
            packet[offset + 1] = 1;
            packet[offset + 3] = 1;
            return packet;
        }

        private static byte[] EncodeName(string name)
        {
            string[] parts = name.Split('.');
            int length = 1;
            foreach (string part in parts) length += 1 + part.Length;
            byte[] encoded = new byte[length];
            int offset = 0;
            foreach (string part in parts)
            {
                encoded[offset++] = (byte)part.Length;
                for (int i = 0; i < part.Length; i++) encoded[offset++] = (byte)part[i];
            }
            encoded[offset] = 0;
            return encoded;
        }
    }
}
