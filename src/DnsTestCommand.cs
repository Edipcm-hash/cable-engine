using System;
using System.Net;
using System.Text;
using Cable.Dns;

namespace Cable
{
    internal static class DnsTestCommand
    {
        public static int Run(string[] args)
        {
            string name = args.Length > 1 ? args[1] : "discord.com";
            var suffixes = new System.Collections.Generic.List<string>();
            suffixes.Add("discord.com");
            var resolver = new DnsResolver(suffixes);
            byte[] query = BuildQuery(name, 0x1234);
            string domain;
            byte[] response = resolver.Resolve(query, query.Length, out domain);
            if (response == null)
            {
                Console.WriteLine("dns-test " + name + ": HATA " + DnsResolver.LastError);
                resolver.Dispose();
                return 7;
            }
            int ttl;
            var addresses = DnsWire.ReadAddresses(response, response.Length, out ttl);
            Console.WriteLine("dns-test " + name + ": " + addresses.Count + " kayıt · ttl " + ttl);
            foreach (IPAddress address in addresses) Console.WriteLine("  " + address + "  etiket=" + (resolver.TagFor(address) ?? "-"));
            if (addresses.Count == 0) Console.WriteLine("  (adres yok, rcode " + (response[3] & 0x0F) + ") " + DnsResolver.LastError);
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
            return encoded;
        }
    }
}
