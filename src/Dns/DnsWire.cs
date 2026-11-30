using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace Cable.Dns
{
    internal sealed class DnsQuestion
    {
        public string Name = "";
        public int Type;
        public int Class;
        public int EndOffset;
        public int Id;
    }

    /// <summary>The DNS wire format pieces the relay needs: the question, the answers, TTLs.</summary>
    internal static class DnsWire
    {
        public static int ReadId(byte[] packet, int length)
        {
            if (packet == null || length < 2) return -1;
            return (packet[0] << 8) | packet[1];
        }

        public static byte[] WithId(byte[] packet, int id)
        {
            byte[] copy = new byte[packet.Length];
            Buffer.BlockCopy(packet, 0, copy, 0, packet.Length);
            copy[0] = (byte)(id >> 8);
            copy[1] = (byte)id;
            return copy;
        }

        public static bool TryParseQuestion(byte[] packet, int length, out DnsQuestion question)
        {
            question = null;
            if (packet == null || length < 12) return false;
            int qdcount = (packet[4] << 8) | packet[5];
            if (qdcount < 1) return false;

            var parsed = new DnsQuestion();
            parsed.Id = (packet[0] << 8) | packet[1];
            int offset = 12;
            var name = new StringBuilder();
            while (true)
            {
                if (offset >= length) return false;
                int labelLength = packet[offset];
                if (labelLength == 0) { offset++; break; }
                if ((labelLength & 0xC0) != 0) return false;
                if (offset + 1 + labelLength > length) return false;
                if (name.Length > 0) name.Append('.');
                name.Append(Encoding.ASCII.GetString(packet, offset + 1, labelLength));
                offset += 1 + labelLength;
                if (name.Length > 253) return false;
            }
            if (offset + 4 > length) return false;
            parsed.Name = name.ToString().ToLowerInvariant();
            parsed.Type = (packet[offset] << 8) | packet[offset + 1];
            parsed.Class = (packet[offset + 2] << 8) | packet[offset + 3];
            parsed.EndOffset = offset + 4;
            question = parsed;
            return true;
        }

        /// <summary>Returns A/AAAA addresses and the smallest TTL found in the answer section.</summary>
        public static List<IPAddress> ReadAddresses(byte[] packet, int length, out int ttl)
        {
            ttl = 300;
            var addresses = new List<IPAddress>();
            if (packet == null || length < 12) return addresses;
            int ancount = (packet[6] << 8) | packet[7];
            int qdcount = (packet[4] << 8) | packet[5];
            int offset = 12;
            for (int i = 0; i < qdcount; i++)
            {
                offset = SkipName(packet, offset, length);
                if (offset < 0) return addresses;
                offset += 4;
                if (offset > length) return addresses;
            }
            for (int i = 0; i < ancount; i++)
            {
                offset = SkipName(packet, offset, length);
                if (offset < 0) return addresses;
                if (offset + 10 > length) return addresses;
                int type = (packet[offset] << 8) | packet[offset + 1];
                int recordTtl = (packet[offset + 4] << 24) | (packet[offset + 5] << 16) |
                                (packet[offset + 6] << 8) | packet[offset + 7];
                int rdlength = (packet[offset + 8] << 8) | packet[offset + 9];
                offset += 10;
                if (offset + rdlength > length) return addresses;
                if (type == 1 && rdlength == 4)
                {
                    addresses.Add(new IPAddress(new byte[] { packet[offset], packet[offset + 1], packet[offset + 2], packet[offset + 3] }));
                    if (recordTtl < ttl) ttl = recordTtl;
                }
                else if (type == 28 && rdlength == 16)
                {
                    byte[] buffer = new byte[16];
                    Buffer.BlockCopy(packet, offset, buffer, 0, 16);
                    addresses.Add(new IPAddress(buffer));
                    if (recordTtl < ttl) ttl = recordTtl;
                }
                offset += rdlength;
            }
            return addresses;
        }

        public static int SkipName(byte[] packet, int offset, int length)
        {
            int cursor = offset;
            while (true)
            {
                if (cursor >= length) return -1;
                int labelLength = packet[cursor];
                if (labelLength == 0) return cursor + 1;
                if ((labelLength & 0xC0) == 0xC0) return cursor + 2;
                cursor += 1 + labelLength;
            }
        }

        public static byte[] BuildServFail(byte[] query, int length, int id)
        {
            byte[] response = new byte[length < 12 ? 12 : length];
            Buffer.BlockCopy(query, 0, response, 0, Math.Min(length, response.Length));
            response[0] = (byte)(id >> 8);
            response[1] = (byte)id;
            response[2] = (byte)(0x81 | (query[2] & 0x01));  // QR=1, RD copied
            response[3] = 0x02;                               // SERVFAIL
            response[6] = 0; response[7] = 0;                 // no answers
            response[8] = 0; response[9] = 0;
            response[10] = 0; response[11] = 0;
            return response;
        }
    }
}
