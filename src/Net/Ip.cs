using System;
using System.Net;
using System.Net.Sockets;

namespace Cable.Net
{
    internal sealed class IpPacket
    {
        public int Version;
        public int HeaderLength;
        public int TotalLength;
        public int Protocol;
        public IPAddress Source;
        public IPAddress Destination;
        public int PayloadOffset;
        public int PayloadLength;
        public int SourcePort = -1;
        public int DestinationPort = -1;
        public bool IsFragment;
    }

    /// <summary>
    /// Just enough IPv4 to build UDP/DNS probes and to dispatch what comes off the TUN:
    /// headers, checksums, ports. IPv6 is deliberately out of scope for v0.1.
    /// </summary>
    internal static class Ipv4
    {
        public const int ProtocolIcmp = 1;
        public const int ProtocolTcp = 6;
        public const int ProtocolUdp = 17;

        public static byte[] BuildUdp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, byte[] payload)
        {
            byte[] sourceBytes = source.GetAddressBytes();
            byte[] destinationBytes = destination.GetAddressBytes();
            int total = 20 + 8 + payload.Length;
            byte[] packet = new byte[total];

            packet[0] = 0x45;
            packet[1] = 0;
            Store16(packet, 2, (ushort)total);
            Store16(packet, 4, (ushort)NextId());
            Store16(packet, 6, 0x4000); // don't fragment
            packet[8] = 64;             // ttl
            packet[9] = ProtocolUdp;
            Buffer.BlockCopy(sourceBytes, 0, packet, 12, 4);
            Buffer.BlockCopy(destinationBytes, 0, packet, 16, 4);
            ushort ipChecksum = Checksum(packet, 0, 20);
            Store16(packet, 10, ipChecksum);

            int udpOffset = 20;
            Store16(packet, udpOffset, (ushort)sourcePort);
            Store16(packet, udpOffset + 2, (ushort)destinationPort);
            Store16(packet, udpOffset + 4, (ushort)(8 + payload.Length));
            Buffer.BlockCopy(payload, 0, packet, udpOffset + 8, payload.Length);

            // UDP checksum over the IPv4 pseudo-header.
            int sum = 0;
            sum += (sourceBytes[0] << 8) + sourceBytes[1];
            sum += (sourceBytes[2] << 8) + sourceBytes[3];
            sum += (destinationBytes[0] << 8) + destinationBytes[1];
            sum += (destinationBytes[2] << 8) + destinationBytes[3];
            sum += ProtocolUdp;
            sum += 8 + payload.Length;
            for (int i = udpOffset; i < total; i += 2)
            {
                int high = packet[i];
                int low = i + 1 < total ? packet[i + 1] : 0;
                sum += (high << 8) + low;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            ushort udpChecksum = (ushort)~sum;
            if (udpChecksum == 0) udpChecksum = 0xFFFF;
            Store16(packet, udpOffset + 6, udpChecksum);

            return packet;
        }

        public static bool TryParse(byte[] packet, int length, out IpPacket parsed)
        {
            parsed = null;
            if (packet == null || length < 20) return false;
            if ((packet[0] >> 4) != 4) return false;
            int headerLength = (packet[0] & 0x0F) * 4;
            if (headerLength < 20 || headerLength > length) return false;
            int totalLength = (packet[2] << 8) | packet[3];
            if (totalLength <= 0 || totalLength > length) totalLength = length;

            var info = new IpPacket();
            info.Version = 4;
            info.HeaderLength = headerLength;
            info.TotalLength = totalLength;
            info.Protocol = packet[9];
            uint source = ((uint)packet[12] << 24) | ((uint)packet[13] << 16) | ((uint)packet[14] << 8) | packet[15];
            uint destination = ((uint)packet[16] << 24) | ((uint)packet[17] << 16) | ((uint)packet[18] << 8) | packet[19];
            info.Source = FromNetworkOrder(source);
            info.Destination = FromNetworkOrder(destination);
            info.PayloadOffset = headerLength;
            info.PayloadLength = totalLength - headerLength;
            info.IsFragment = (((packet[6] << 8) | packet[7]) & 0x3FFF) != 0;

            if ((info.Protocol == ProtocolTcp || info.Protocol == ProtocolUdp) && info.PayloadLength >= 4)
            {
                info.SourcePort = (packet[headerLength] << 8) | packet[headerLength + 1];
                info.DestinationPort = (packet[headerLength + 2] << 8) | packet[headerLength + 3];
            }
            parsed = info;
            return true;
        }

        /// <summary>
        /// The IPAddress(long) constructor takes host order, so a network-order word is
        /// reversed here. Avoids the two throwaway byte[4] arrays the old path allocated for
        /// every packet that entered or left the TUN.
        /// </summary>
        private static IPAddress FromNetworkOrder(uint value)
        {
            long host = ((long)(value & 0xFF) << 24) | ((long)((value >> 8) & 0xFF) << 16) |
                        ((long)((value >> 16) & 0xFF) << 8) | ((value >> 24) & 0xFF);
            return new IPAddress(host);
        }

        public static void Store16(byte[] data, int offset, ushort value)
        {
            data[offset] = (byte)(value >> 8);
            data[offset + 1] = (byte)value;
        }

        public static ushort Checksum(byte[] data, int offset, int length)
        {
            int sum = 0;
            int i = offset;
            int end = offset + length;
            for (; i + 1 < end; i += 2) sum += (data[i] << 8) | data[i + 1];
            if (i < end) sum += data[i] << 8;
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private static int _sequence = new Random().Next(1, 60000);

        private static ushort NextId()
        {
            return (ushort)System.Threading.Interlocked.Increment(ref _sequence);
        }
    }

    /// <summary>Minimal DNS wire format: an A query and a response reader.</summary>
    internal static class DnsProbe
    {
        public static byte[] BuildQuery(string name, ushort id)
        {
            byte[] labels = EncodeName(name);
            byte[] packet = new byte[12 + labels.Length + 4];
            packet[0] = (byte)(id >> 8);
            packet[1] = (byte)id;
            packet[2] = 0x01; // recursion desired
            packet[3] = 0x00;
            packet[5] = 0x01; // qdcount
            Buffer.BlockCopy(labels, 0, packet, 12, labels.Length);
            int offset = 12 + labels.Length;
            packet[offset + 1] = 1;  // type A
            packet[offset + 3] = 1;  // class IN
            return packet;
        }

        private static byte[] EncodeName(string name)
        {
            var parts = name.Split('.');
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

        /// <summary>Returns false when the packet is not a DNS answer; Rcode 0 and an A record sets Ok.</summary>
        public static bool TryReadAnswer(byte[] packet, int offset, int length, out int rcode, out int answers, out string firstAddress)
        {
            rcode = -1;
            answers = 0;
            firstAddress = "";
            if (length < 12) return false;
            int flags = (packet[offset + 2] << 8) | packet[offset + 3];
            if ((flags & 0x8000) == 0) return false; // not a response
            rcode = flags & 0x000F;
            answers = (packet[offset + 6] << 8) | packet[offset + 7];
            int qdcount = (packet[offset + 4] << 8) | packet[offset + 5];
            int cursor = 12;
            for (int i = 0; i < qdcount; i++)
            {
                cursor = SkipName(packet, offset + cursor, length - cursor);
                if (cursor < 0) return true;
                cursor += 4;
            }
            for (int i = 0; i < answers; i++)
            {
                cursor = SkipName(packet, offset + cursor, length - cursor);
                if (cursor < 0) return true;
                if (cursor + 10 > length) return true;
                int type = (packet[offset + cursor] << 8) | packet[offset + cursor + 1];
                int rdlength = (packet[offset + cursor + 8] << 8) | packet[offset + cursor + 9];
                cursor += 10;
                if (type == 1 && rdlength == 4 && cursor + 4 <= length && string.IsNullOrEmpty(firstAddress))
                {
                    firstAddress = packet[offset + cursor] + "." + packet[offset + cursor + 1] + "." +
                                   packet[offset + cursor + 2] + "." + packet[offset + cursor + 3];
                    break;
                }
                cursor += rdlength;
            }
            return true;
        }

        private static int SkipName(byte[] packet, int absoluteOffset, int available)
        {
            int cursor = 0;
            while (true)
            {
                if (cursor >= available) return -1;
                int labelLength = packet[absoluteOffset + cursor];
                if (labelLength == 0) return cursor + 1;
                if ((labelLength & 0xC0) == 0xC0) return cursor + 2;
                cursor += 1 + labelLength;
            }
        }
    }
}


