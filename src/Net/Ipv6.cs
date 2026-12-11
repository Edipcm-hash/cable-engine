using System;
using System.Net;

namespace Cable.Net
{
    /// <summary>
    /// Just enough IPv6 to close the leak: parse the fixed header, and answer a captured packet
    /// with a refusal instead of letting it out on the real line. A refused TCP connection gets
    /// a RST (the browser fails at once instead of hanging), UDP gets ICMPv6 port unreachable
    /// (QUIC falls back to TCP, which then gets the RST).
    ///
    /// Extension headers are deliberately not chased: a packet we cannot classify is dropped,
    /// and a dropped packet is not a leak.
    /// </summary>
    internal static class Ipv6
    {
        public const int ProtocolIcmpV6 = 58;

        public static bool TryParse(byte[] packet, int length, out IpPacket parsed)
        {
            parsed = null;
            if (packet == null || length < 40) return false;
            if ((packet[0] >> 4) != 6) return false;

            int payloadLength = (packet[4] << 8) | packet[5];
            int total = 40 + payloadLength;
            if (total > length) total = length;

            var info = new IpPacket();
            info.Version = 6;
            info.HeaderLength = 40;
            info.TotalLength = total;
            info.Protocol = packet[6];          // next header
            byte[] source = new byte[16];
            byte[] destination = new byte[16];
            Buffer.BlockCopy(packet, 8, source, 0, 16);
            Buffer.BlockCopy(packet, 24, destination, 0, 16);
            info.Source = new IPAddress(source);
            info.Destination = new IPAddress(destination);
            info.PayloadOffset = 40;
            info.PayloadLength = total - 40;
            info.IsFragment = packet[6] == 44;  // fragment header: out of scope, dropped

            if ((info.Protocol == Ipv4.ProtocolTcp || info.Protocol == Ipv4.ProtocolUdp) && info.PayloadLength >= 4)
            {
                info.SourcePort = (packet[40] << 8) | packet[41];
                info.DestinationPort = (packet[42] << 8) | packet[43];
            }
            parsed = info;
            return true;
        }

        /// <summary>IPv6 + UDP, the datagram half of the tunnel.</summary>
        public static byte[] BuildUdp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, byte[] payload)
        {
            byte[] sourceBytes = source.GetAddressBytes();
            byte[] destinationBytes = destination.GetAddressBytes();
            int udpLength = 8 + payload.Length;
            int total = 40 + udpLength;
            var packet = new byte[total];

            packet[0] = 0x60;
            packet[4] = (byte)(udpLength >> 8);
            packet[5] = (byte)udpLength;
            packet[6] = Ipv4.ProtocolUdp;
            packet[7] = 64;
            Buffer.BlockCopy(sourceBytes, 0, packet, 8, 16);
            Buffer.BlockCopy(destinationBytes, 0, packet, 24, 16);

            int udp = 40;
            Write16(packet, udp, sourcePort);
            Write16(packet, udp + 2, destinationPort);
            Write16(packet, udp + 4, udpLength);
            Buffer.BlockCopy(payload, 0, packet, udp + 8, payload.Length);
            int checksum = UpperLayerChecksum(packet, 8, 24, Ipv4.ProtocolUdp, udp, udpLength);
            if (checksum == 0) checksum = 0xFFFF;
            Write16(packet, udp + 6, checksum);
            return packet;
        }

        /// <summary>
        /// Builds the refusal for one captured packet. Returns null when there is nothing
        /// sensible to send (ICMP, extension headers, a truncated segment).
        /// </summary>
        public static byte[] BuildReject(byte[] packet, int length)
        {
            IpPacket ip;
            if (!TryParse(packet, length, out ip)) return null;
            if (ip.Protocol == Ipv4.ProtocolTcp) return BuildRst(packet, length, ip);
            if (ip.Protocol == Ipv4.ProtocolUdp) return BuildPortUnreachable(packet, length, ip);
            return null;
        }

        private static byte[] BuildRst(byte[] packet, int length, IpPacket ip)
        {
            int tcpOffset = 40;
            if (ip.PayloadLength < 20) return null;

            int inSeq = Read32(packet, tcpOffset + 4);
            uint inAck = (uint)Read32(packet, tcpOffset + 8);
            int inFlags = packet[tcpOffset + 13];
            bool syn = (inFlags & 0x02) != 0;
            bool ack = (inFlags & 0x10) != 0;
            if (syn && !ack) { inAck = 0; }
            int seq = syn && !ack ? 0 : (int)inAck;
            int ackNumber = syn && !ack ? inSeq + 1 : 0;
            int flags = syn && !ack ? 0x14 : 0x04;         // RST|ACK, or bare RST

            var outPacket = new byte[40 + 20];
            outPacket[0] = 0x60;
            outPacket[4] = 0; outPacket[5] = 20;           // payload length
            outPacket[6] = 6;                              // TCP
            outPacket[7] = 64;
            Buffer.BlockCopy(ip.Destination.GetAddressBytes(), 0, outPacket, 8, 16);
            Buffer.BlockCopy(ip.Source.GetAddressBytes(), 0, outPacket, 24, 16);

            int t = 40;
            Write16(outPacket, t, ip.DestinationPort);
            Write16(outPacket, t + 2, ip.SourcePort);
            Write32(outPacket, t + 4, seq);
            Write32(outPacket, t + 8, ackNumber);
            outPacket[t + 12] = 0x50;                      // data offset 5, no options
            outPacket[t + 13] = (byte)flags;
            Write16(outPacket, t + 14, 0);                 // window
            int checksum = UpperLayerChecksum(outPacket, 8, 24, 6, t, 20);
            Write16(outPacket, t + 16, checksum);
            return outPacket;
        }

        private static byte[] BuildPortUnreachable(byte[] packet, int length, IpPacket ip)
        {
            int quoted = Math.Min(ip.TotalLength, 40 + 8);
            if (quoted < 40) return null;
            var outPacket = new byte[40 + 8 + quoted];
            outPacket[0] = 0x60;
            int payload = 8 + quoted;
            outPacket[4] = (byte)(payload >> 8); outPacket[5] = (byte)payload;
            outPacket[6] = ProtocolIcmpV6;
            outPacket[7] = 64;
            Buffer.BlockCopy(ip.Destination.GetAddressBytes(), 0, outPacket, 8, 16);
            Buffer.BlockCopy(ip.Source.GetAddressBytes(), 0, outPacket, 24, 16);

            int icmp = 40;
            outPacket[icmp] = 1;                           // destination unreachable
            outPacket[icmp + 1] = 4;                       // port unreachable
            Buffer.BlockCopy(packet, 0, outPacket, icmp + 8, quoted);
            int checksum = UpperLayerChecksum(outPacket, 8, 24, ProtocolIcmpV6, icmp, payload);
            Write16(outPacket, icmp + 2, checksum);
            return outPacket;
        }

        /// <summary>IPv6 pseudo header + upper-layer bytes, one's complement sum.</summary>
        private static int UpperLayerChecksum(byte[] packet, int sourceOffset, int destinationOffset,
            int nextHeader, int offset, int length)
        {
            long sum = 0;
            for (int i = 0; i < 16; i += 2)
            {
                sum += (packet[sourceOffset + i] << 8) | packet[sourceOffset + i + 1];
                sum += (packet[destinationOffset + i] << 8) | packet[destinationOffset + i + 1];
            }
            sum += (uint)length;
            sum += nextHeader;
            for (int i = 0; i < length; i += 2)
            {
                int high = packet[offset + i];
                int low = i + 1 < length ? packet[offset + i + 1] : 0;
                sum += (high << 8) | low;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (int)(~sum) & 0xFFFF;
        }

        public static uint ChecksumValue(byte[] packet, int offset, int length)
        {
            long sum = 0;
            for (int i = 0; i < length; i += 2)
            {
                int high = packet[offset + i];
                int low = i + 1 < length ? packet[offset + i + 1] : 0;
                sum += (high << 8) | low;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (uint)(~sum) & 0xFFFF;
        }

        private static void Write16(byte[] packet, int offset, int value)
        {
            packet[offset] = (byte)(value >> 8);
            packet[offset + 1] = (byte)value;
        }

        private static void Write32(byte[] packet, int offset, int value)
        {
            packet[offset] = (byte)(value >> 24);
            packet[offset + 1] = (byte)(value >> 16);
            packet[offset + 2] = (byte)(value >> 8);
            packet[offset + 3] = (byte)value;
        }

        private static int Read32(byte[] packet, int offset)
        {
            return (packet[offset] << 24) | (packet[offset + 1] << 16) | (packet[offset + 2] << 8) | packet[offset + 3];
        }
    }
}
