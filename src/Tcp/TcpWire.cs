using System;
using System.Net;
using System.Threading;
using Cable.Net;

namespace Cable.Tcp
{
    internal static class TcpFlags
    {
        public const byte Fin = 0x01;
        public const byte Syn = 0x02;
        public const byte Rst = 0x04;
        public const byte Psh = 0x08;
        public const byte Ack = 0x10;
    }

    internal sealed class TcpSegment
    {
        public IPAddress Source;
        public IPAddress Destination;
        public int SourcePort;
        public int DestinationPort;
        public uint Seq;
        public uint AckNumber;
        public byte Flags;
        public ushort Window;
        public int Mss = -1;
        public int WindowScale = -1;
        public bool SackPermitted;
        public int PayloadOffset;
        public int PayloadLength;

        public bool IsSyn { get { return (Flags & TcpFlags.Syn) != 0; } }
        public bool IsAck { get { return (Flags & TcpFlags.Ack) != 0; } }
        public bool IsFin { get { return (Flags & TcpFlags.Fin) != 0; } }
        public bool IsRst { get { return (Flags & TcpFlags.Rst) != 0; } }
    }

    /// <summary>IPv4 + TCP wire format: build a segment, parse one, checksum it.</summary>
    internal static class TcpWire
    {
        private static int _sequence = new Random().Next(1, 60000);

        public static byte[] Build(IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            uint sequence, uint acknowledgement, byte flags, ushort window, byte[] options, byte[] payload, int payloadLength)
        {
            return Build(source.GetAddressBytes(), destination.GetAddressBytes(), sourcePort, destinationPort,
                sequence, acknowledgement, flags, window, options, payload, payloadLength);
        }

        /// <summary>
        /// Same wire format, but the caller owns the address bytes. A tunnelled connection
        /// builds one packet per segment (and one per ACK); re-running GetAddressBytes for
        /// both ends on every packet was two throwaway arrays in the hottest path.
        /// </summary>
        public static byte[] Build(byte[] sourceBytes, byte[] destinationBytes, int sourcePort, int destinationPort,
            uint sequence, uint acknowledgement, byte flags, ushort window, byte[] options, byte[] payload, int payloadLength)
        {
            if (sourceBytes.Length == 16)
                return BuildV6(sourceBytes, destinationBytes, sourcePort, destinationPort,
                    sequence, acknowledgement, flags, window, options, payload, payloadLength);

            int tcpHeaderLength = 20 + (options == null ? 0 : options.Length);
            int total = 20 + tcpHeaderLength + payloadLength;
            byte[] packet = new byte[total];

            packet[0] = 0x45;
            packet[1] = 0;
            Ipv4.Store16(packet, 2, (ushort)total);
            Ipv4.Store16(packet, 4, NextId());
            Ipv4.Store16(packet, 6, 0x4000);
            packet[8] = 64;
            packet[9] = Ipv4.ProtocolTcp;
            Buffer.BlockCopy(sourceBytes, 0, packet, 12, 4);
            Buffer.BlockCopy(destinationBytes, 0, packet, 16, 4);
            Ipv4.Store16(packet, 10, Ipv4.Checksum(packet, 0, 20));

            int tcp = 20;
            Ipv4.Store16(packet, tcp, (ushort)sourcePort);
            Ipv4.Store16(packet, tcp + 2, (ushort)destinationPort);
            Store32(packet, tcp + 4, sequence);
            Store32(packet, tcp + 8, acknowledgement);
            packet[tcp + 12] = (byte)((tcpHeaderLength / 4) << 4);
            packet[tcp + 13] = flags;
            Ipv4.Store16(packet, tcp + 14, window);
            // checksum at tcp+16 stays zero for now
            if (options != null && options.Length > 0)
                Buffer.BlockCopy(options, 0, packet, tcp + 20, options.Length);
            if (payloadLength > 0 && payload != null)
                Buffer.BlockCopy(payload, 0, packet, tcp + tcpHeaderLength, payloadLength);

            ushort checksum = UpperChecksum(sourceBytes, destinationBytes, packet, tcp, tcpHeaderLength + payloadLength);
            Ipv4.Store16(packet, tcp + 16, checksum);
            return packet;
        }

        private static byte[] BuildV6(byte[] sourceBytes, byte[] destinationBytes, int sourcePort, int destinationPort,
            uint sequence, uint acknowledgement, byte flags, ushort window, byte[] options, byte[] payload, int payloadLength)
        {
            int tcpHeaderLength = 20 + (options == null ? 0 : options.Length);
            int tcpLength = tcpHeaderLength + payloadLength;
            int total = 40 + tcpLength;
            byte[] packet = new byte[total];

            packet[0] = 0x60;
            packet[4] = (byte)(tcpLength >> 8);
            packet[5] = (byte)tcpLength;
            packet[6] = Ipv4.ProtocolTcp;
            packet[7] = 64;
            Buffer.BlockCopy(sourceBytes, 0, packet, 8, 16);
            Buffer.BlockCopy(destinationBytes, 0, packet, 24, 16);

            int tcp = 40;
            Ipv4.Store16(packet, tcp, (ushort)sourcePort);
            Ipv4.Store16(packet, tcp + 2, (ushort)destinationPort);
            Store32(packet, tcp + 4, sequence);
            Store32(packet, tcp + 8, acknowledgement);
            packet[tcp + 12] = (byte)((tcpHeaderLength / 4) << 4);
            packet[tcp + 13] = flags;
            Ipv4.Store16(packet, tcp + 14, window);
            if (options != null && options.Length > 0)
                Buffer.BlockCopy(options, 0, packet, tcp + 20, options.Length);
            if (payloadLength > 0 && payload != null)
                Buffer.BlockCopy(payload, 0, packet, tcp + tcpHeaderLength, payloadLength);

            Ipv4.Store16(packet, tcp + 16, UpperChecksum(sourceBytes, destinationBytes, packet, tcp, tcpLength));
            return packet;
        }

        public static byte[] SynOptions(int mss, int windowScale, bool sack)
        {
            // MSS(4) + WS(3) + NOP(1) + SACK permitted(2) + NOP NOP
            byte[] options = new byte[12];
            options[0] = 2; options[1] = 4; options[2] = (byte)(mss >> 8); options[3] = (byte)mss;
            options[4] = 3; options[5] = 3; options[6] = (byte)windowScale;
            options[7] = 1;
            options[8] = 4; options[9] = 2;
            options[10] = 1; options[11] = 1;
            return options;
        }

        public static bool TryParse(byte[] packet, int length, out TcpSegment segment)
        {
            segment = null;
            IpPacket ip;
            if (!Ipv4.TryParse(packet, length, out ip) && !Ipv6.TryParse(packet, length, out ip)) return false;
            if (ip.Protocol != Ipv4.ProtocolTcp) return false;
            if (ip.IsFragment) return false;
            int offset = ip.PayloadOffset;
            if (ip.PayloadLength < 20) return false;

            var parsed = new TcpSegment();
            parsed.Source = ip.Source;
            parsed.Destination = ip.Destination;
            parsed.SourcePort = (packet[offset] << 8) | packet[offset + 1];
            parsed.DestinationPort = (packet[offset + 2] << 8) | packet[offset + 3];
            parsed.Seq = Load32(packet, offset + 4);
            parsed.AckNumber = Load32(packet, offset + 8);
            int headerLength = (packet[offset + 12] >> 4) * 4;
            parsed.Flags = packet[offset + 13];
            parsed.Window = (ushort)((packet[offset + 14] << 8) | packet[offset + 15]);
            parsed.PayloadOffset = offset + headerLength;
            parsed.PayloadLength = ip.PayloadLength - headerLength;
            if (parsed.PayloadLength < 0) return false;

            int optionOffset = offset + 20;
            int optionEnd = offset + headerLength;
            while (optionOffset < optionEnd)
            {
                byte kind = packet[optionOffset];
                if (kind == 0) break;
                if (kind == 1) { optionOffset++; continue; }
                if (optionOffset + 1 >= optionEnd) break;
                int optionLength = packet[optionOffset + 1];
                if (optionLength < 2 || optionOffset + optionLength > optionEnd) break;
                if (kind == 2 && optionLength == 4)
                {
                    parsed.Mss = (packet[optionOffset + 2] << 8) | packet[optionOffset + 3];
                }
                else if (kind == 3 && optionLength == 3)
                {
                    parsed.WindowScale = packet[optionOffset + 2];
                }
                else if (kind == 4 && optionLength == 2)
                {
                    parsed.SackPermitted = true;
                }
                optionOffset += optionLength;
            }

            segment = parsed;
            return true;
        }

        /// <summary>TCP checksum over the IPv4 or IPv6 pseudo header, chosen by address length.</summary>
        private static ushort UpperChecksum(byte[] source, byte[] destination, byte[] packet, int tcpOffset, int tcpLength)
        {
            int sum = 0;
            if (source.Length == 16)
            {
                for (int i = 0; i < 16; i += 2)
                {
                    sum += (source[i] << 8) | source[i + 1];
                    sum += (destination[i] << 8) | destination[i + 1];
                }
                sum += (tcpLength >> 16) + (tcpLength & 0xFFFF);
                sum += Ipv4.ProtocolTcp;
            }
            else
            {
                sum += (source[0] << 8) + source[1];
                sum += (source[2] << 8) + source[3];
                sum += (destination[0] << 8) + destination[1];
                sum += (destination[2] << 8) + destination[3];
                sum += Ipv4.ProtocolTcp;
                sum += tcpLength;
            }
            int end = tcpOffset + tcpLength;
            int i2 = tcpOffset;
            for (; i2 + 1 < end; i2 += 2) sum += (packet[i2] << 8) | packet[i2 + 1];
            if (i2 < end) sum += packet[i2] << 8;
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private static ushort NextId()
        {
            return (ushort)Interlocked.Increment(ref _sequence);
        }

        public static uint Load32(byte[] data, int offset)
        {
            return ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16) |
                   ((uint)data[offset + 2] << 8) | data[offset + 3];
        }

        public static void Store32(byte[] data, int offset, uint value)
        {
            data[offset] = (byte)(value >> 24);
            data[offset + 1] = (byte)(value >> 16);
            data[offset + 2] = (byte)(value >> 8);
            data[offset + 3] = (byte)value;
        }

        public static int Compare(uint left, uint right)
        {
            int difference = (int)(left - right);
            return difference < 0 ? -1 : difference > 0 ? 1 : 0;
        }
    }
}
