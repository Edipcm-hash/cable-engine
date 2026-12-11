using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using Cable.Net;

namespace Cable.Tcp
{
    /// <summary>
    /// Drive the TCP terminator with synthetic packets. The hard part of the engine is this
    /// state machine, so it is tested offline: handshake, data both ways, out-of-order
    /// reassembly, duplicate ACKs, FIN and dial failure.
    /// </summary>
    internal sealed class TcpSelfTest
    {
        private sealed class FakeEgress : IEgress
        {
            public readonly List<byte[]> Sent = new List<byte[]>();
            public bool ShutdownCalled;
            public bool Closed;
            private Action<byte[], int> _onData;
            private Action _onClosed;
            private Action<string> _onError;

            public int Backlog { get { return 0; } }

            public void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError)
            {
                _onData = onData;
                _onClosed = onClosed;
                _onError = onError;
            }

            public void Send(byte[] data) { Sent.Add(data); }
            public void ShutdownSend() { ShutdownCalled = true; }
            public void Close() { Closed = true; }
            public void Push(string text)
            {
                byte[] data = Encoding.ASCII.GetBytes(text);
                if (_onData != null) _onData(data, data.Length);
            }
            public void RaiseClosed() { if (_onClosed != null) _onClosed(); }
            public string Text()
            {
                var builder = new StringBuilder();
                foreach (byte[] part in Sent) builder.Append(Encoding.ASCII.GetString(part));
                return builder.ToString();
            }
        }

        private sealed class FakeDialer : IDialer
        {
            public readonly FakeEgress Egress = new FakeEgress();
            public string Error;
            public string Name { get { return "fake"; } }
            public void Connect(IPAddress remote, int port, string host, DialCallback done)
            {
                if (Error != null) done(null, Error);
                else done(Egress, null);
            }
        }

        private sealed class FakeRouter : ITcpRouter
        {
            public IDialer Dialer;
            public IDialer Route(TcpSegment syn, out string host) { host = null; return Dialer; }
        }

        private readonly IPAddress _local = IPAddress.Parse("172.20.0.1");
        private readonly IPAddress _remote = IPAddress.Parse("1.2.3.4");
        private const int LocalPort = 50000;
        private const int RemotePort = 443;

        private readonly List<byte[]> _outgoing = new List<byte[]>();
        private TcpStack _stack;
        private FakeDialer _dialer;

        public void Run(Action<string, bool, string> check)
        {
            _stack = new TcpStack(_local, new FakeRouter { Dialer = _dialer = new FakeDialer() },
                delegate(byte[] packet) { lock (_outgoing) _outgoing.Add(packet); });

            const uint appIsn = 1000;
            _stack.HandlePacket(Syn(appIsn), 60);
            TcpSegment synAck = Last();
            check("tcp: SYN -> SYN-ACK", synAck != null && synAck.IsSyn && synAck.IsAck && synAck.AckNumber == appIsn + 1, null);
            check("tcp: SYN-ACK yönü", synAck != null && synAck.Source.Equals(_remote) && synAck.Destination.Equals(_local), null);

            uint serverIsn = synAck == null ? 0 : synAck.Seq;
            _outgoing.Clear();
            _stack.HandlePacket(Ack(appIsn + 1, serverIsn + 1), 40);

            _stack.HandlePacket(Data(appIsn + 1, serverIsn + 1, "hello"), 45);
            check("tcp: uygulama verisi egress'e gitti", _dialer.Egress.Text() == "hello", _dialer.Egress.Text());
            check("tcp: veri ACK'i gönderildi", Last() != null && Last().IsAck && Last().PayloadLength == 0, null);

            _outgoing.Clear();
            _dialer.Egress.Push("world");
            TcpSegment dataOut = Last();
            check("tcp: egress verisi uygulamaya segmentlendi",
                dataOut != null && dataOut.PayloadLength == 5 && dataOut.Seq == serverIsn + 1, null);

            _outgoing.Clear();
            _stack.HandlePacket(Data(appIsn + 7, serverIsn + 6, "XY"), 42);   // gap at appIsn+6
            check("tcp: sıra dışı veri teslim edilmedi", _dialer.Egress.Text() == "hello", _dialer.Egress.Text());
            check("tcp: sıra dışı için dup ACK", Last() != null && Last().IsAck && Last().PayloadLength == 0, null);

            _stack.HandlePacket(Data(appIsn + 6, serverIsn + 6, "1"), 42);
            check("tcp: sıra tamamlanınca teslim", _dialer.Egress.Text() == "hello1XY", _dialer.Egress.Text());

            _outgoing.Clear();
            _stack.HandlePacket(Fin(appIsn + 9, serverIsn + 6), 40);
            check("tcp: FIN egress'i kapatıyor", _dialer.Egress.ShutdownCalled, null);
            check("tcp: uygulama FIN -> FIN", HasFin(), null);

            _dialer.Egress.RaiseClosed();
            check("tcp: egress kapanması çökertmiyor", true, null);

            // dial failure must produce an ACK-bearing reset, otherwise the app hangs
            var failing = new FakeDialer { Error = "yok" };
            var failed = new TcpStack(_local, new FakeRouter { Dialer = failing },
                delegate(byte[] packet) { lock (_outgoing) _outgoing.Add(packet); });
            _outgoing.Clear();
            failed.HandlePacket(Syn(2000), 60);
            TcpSegment reset = Last();
            check("tcp: dial hatası -> ACK'li RST",
                reset != null && reset.IsRst && reset.IsAck && reset.AckNumber == 2001, null);

            // ---- IPv6: same state machine over the 40 byte header and the v6 pseudo header ----
            var local6 = IPAddress.Parse("fd00:cab1:e::1");
            var remote6 = IPAddress.Parse("2001:db8::2");
            var outgoing6 = new List<byte[]>();
            var dialer6 = new FakeDialer();
            var stack6 = new TcpStack(local6, new FakeRouter { Dialer = dialer6 },
                delegate(byte[] packet) { lock (outgoing6) outgoing6.Add(packet); });

            byte[] syn6 = TcpWire.Build(local6, LocalPort, remote6, RemotePort, 1000, 0, TcpFlags.Syn, 64240,
                TcpWire.SynOptions(1440, 7, true), null, 0);
            stack6.HandlePacket(syn6, syn6.Length);

            byte[] synAck6 = null;
            lock (outgoing6) { if (outgoing6.Count > 0) synAck6 = outgoing6[outgoing6.Count - 1]; }
            TcpSegment seg6 = null;
            bool parsed6 = synAck6 != null && TcpWire.TryParse(synAck6, synAck6.Length, out seg6);
            check("tcp6: SYN -> SYN-ACK", parsed6 && seg6.IsSyn && seg6.IsAck && seg6.AckNumber == 1001, null);
            check("tcp6: yön ve adresler",
                parsed6 && seg6.Source.Equals(remote6) && seg6.Destination.Equals(local6), null);
            check("tcp6: checksum geçerli", synAck6 != null && V6ChecksumOk(synAck6), null);
            check("tcp6: MSS 1220", parsed6 && seg6.Mss == 1220, null);

            byte[] data6 = TcpWire.Build(local6, LocalPort, remote6, RemotePort, 1001, seg6 == null ? 0 : seg6.Seq + 1,
                (byte)(TcpFlags.Ack | TcpFlags.Psh), 64240, null,
                Encoding.ASCII.GetBytes("v6"), 2);
            stack6.HandlePacket(data6, data6.Length);
            check("tcp6: uygulama verisi egress'e gitti", dialer6.Egress.Text() == "v6", dialer6.Egress.Text());
        }

        private static bool V6ChecksumOk(byte[] packet)
        {
            int offset = 40;
            int length = packet.Length - offset;
            long sum = 0;
            for (int i = 0; i < 16; i += 2)
            {
                sum += (packet[8 + i] << 8) | packet[9 + i];
                sum += (packet[24 + i] << 8) | packet[25 + i];
            }
            sum += length;
            sum += 6;
            for (int i = 0; i < length; i += 2)
            {
                int high = packet[offset + i];
                int low = i + 1 < length ? packet[offset + i + 1] : 0;
                sum += (high << 8) | low;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (sum & 0xFFFF) == 0xFFFF;
        }

        private bool HasFin()
        {
            lock (_outgoing)
            {
                foreach (byte[] packet in _outgoing)
                {
                    TcpSegment segment;
                    if (TcpWire.TryParse(packet, packet.Length, out segment) && segment.IsFin && segment.IsAck) return true;
                }
            }
            return false;
        }

        private TcpSegment Last()
        {
            byte[] packet;
            lock (_outgoing)
            {
                if (_outgoing.Count == 0) return null;
                packet = _outgoing[_outgoing.Count - 1];
            }
            TcpSegment segment;
            return TcpWire.TryParse(packet, packet.Length, out segment) ? segment : null;
        }

        private byte[] Syn(uint seq)
        {
            byte[] options = TcpWire.SynOptions(1460, 7, true);
            return TcpWire.Build(_local, LocalPort, _remote, RemotePort, seq, 0, TcpFlags.Syn, 64240, options, null, 0);
        }

        private byte[] Ack(uint seq, uint ack)
        {
            return TcpWire.Build(_local, LocalPort, _remote, RemotePort, seq, ack, TcpFlags.Ack, 64240, null, null, 0);
        }

        private byte[] Data(uint seq, uint ack, string text)
        {
            byte[] payload = Encoding.ASCII.GetBytes(text);
            return TcpWire.Build(_local, LocalPort, _remote, RemotePort, seq, ack,
                (byte)(TcpFlags.Ack | TcpFlags.Psh), 64240, null, payload, payload.Length);
        }

        private byte[] Fin(uint seq, uint ack)
        {
            return TcpWire.Build(_local, LocalPort, _remote, RemotePort, seq, ack,
                (byte)(TcpFlags.Fin | TcpFlags.Ack), 64240, null, null, 0);
        }
    }
}

