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

