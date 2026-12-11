using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using Cable.Net;

namespace Cable.Tcp
{
    /// <summary>
    /// The app-facing half of one tunnelled TCP connection. We play the server: the app's
    /// SYN is answered with our SYN-ACK once the egress dial succeeds, data is copied to the
    /// egress and acknowledged, and egress bytes are segmented back with a retransmission
    /// timer. The app link is local, so its losses only mean memory pressure here, never a
    /// congested path.
    /// </summary>
    internal sealed class TcpConnection
    {
        private const int ReceiveCapacity = 512 * 1024;
        private const int OutOfOrderCapacity = 65536;
        private const int WindowScale = 7;
        private const int MaxRetries = 8;

        private enum State { Dialing, SynAckSent, Established, TimeWait, Closed }

        private sealed class Segment
        {
            public uint Seq;
            public byte[] Data;
            public DateTime SentAt;
            public int Retries;
        }

        private readonly object _gate = new object();
        private readonly TcpStack _stack;
        private readonly IPAddress _remoteAddress;
        private readonly byte[] _localBytes;
        private readonly byte[] _remoteBytes;
        private readonly int _localPort;
        private readonly int _remotePort;
        private readonly IDialer _dialer;
        private readonly string _host;

        private IEgress _egress;
        private State _state = State.Dialing;
        private bool _appFinReceived;
        private bool _dialStarted;
        private bool _finSent;
        private bool _egressClosed;

        private uint _myIsn;
        private uint _myNext;
        private uint _myUna;
        private uint _theirNext;
        private int _mss = 1240;
        private int _theirScale;
        private uint _theirWindow = 65535;
        private ushort _lastAdvertised;
        private bool _scaleApplied;

        private readonly List<Segment> _unacked = new List<Segment>();
        private readonly Queue<byte[]> _sendQueue = new Queue<byte[]>();
        private int _sendOffset;
        private readonly SortedDictionary<uint, byte[]> _outOfOrder = new SortedDictionary<uint, byte[]>();
        private int _outOfOrderBytes;

        private double _srtt;
        private double _rto = 400;
        private int _duplicateAcks;
        private DateTime _lastReceive;
        private DateTime _timeWaitUntil;

        public long BytesUp;
        public long BytesDown;
        public string Host = "";
        public string DialerName = "";

        public TcpConnection(TcpStack stack, IPAddress localAddress, IPAddress remoteAddress, int localPort, int remotePort,
            IDialer dialer, string host)
        {
            _stack = stack;
            _remoteAddress = remoteAddress;
            _localBytes = localAddress.GetAddressBytes();
            _remoteBytes = remoteAddress.GetAddressBytes();
            // IPv6 drops the MSS by 20 bytes: the header is twice the size and the floor is 1280.
            _mss = _localBytes.Length == 16 ? 1220 : 1240;
            _localPort = localPort;
            _remotePort = remotePort;
            _dialer = dialer;
            _host = host ?? "";
            Host = _host;
            DialerName = dialer == null ? "?" : dialer.Name;
            _lastReceive = DateTime.UtcNow;
            _myIsn = RandomUInt();
            _myNext = _myIsn;
            _myUna = _myIsn;
        }

        public string Key { get { return _remoteAddress + ":" + _remotePort + ":" + _localPort; } }
        public IPAddress RemoteAddress { get { return _remoteAddress; } }
        public int RemotePort { get { return _remotePort; } }
        public int LocalPort { get { return _localPort; } }
        public bool IsClosed { get { lock (_gate) { return _state == State.Closed; } } }
        public bool IsEstablished { get { lock (_gate) { return _state == State.Established || _state == State.TimeWait; } } }

        private static readonly object RngGate = new object();
        private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();
        private static readonly byte[] IsnScratch = new byte[4];

        private static uint RandomUInt()
        {
            lock (RngGate)
            {
                Rng.GetBytes(IsnScratch);
                return (uint)((IsnScratch[0] << 24) | (IsnScratch[1] << 16) | (IsnScratch[2] << 8) | IsnScratch[3]);
            }
        }

        // ------------------------------------------------------------- app side --
        public void OnSyn(TcpSegment syn)
        {
            bool startDial = false;
            bool repeatSynAck = false;
            lock (_gate)
            {
                _lastReceive = DateTime.UtcNow;
                if (_state == State.Closed) return;
                if (_state == State.Dialing && !_dialStarted)
                {
                    startDial = true;
                    _dialStarted = true;
                    _theirNext = syn.Seq + 1;
                    if (syn.Mss > 0 && syn.Mss < _mss) _mss = syn.Mss;
                    if (syn.WindowScale >= 0 && syn.WindowScale <= 14) _theirScale = syn.WindowScale;
                    _theirWindow = syn.Window;
                }
                else
                {
                    // retransmitted SYN (usually our SYN-ACK was lost): repeat it
                    repeatSynAck = true;
                }
            }
            if (startDial) StartDial();
            else if (repeatSynAck) SendSynAck();
        }

        private void StartDial()
        {
            try { _dialer.Connect(_remoteAddress, _remotePort, _host, OnDialComplete); }
            catch (Exception ex) { OnDialComplete(null, ex.Message); }
        }

        private void OnDialComplete(IEgress egress, string error)
        {
            if (egress == null)
            {
                _stack.Log("dial failed " + _remoteAddress + ":" + _remotePort + " via " + DialerName + ": " + error);
                lock (_gate)
                {
                    if (_state == State.Closed) return;
                    _state = State.Closed;
                }
                SendReset();
                _stack.Remove(this);
                return;
            }

            lock (_gate)
            {
                if (_state == State.Closed) { egress.Close(); return; }
                _egress = egress;
            }
            egress.Bind(OnEgressData, OnEgressClosed, OnEgressError);
            SendSynAck();
        }

        private void SendSynAck()
        {
            lock (_gate)
            {
                if (_state == State.Closed || _egress == null) return;
                if (_state == State.Established || _state == State.TimeWait) return;
                _state = State.SynAckSent;
                _myNext = _myIsn + 1;
                _myUna = _myIsn;
                _lastAdvertised = WindowLocked();
                byte[] options = TcpWire.SynOptions(_mss, WindowScale, true);
                byte[] packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                    _myIsn, _theirNext, (byte)(TcpFlags.Syn | TcpFlags.Ack), _lastAdvertised, options, null, 0);
                _stack.SendPacket(packet);
            }
        }

        private ushort WindowLocked()
        {
            int backlog = _egress == null ? 0 : _egress.Backlog;
            int free = ReceiveCapacity - backlog;
            if (free < 0) free = 0;
            int scaled = free >> WindowScale;
            return (ushort)(scaled > 65535 ? 65535 : scaled);
        }

        private void SendAckLocked()
        {
            ushort window = WindowLocked();
            _lastAdvertised = window;
            byte[] packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                _myNext, _theirNext, TcpFlags.Ack, window, null, null, 0);
            _stack.SendPacket(packet);
        }

        private void SendReset()
        {
            uint seq, ack;
            lock (_gate) { seq = _myNext; ack = _theirNext; }
            // An ACK-bearing reset is the only one Windows accepts while the app is still in
            // SYN_SENT; without it the app hangs until its own timeout.
            byte flags = ack > 0 ? (byte)(TcpFlags.Rst | TcpFlags.Ack) : TcpFlags.Rst;
            byte[] packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                ack > 0 ? seq : 0, ack, flags, 0, null, null, 0);
            _stack.SendPacket(packet);
        }

        public void OnSegment(byte[] packet, TcpSegment segment)
        {
            bool flush = false;
            bool ack = false;
            bool repeatSynAck = false;
            Segment fastRetransmit = null;

            lock (_gate)
            {
                if (_state == State.Closed) return;
                _lastReceive = DateTime.UtcNow;

                if (segment.IsRst)
                {
                    _stack.Log("app RST #" + _localPort + " flags=" + segment.Flags);
                    _state = State.Closed;
                    IEgress egress = _egress;
                    _egress = null;
                    if (egress != null) egress.Close();
                    return;
                }

                if (segment.IsSyn && !segment.IsAck)
                {
                    repeatSynAck = _state != State.Dialing;
                }
                else if (segment.IsAck)
                {
                    if (_state == State.SynAckSent && TcpWire.Compare(segment.AckNumber, _myIsn + 1) >= 0)
                        _state = State.Established;

                    if (_scaleApplied) _theirWindow = (uint)segment.Window << _theirScale;
                    else { _theirWindow = segment.Window; _scaleApplied = true; }

                    uint ackNumber = segment.AckNumber;
                    if (TcpWire.Compare(ackNumber, _myUna) > 0 && TcpWire.Compare(ackNumber, _myNext) <= 0)
                    {
                        AckBytesLocked(ackNumber);
                        _duplicateAcks = 0;
                        flush = true;
                    }
                    else if (ackNumber == _myUna && segment.PayloadLength == 0 && _unacked.Count > 0)
                    {
                        _duplicateAcks++;
                        if (_duplicateAcks == 3)
                        {
                            _duplicateAcks = 0;
                            fastRetransmit = _unacked[0];
                        }
                    }

                    if (segment.PayloadLength > 0)
                    {
                        ack = true;
                        ReceiveLocked(packet, segment);
                    }

                    if (segment.IsFin && TcpWire.Compare(segment.Seq + (uint)segment.PayloadLength, _theirNext) >= 0)
                    {
                        _theirNext = segment.Seq + (uint)segment.PayloadLength + 1;
                        _appFinReceived = true;
                        ack = true;
                        IEgress egress = _egress;
                        if (egress != null) egress.ShutdownSend();
                    }

                    MaybeFinishLocked();
                }
            }

            if (repeatSynAck) SendSynAck();
            if (fastRetransmit != null) Transmit(fastRetransmit);
            if (flush) FlushSendQueue();
            if (ack && !IsClosed) { lock (_gate) { if (_state != State.Closed) SendAckLocked(); } }
        }

        private void AckBytesLocked(uint ack)
        {
            while (_unacked.Count > 0)
            {
                Segment first = _unacked[0];
                uint end = first.Seq + (uint)first.Data.Length;
                if (TcpWire.Compare(end, ack) > 0) break;
                if (first.Retries == 0)
                {
                    double sample = (DateTime.UtcNow - first.SentAt).TotalMilliseconds;
                    if (sample > 0 && sample < 60000)
                    {
                        _srtt = _srtt <= 0 ? sample : _srtt * 0.875 + sample * 0.125;
                        _rto = Math.Max(200, Math.Min(4000, _srtt * 2 + 50));
                    }
                }
                _unacked.RemoveAt(0);
            }
            if (TcpWire.Compare(ack, _myUna) > 0) _myUna = ack;
        }

        private void ReceiveLocked(byte[] packet, TcpSegment segment)
        {
            uint seq = segment.Seq;
            int skip = 0;
            if (TcpWire.Compare(seq, _theirNext) < 0)
            {
                uint behind = _theirNext - seq;
                if (behind >= (uint)segment.PayloadLength) return;
                skip = (int)behind;
            }
            else if (TcpWire.Compare(seq, _theirNext) > 0)
            {
                StoreOutOfOrderLocked(packet, segment);
                return;
            }

            int available = segment.PayloadLength - skip;
            if (!DeliverLocked(packet, segment.PayloadOffset + skip, available)) return;
            _theirNext += (uint)available;
            BytesUp += available;

            while (_outOfOrder.Count > 0)
            {
                byte[] pending;
                if (!_outOfOrder.TryGetValue(_theirNext, out pending)) break;
                _outOfOrder.Remove(_theirNext);
                _outOfOrderBytes -= pending.Length;
                if (!DeliverLocked(pending, 0, pending.Length)) break;
                _theirNext += (uint)pending.Length;
                BytesUp += pending.Length;
            }
        }

        private void StoreOutOfOrderLocked(byte[] packet, TcpSegment segment)
        {
            if (_outOfOrderBytes + segment.PayloadLength > OutOfOrderCapacity) return;
            if (_outOfOrder.ContainsKey(segment.Seq)) return;
            byte[] data = new byte[segment.PayloadLength];
            Buffer.BlockCopy(packet, segment.PayloadOffset, data, 0, segment.PayloadLength);
            _outOfOrder[segment.Seq] = data;
            _outOfOrderBytes += data.Length;
        }

        private bool DeliverLocked(byte[] source, int offset, int length)
        {
            if (length <= 0) return true;
            IEgress egress = _egress;
            if (egress == null) return false;
            if (egress.Backlog > ReceiveCapacity) return false;
            byte[] data = new byte[length];
            Buffer.BlockCopy(source, offset, data, 0, length);
            egress.Send(data);
            return true;
        }

        // ----------------------------------------------------------- egress side --
        private void OnEgressData(byte[] data, int length)
        {
            if (length <= 0) return;
            byte[] copy = new byte[length];
            Buffer.BlockCopy(data, 0, copy, 0, length);
            lock (_gate)
            {
                if (_state == State.Closed) return;
                _sendQueue.Enqueue(copy);
            }
            FlushSendQueue();
        }

        private void OnEgressClosed()
        {
            lock (_gate)
            {
                _egressClosed = true;
                MaybeFinishLocked();
            }
            FlushSendQueue();
        }

        private void OnEgressError(string error)
        {
            _stack.Log("egress error " + _remoteAddress + ":" + _remotePort + ": " + error);
            lock (_gate)
            {
                if (_state == State.Closed) return;
                _state = State.Closed;
            }
            SendReset();
            _stack.Remove(this);
            IEgress egress = _egress;
            _egress = null;
            if (egress != null) egress.Close();
        }

        public void FlushSendQueue()
        {
            lock (_gate)
            {
                if (_state == State.Closed || _state == State.Dialing) return;
                while (_sendQueue.Count > 0)
                {
                    uint inFlight = _myNext - _myUna;
                    if (inFlight >= _theirWindow) break;
                    uint allowed = _theirWindow - inFlight;
                    byte[] head = _sendQueue.Peek();
                    int available = head.Length - _sendOffset;
                    int take = Math.Min(_mss, available);
                    if (take > (int)allowed) take = (int)allowed;
                    if (take <= 0) break;

                    byte[] piece = new byte[take];
                    Buffer.BlockCopy(head, _sendOffset, piece, 0, take);
                    _sendOffset += take;
                    if (_sendOffset >= head.Length)
                    {
                        _sendQueue.Dequeue();
                        _sendOffset = 0;
                    }

                    var segment = new Segment();
                    segment.Seq = _myNext;
                    segment.Data = piece;
                    segment.SentAt = DateTime.UtcNow;
                    _unacked.Add(segment);

                    ushort window = WindowLocked();
                    _lastAdvertised = window;
                    byte[] packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                        _myNext, _theirNext, (byte)(TcpFlags.Ack | TcpFlags.Psh), window, null, piece, piece.Length);
                    _myNext += (uint)take;
                    BytesDown += take;
                    _stack.SendPacket(packet);
                }
                MaybeFinishLocked();
            }
        }

        private void MaybeFinishLocked()
        {
            if (_state == State.Closed || _state == State.Dialing) return;
            if (!_finSent && _sendQueue.Count == 0 && (_egressClosed || _appFinReceived))
            {
                _finSent = true;
                byte[] packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                    _myNext, _theirNext, (byte)(TcpFlags.Fin | TcpFlags.Ack), WindowLocked(), null, null, 0);
                _myNext++;
                _stack.SendPacket(packet);
            }
            if (_finSent && _appFinReceived && _unacked.Count == 0 && TcpWire.Compare(_myUna, _myNext) >= 0 &&
                _state == State.Established)
            {
                _state = State.TimeWait;
                _timeWaitUntil = DateTime.UtcNow.AddSeconds(30);
                IEgress egress = _egress;
                _egress = null;
                if (egress != null) egress.Close();
            }
        }

        // ---------------------------------------------------------------- timer --
        public void Tick(DateTime now)
        {
            bool remove = false;
            Segment retransmit = null;
            lock (_gate)
            {
                if (_state == State.Closed) remove = true;
                else if (_state == State.TimeWait && now >= _timeWaitUntil) { _state = State.Closed; remove = true; }
                else if (_state == State.Established && _unacked.Count > 0)
                {
                    Segment first = _unacked[0];
                    if ((now - first.SentAt).TotalMilliseconds > _rto)
                    {
                        if (first.Retries >= MaxRetries) { _state = State.Closed; remove = true; }
                        else
                        {
                            retransmit = first;
                            _rto = Math.Min(_rto * 2, 4000);
                        }
                    }
                }
                else if (_state == State.Established && (now - _lastReceive).TotalSeconds > 300)
                {
                    _state = State.Closed;
                    remove = true;
                }
            }

            if (remove)
            {
                if (retransmit == null) SendReset();
                _stack.Remove(this);
                return;
            }
            if (retransmit != null) Transmit(retransmit);
            FlushSendQueue();
        }

        private void Transmit(Segment segment)
        {
            byte[] packet;
            lock (_gate)
            {
                if (_state == State.Closed) return;
                segment.SentAt = DateTime.UtcNow;
                segment.Retries++;
                packet = TcpWire.Build(_remoteBytes, _localBytes, _remotePort, _localPort,
                    segment.Seq, _theirNext, (byte)(TcpFlags.Ack | TcpFlags.Psh),
                    WindowLocked(), null, segment.Data, segment.Data.Length);
            }
            _stack.SendPacket(packet);
        }
    }
}


