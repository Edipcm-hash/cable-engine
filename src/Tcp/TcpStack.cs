using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using Cable.Net;
using System.Net.Sockets;

namespace Cable.Tcp
{
    internal interface ITcpRouter
    {
        /// <summary>Picks the egress dialer for a fresh connection; may also supply a CONNECT host.</summary>
        IDialer Route(TcpSegment syn, out string host);
    }

    /// <summary>
    /// Dispatches TCP packets captured from the TUN to their connection. Owns the connection
    /// table and the 100 ms timer that drives retransmission and TIME_WAIT.
    /// </summary>
    internal sealed class TcpStack
    {
        private readonly object _gate = new object();
        private readonly Dictionary<string, TcpConnection> _connections = new Dictionary<string, TcpConnection>(StringComparer.Ordinal);
        private readonly IPAddress _localAddress;
        private readonly IPAddress _localV6;
        private readonly ITcpRouter _router;
        private readonly Action<byte[]> _send;

        public Action<string> LogSink;
        public long PacketsHandled;
        public long ConnectionsOpened;

        public TcpStack(IPAddress localAddress, ITcpRouter router, Action<byte[]> send)
            : this(localAddress, null, router, send)
        {
        }

        public TcpStack(IPAddress localAddress, IPAddress localV6, ITcpRouter router, Action<byte[]> send)
        {
            _localAddress = localAddress;
            _localV6 = localV6;
            _router = router;
            _send = send;
        }

        public int Count { get { lock (_gate) { return _connections.Count; } } }

        public void HandlePacket(byte[] packet, int length)
        {
            TcpSegment segment;
            if (!TcpWire.TryParse(packet, length, out segment)) return;
            // The TUN hands us packets the host SENT: source is one of our adapter addresses.
            bool isV6 = segment.Source.AddressFamily == AddressFamily.InterNetworkV6;
            if (!segment.Source.Equals(_localAddress) && !(isV6 && _localV6 != null && segment.Source.Equals(_localV6))) return;

            string key = segment.Destination + ":" + segment.DestinationPort + ":" + segment.SourcePort;
            TcpConnection connection = null;
            lock (_gate) { _connections.TryGetValue(key, out connection); }

            if (connection == null)
            {
                if (!segment.IsSyn || segment.IsAck)
                {
                    SendResetFor(segment);
                    return;
                }
                string host = null;
                IDialer dialer = _router == null ? null : _router.Route(segment, out host);
                if (dialer == null)
                {
                    SendResetFor(segment);
                    return;
                }
                IPAddress local = isV6 && _localV6 != null ? _localV6 : _localAddress;
                connection = new TcpConnection(this, local, segment.Destination,
                    segment.SourcePort, segment.DestinationPort, dialer, host);
                lock (_gate) { _connections[key] = connection; }
                Interlocked.Increment(ref ConnectionsOpened);
                connection.OnSyn(segment);
            }
            else
            {
                connection.OnSegment(packet, segment);
            }
            Interlocked.Increment(ref PacketsHandled);
        }

        private void SendResetFor(TcpSegment segment)
        {
            uint ack = segment.Seq + (uint)segment.PayloadLength + (segment.IsSyn ? 1u : 0u) + (segment.IsFin ? 1u : 0u);
            byte[] packet = TcpWire.Build(_localAddress, segment.SourcePort, segment.Destination, segment.DestinationPort,
                segment.AckNumber == 0 ? 0 : segment.AckNumber, ack, (byte)(TcpFlags.Rst | TcpFlags.Ack), 0, null, null, 0);
            _send(packet);
        }

        public void SendPacket(byte[] packet)
        {
            _send(packet);
        }

        public void Tick()
        {
            DateTime now = DateTime.UtcNow;
            List<TcpConnection> snapshot;
            lock (_gate)
            {
                snapshot = new List<TcpConnection>(_connections.Values);
            }
            foreach (TcpConnection connection in snapshot)
            {
                try { connection.Tick(now); }
                catch (Exception ex) { Log("tick: " + ex.Message); }
            }
            List<string> remove = null;
            foreach (TcpConnection connection in snapshot)
            {
                if (connection.IsClosed)
                {
                    if (remove == null) remove = new List<string>();
                    remove.Add(connection.Key);
                }
            }
            if (remove != null)
            {
                lock (_gate)
                {
                    foreach (string key in remove)
                    {
                        TcpConnection existing;
                        if (_connections.TryGetValue(key, out existing) && existing.IsClosed) _connections.Remove(key);
                    }
                }
            }
        }

        public void Remove(TcpConnection connection)
        {
            lock (_gate)
            {
                TcpConnection existing;
                if (_connections.TryGetValue(connection.Key, out existing) && ReferenceEquals(existing, connection))
                    _connections.Remove(connection.Key);
            }
        }

        public void CloseAll()
        {
            List<TcpConnection> snapshot;
            lock (_gate)
            {
                snapshot = new List<TcpConnection>(_connections.Values);
                _connections.Clear();
            }
            foreach (TcpConnection connection in snapshot)
            {
                try { connection.Tick(DateTime.UtcNow.AddDays(1)); } catch { }
            }
        }

        public void Log(string message)
        {
            Action<string> sink = LogSink;
            if (sink != null) sink(message);
        }

        public List<TcpConnection> Snapshot()
        {
            lock (_gate) { return new List<TcpConnection>(_connections.Values); }
        }
    }
}



