using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Cable.Dns;

namespace Cable.Net
{
    /// <summary>
    /// UDP through the tunnel. DNS (:53) is answered locally from the DoH resolver so the
    /// poisoned ISP answer never reaches an app. Everything else is forwarded:
    ///   WARP mode  - source is rewritten to the WARP address and the packet goes into WG;
    ///                replies are mapped back and injected as if they came from the peer.
    ///   DPI mode   - a real socket bound to the physical adapter carries the flow (UDP
    ///                cannot go through the fragmenting proxy).
    /// </summary>
    internal sealed class UdpRelay : IDisposable
    {
        private sealed class Flow
        {
            public IPAddress Remote;
            public IPAddress LocalAddress;
            public int RemotePort;
            public int AppPort;
            public int WarpPort;
            public Socket Socket;
            public byte[] Buffer;
            public DateTime LastUsed;
        }

        private readonly object _gate = new object();
        private readonly IPAddress _tunnelAddress;
        private readonly IPAddress _warpAddress;
        private readonly IPAddress _warpAddressV6;
        private readonly PhysicalInterface _physical;
        private readonly Action<byte[]> _inject;
        private readonly Action<byte[], int> _toWarp;
        private readonly DnsResolver _dns;
        private readonly Dictionary<string, Flow> _flows = new Dictionary<string, Flow>(StringComparer.Ordinal);
        private readonly Dictionary<int, Flow> _byWarpPort = new Dictionary<int, Flow>();
        private int _nextWarpPort = 40000;
        private volatile bool _running = true;

        public long DnsAnswered;
        public long FlowsOpened;
        public long PacketsUp;
        public long PacketsDown;

        public UdpRelay(IPAddress tunnelAddress, IPAddress warpAddress, IPAddress warpAddressV6, PhysicalInterface physical,
            Action<byte[]> inject, Action<byte[], int> toWarp, DnsResolver dns)
        {
            _tunnelAddress = tunnelAddress;
            _warpAddress = warpAddress;
            _warpAddressV6 = warpAddressV6;
            _physical = physical;
            _inject = inject;
            _toWarp = toWarp;
            _dns = dns;
        }

        public bool IsDnsServer(int port) { return port == 53; }

        // ------------------------------------------------------------- from TUN --
        public void HandleFromTun(byte[] packet, int length, IpPacket ip)
        {
            if (ip.PayloadLength < 8) return;
            int payloadOffset = ip.PayloadOffset + 8;
            int payloadLength = ip.PayloadLength - 8;
            if (payloadLength <= 0) return;

            if (ip.DestinationPort == 53)
            {
                AnswerDns(packet, payloadOffset, payloadLength, ip);
                return;
            }

            if (_warpAddress != null || _warpAddressV6 != null)
            {
                ForwardToWarp(packet, payloadOffset, payloadLength, ip);
                return;
            }
            ForwardDirect(packet, payloadOffset, payloadLength, ip);
        }

        private void AnswerDns(byte[] packet, int payloadOffset, int payloadLength, IpPacket ip)
        {
            // Never block the TUN reader here: resolving means an HTTPS request that itself
            // travels through this same tunnel, so waiting on this thread would deadlock.
            byte[] query = new byte[payloadLength];
            Buffer.BlockCopy(packet, payloadOffset, query, 0, payloadLength);
            IPAddress clientAddress = ip.Source;
            int clientPort = ip.SourcePort;
            IPAddress server = ip.Destination;
            int serverPort = ip.DestinationPort;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string domain;
                byte[] response = _dns.Resolve(query, query.Length, out domain);
                if (response == null)
                {
                    int id = DnsWire.ReadId(query, query.Length);
                    response = DnsWire.BuildServFail(query, query.Length, id);
                }
                Interlocked.Increment(ref DnsAnswered);
                byte[] reply = BuildUdp(server, serverPort, clientAddress, clientPort, response);
                _inject(reply);
            });
        }

        private void ForwardToWarp(byte[] packet, int payloadOffset, int payloadLength, IpPacket ip)
        {
            bool v6Flow = ip.Destination.AddressFamily == AddressFamily.InterNetworkV6;
            if (v6Flow && _warpAddressV6 == null) return;   // WARP assigned no v6 address
            string key = ip.SourcePort + "|" + ip.Destination + "|" + ip.DestinationPort;
            Flow flow;
            lock (_gate) { _flows.TryGetValue(key, out flow); }
            if (flow == null)
            {
                flow = new Flow();
                flow.Remote = ip.Destination;
                flow.RemotePort = ip.DestinationPort;
                flow.AppPort = ip.SourcePort;
                flow.LastUsed = DateTime.UtcNow;
                lock (_gate)
                {
                    do { _nextWarpPort++; if (_nextWarpPort > 60000) _nextWarpPort = 40000; }
                    while (_byWarpPort.ContainsKey(_nextWarpPort));
                    flow.WarpPort = _nextWarpPort;
                    _flows[key] = flow;
                    _byWarpPort[flow.WarpPort] = flow;
                }
                Interlocked.Increment(ref FlowsOpened);
            }

            flow.LastUsed = DateTime.UtcNow;
            byte[] payload = new byte[payloadLength];
            Buffer.BlockCopy(packet, payloadOffset, payload, 0, payloadLength);
            IPAddress source = v6Flow ? _warpAddressV6 : _warpAddress;
            byte[] outgoing = BuildUdp(source, flow.WarpPort, flow.Remote, flow.RemotePort, payload);
            if (_toWarp != null)
            {
                _toWarp(outgoing, outgoing.Length);
                Interlocked.Increment(ref PacketsUp);
            }
        }

        private void ForwardDirect(byte[] packet, int payloadOffset, int payloadLength, IpPacket ip)
        {
            string key = ip.SourcePort + "|" + ip.Destination + "|" + ip.DestinationPort;
            Flow flow;
            lock (_gate) { _flows.TryGetValue(key, out flow); }
            if (flow == null)
            {
                bool v6 = ip.Destination.AddressFamily == AddressFamily.InterNetworkV6;
                var socket = new Socket(ip.Destination.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    if (_physical != null)
                    {
                        if (v6)
                        {
                            Interfaces.BindToInterfaceV6(socket, _physical.Index);
                            socket.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
                        }
                        else
                        {
                            Interfaces.BindToInterface(socket, _physical.Index);
                            socket.Bind(new IPEndPoint(_physical.Address, 0));
                        }
                    }
                    socket.Connect(new IPEndPoint(ip.Destination, ip.DestinationPort));
                }
                catch
                {
                    try { socket.Close(); } catch { }
                    return;
                }
                flow = new Flow();
                flow.Remote = ip.Destination;
                flow.RemotePort = ip.DestinationPort;
                flow.LocalAddress = ip.Source;
                flow.AppPort = ip.SourcePort;
                flow.Socket = socket;
                flow.Buffer = new byte[65535];
                flow.LastUsed = DateTime.UtcNow;
                lock (_gate) { _flows[key] = flow; }
                Interlocked.Increment(ref FlowsOpened);
                Flow captured = flow;
                StartReceive(captured);
            }
            flow.LastUsed = DateTime.UtcNow;
            try
            {
                flow.Socket.Send(packet, payloadOffset, payloadLength, SocketFlags.None);
                Interlocked.Increment(ref PacketsUp);
            }
            catch { }
        }

        private void StartReceive(Flow flow)
        {
            try
            {
                flow.Socket.BeginReceive(flow.Buffer, 0, flow.Buffer.Length, SocketFlags.None, delegate(IAsyncResult result)
                {
                    if (!_running) return;
                    int read;
                    try { read = flow.Socket.EndReceive(result); }
                    catch { return; }
                    if (read > 0)
                    {
                        byte[] reply = BuildUdp(flow.Remote, flow.RemotePort,
                            flow.LocalAddress ?? _tunnelAddress, flow.AppPort, Slice(flow.Buffer, read));
                        _inject(reply);
                        Interlocked.Increment(ref PacketsDown);
                    }
                    StartReceive(flow);
                }, null);
            }
            catch { }
        }

        private static byte[] BuildUdp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, byte[] payload)
        {
            if (source.AddressFamily == AddressFamily.InterNetworkV6)
                return Ipv6.BuildUdp(source, sourcePort, destination, destinationPort, payload);
            return Ipv4.BuildUdp(source, sourcePort, destination, destinationPort, payload);
        }

        private static byte[] Slice(byte[] source, int length)
        {
            byte[] copy = new byte[length];
            Buffer.BlockCopy(source, 0, copy, 0, length);
            return copy;
        }

        // ------------------------------------------------------------ from WG --
        public void HandleFromWireGuard(byte[] packet, int length, IpPacket ip)
        {
            if (ip.Protocol != Ipv4.ProtocolUdp) return;
            bool v6Reply = ip.Destination.AddressFamily == AddressFamily.InterNetworkV6;
            if (v6Reply ? (_warpAddressV6 == null || !ip.Destination.Equals(_warpAddressV6))
                        : (_warpAddress == null || !ip.Destination.Equals(_warpAddress))) return;
            if (ip.PayloadLength < 8) return;

            Flow flow;
            lock (_gate) { _byWarpPort.TryGetValue(ip.DestinationPort, out flow); }
            if (flow == null) return;
            flow.LastUsed = DateTime.UtcNow;
            int payloadOffset = ip.PayloadOffset + 8;
            int payloadLength = ip.PayloadLength - 8;
            if (payloadLength <= 0) return;
            byte[] payload = new byte[payloadLength];
            Buffer.BlockCopy(packet, payloadOffset, payload, 0, payloadLength);
            byte[] reply = BuildUdp(flow.Remote, flow.RemotePort, flow.LocalAddress ?? _tunnelAddress, flow.AppPort, payload);
            _inject(reply);
            Interlocked.Increment(ref PacketsDown);
        }

        public void Tick()
        {
            DateTime now = DateTime.UtcNow;
            List<Flow> expired = null;
            lock (_gate)
            {
                foreach (Flow flow in _flows.Values)
                {
                    if ((now - flow.LastUsed).TotalSeconds < 90) continue;
                    if (expired == null) expired = new List<Flow>();
                    expired.Add(flow);
                }
                if (expired != null)
                {
                    foreach (Flow flow in expired)
                    {
                        _flows.Remove(flow.AppPort + "|" + flow.Remote + "|" + flow.RemotePort);
                        _byWarpPort.Remove(flow.WarpPort);
                    }
                }
            }
            if (expired != null)
            {
                foreach (Flow flow in expired)
                {
                    if (flow.Socket != null) { try { flow.Socket.Close(); } catch { } }
                }
            }
        }

        public int FlowCount { get { lock (_gate) { return _flows.Count; } } }

        public void Dispose()
        {
            _running = false;
            List<Flow> all;
            lock (_gate)
            {
                all = new List<Flow>(_flows.Values);
                _flows.Clear();
                _byWarpPort.Clear();
            }
            foreach (Flow flow in all)
            {
                if (flow.Socket != null) { try { flow.Socket.Close(); } catch { } }
            }
        }
    }
}

