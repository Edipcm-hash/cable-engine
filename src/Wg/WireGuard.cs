using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Cable.Net;

namespace Cable.Wg
{
    internal sealed class WireGuardConfig
    {
        public byte[] LocalPrivateKey;
        public byte[] PeerPublicKey;
        public byte[] Reserved = new byte[3];
        public List<IPEndPoint> Endpoints = new List<IPEndPoint>();
        public PhysicalInterface Interface;
        public int KeepaliveSeconds = 25;
        public int RekeySeconds = 120;
        public int RejectSeconds = 180;
        public int HandshakeRetrySeconds = 5;
    }

    /// <summary>
    /// WireGuard transport: one UDP socket, one handshake at a time, keepalive and rekey,
    /// 64-packet replay window. Inner packets go in and out as raw IPv4 datagrams.
    /// </summary>
    internal sealed class WireGuardTunnel : IDisposable
    {
        private readonly WireGuardConfig _config;
        private readonly byte[] _localPublic;
        private readonly NoiseHandshake _handshake;
        private readonly object _gate = new object();
        private readonly AutoResetEvent _sessionEvent = new AutoResetEvent(false);

        private Socket _socket;
        private Thread _receiver;
        private Thread _timer;
        private volatile bool _running;

        private byte[] _sendKey;
        private byte[] _receiveKey;
        private ulong _sendCounter;
        private ulong _receiveMax;
        private ulong _receiveWindow;
        private bool _sessionValid;
        private uint _remoteIndex;
        private DateTime _sessionStarted;
        private DateTime _lastSend;
        private DateTime _lastHandshakeSent;
        private DateTime _handshakeSentAt;
        private int _handshakeAttempts;
        private int _endpointIndex;
        private IPEndPoint _endpoint;

        public int HandshakeRttMs = -1;
        public int RawDatagrams;
        public long PacketsSent;
        public long PacketsReceived;
        public long BytesSent;
        public long BytesReceived;
        public volatile string LastError = "";
        public Action<byte[]> OnPacket;

        public WireGuardTunnel(WireGuardConfig config)
        {
            if (config == null) throw new ArgumentNullException("config");
            _config = config;
            _localPublic = Curve25519.PublicKey(config.LocalPrivateKey);
            _handshake = new NoiseHandshake(config.LocalPrivateKey, _localPublic, config.PeerPublicKey);
            _handshake.Reserved = config.Reserved ?? new byte[3];
            _endpoint = config.Endpoints.Count > 0 ? config.Endpoints[0] : null;
        }

        public bool SessionValid { get { return _sessionValid; } }
        public IPEndPoint Endpoint { get { return _endpoint; } }
        public double SessionAgeSeconds { get { return _sessionValid ? (DateTime.UtcNow - _sessionStarted).TotalSeconds : 0; } }

        public void Start()
        {
            if (_socket != null) return;
            if (_endpoint == null) throw new InvalidOperationException("WireGuard için uç adresi yok");
            Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try { socket.ReceiveBufferSize = 4 * 1024 * 1024; } catch { }
            try { socket.SendBufferSize = 4 * 1024 * 1024; } catch { }
            // A loopback peer never needs interface pinning, andbinding a socket to a
            // LAN address makes SendTo(127.0.0.1) fail with WSAEADDRNOTAVAIL.
            bool loopback = IPAddress.IsLoopback(_endpoint.Address);
            if (_config.Interface != null && !loopback)
            {
                Interfaces.BindToInterface(socket, _config.Interface.Index);
                socket.Bind(new IPEndPoint(_config.Interface.Address, 0));
            }
            else
            {
                socket.Bind(new IPEndPoint(IPAddress.Any, 0));
            }
            _socket = socket;
            _running = true;

            _receiver = new Thread(ReceiveLoop) { IsBackground = true, Name = "cable-wg-rx" };
            _receiver.Start();
            _timer = new Thread(TimerLoop) { IsBackground = true, Name = "cable-wg-timer" };
            _timer.Start();
        }

        /// <summary>Sends an initiation and waits for a session; retries every 5 s.</summary>
        public bool HandshakeBlocking(int timeoutMs)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            _sessionEvent.Reset();
            while (DateTime.UtcNow < deadline)
            {
                SendHandshake();
                if (_sessionEvent.WaitOne(Math.Min(5000, Math.Max(500, timeoutMs)))) return true;
            }
            return false;
        }

        private void SendHandshake()
        {
            byte[] packet;
            IPEndPoint endpoint;
            lock (_gate)
            {
                if (!_running) return;
                _handshake.Reset();
                _handshake.LocalIndex = NextIndex();
                packet = _handshake.CreateInitiation(true);
                _handshakeSentAt = DateTime.UtcNow;
                _lastHandshakeSent = _handshakeSentAt;
                _handshakeAttempts++;
                endpoint = _endpoint;
            }
            try
            {
                _socket.SendTo(packet, endpoint);
            }
            catch (Exception ex)
            {
                LastError = "handshake send: " + ex.Message;
            }
        }

        private static uint NextIndex()
        {
            byte[] random = NoiseHandshake.RandomBytes(4);
            uint index = (uint)(random[0] | (random[1] << 8) | (random[2] << 16) | (random[3] << 24));
            return index == 0 ? 1u : index;
        }

        public bool Send(byte[] packet)
        {
            return Send(packet, packet.Length);
        }

        public bool Send(byte[] packet, int length)
        {
            byte[] sendKey;
            ulong counter;
            uint remoteIndex;
            IPEndPoint endpoint;
            lock (_gate)
            {
                if (!_sessionValid) return false;
                sendKey = _sendKey;
                remoteIndex = _remoteIndex;
                counter = _sendCounter++;
                _lastSend = DateTime.UtcNow;
                endpoint = _endpoint;
            }

            int paddedLength = (length + 15) & ~15;
            byte[] plaintext = new byte[paddedLength];
            Buffer.BlockCopy(packet, 0, plaintext, 0, length);
            byte[] sealedPacket = Aead.Seal(sendKey, Aead.CounterNonce(counter), plaintext, 0, paddedLength, null);

            byte[] message = new byte[16 + sealedPacket.Length];
            message[0] = 4;
            Aead.Store32(message, 4, remoteIndex);
            Aead.Store64(message, 8, counter);
            Buffer.BlockCopy(sealedPacket, 0, message, 16, sealedPacket.Length);
            try
            {
                _socket.SendTo(message, endpoint);
                Interlocked.Increment(ref PacketsSent);
                Interlocked.Add(ref BytesSent, length);
                return true;
            }
            catch (Exception ex)
            {
                LastError = "send: " + ex.Message;
                return false;
            }
        }

        private void SendKeepalive()
        {
            byte[] sendKey;
            ulong counter;
            uint remoteIndex;
            IPEndPoint endpoint;
            lock (_gate)
            {
                if (!_sessionValid) return;
                sendKey = _sendKey;
                remoteIndex = _remoteIndex;
                counter = _sendCounter++;
                _lastSend = DateTime.UtcNow;
                endpoint = _endpoint;
            }
            byte[] sealedPacket = Aead.Seal(sendKey, Aead.CounterNonce(counter), new byte[0], 0, 0, null);
            byte[] message = new byte[16 + sealedPacket.Length];
            message[0] = 4;
            Aead.Store32(message, 4, remoteIndex);
            Aead.Store64(message, 8, counter);
            Buffer.BlockCopy(sealedPacket, 0, message, 16, sealedPacket.Length);
            try { _socket.SendTo(message, endpoint); } catch { }
        }

        private void ReceiveLoop()
        {
            byte[] buffer = new byte[65535];
            while (_running)
            {
                int received;
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                try
                {
                    received = _socket.ReceiveFrom(buffer, ref remote);
                }
                catch (Exception)
                {
                    if (!_running) return;
                    continue;
                }
                if (received < 4) continue;
                Interlocked.Increment(ref RawDatagrams);
                try
                {
                    HandleMessage(buffer, received, (IPEndPoint)remote);
                }
                catch (Exception ex)
                {
                    LastError = "receive: " + ex.Message;
                }
            }
        }

        private void HandleMessage(byte[] buffer, int length, IPEndPoint from)
        {
            byte type = buffer[0];
            if (type == 2)
            {
                HandleResponse(buffer, length, from);
                return;
            }
            if (type == 3)
            {
                LastError = "cookie reply alındı (yok sayıldı)";
                return;
            }
            if (type != 4) return;
            if (length < 32) return;

            uint receiverIndex;
            ulong counter;
            byte[] plaintext;
            lock (_gate)
            {
                if (!_sessionValid) return;
                receiverIndex = Aead.Load32(buffer, 4);
                if (receiverIndex != _handshake.LocalIndex) return;
                counter = Aead.Load64(buffer, 8);
                if (!AcceptCounter(counter)) return;
                plaintext = Aead.Open(_receiveKey, Aead.CounterNonce(counter), buffer, 16, length - 16, null);
            }
            if (plaintext == null) { LastError = "transport çözülemedi"; return; }
            Interlocked.Increment(ref PacketsReceived);
            Interlocked.Add(ref BytesReceived, plaintext.Length);
            _lastReceive = DateTime.UtcNow;
            if (plaintext.Length > 0)
            {
                Action<byte[]> handler = OnPacket;
                if (handler != null) handler(plaintext);
            }
        }

        private void HandleResponse(byte[] buffer, int length, IPEndPoint from)
        {
            bool established = false;
            if (length != 92) return;
            byte[] response = new byte[92];
            Buffer.BlockCopy(buffer, 0, response, 0, 92);
            lock (_gate)
            {
                if (_handshake.LocalIndex == 0) return;
                if (Aead.Load32(response, 8) != _handshake.LocalIndex) { LastError = "yanit baska indekse"; return; }
                byte[] sendKey;
                byte[] receiveKey;
                if (!_handshake.ConsumeResponse(response, out sendKey, out receiveKey)) { LastError = "yanit dogrulanamadi"; return; }
                _sendKey = sendKey;
                _receiveKey = receiveKey;
                _sendCounter = 0;
                _receiveMax = 0;
                _receiveWindow = 0;
                _sessionValid = true;
                _sessionStarted = DateTime.UtcNow;
                _remoteIndex = _handshake.RemoteIndex;
                _endpoint = from;
                _handshakeAttempts = 0;
                int rtt = (int)(DateTime.UtcNow - _handshakeSentAt).TotalMilliseconds;
                HandshakeRttMs = rtt;
                established = true;
            }
            if (established)
            {
                SendKeepalive();
                _sessionEvent.Set();
            }
        }

        private DateTime _lastReceive;

        private bool AcceptCounter(ulong counter)
        {
            if (counter > _receiveMax)
            {
                ulong delta = counter - _receiveMax;
                _receiveWindow = delta >= 64 ? 0UL : (_receiveWindow << (int)delta);
                _receiveWindow |= 1UL;
                _receiveMax = counter;
                return true;
            }
            ulong difference = _receiveMax - counter;
            if (difference >= 64) return false;
            ulong bit = 1UL << (int)difference;
            if ((_receiveWindow & bit) != 0) return false;
            _receiveWindow |= bit;
            return true;
        }

        private void TimerLoop()
        {
            while (_running)
            {
                Thread.Sleep(500);
                if (!_running) return;
                try { Tick(); }
                catch (Exception ex) { LastError = "timer: " + ex.Message; }
            }
        }

        private void Tick()
        {
            bool handshakeNeeded = false;
            bool invalidate = false;
            lock (_gate)
            {
                if (!_sessionValid)
                {
                    if ((DateTime.UtcNow - _lastHandshakeSent).TotalSeconds >= _config.HandshakeRetrySeconds)
                    {
                        if (_handshakeAttempts >= 3) NextEndpointLocked();
                        handshakeNeeded = true;
                    }
                }
                else
                {
                    double age = (DateTime.UtcNow - _sessionStarted).TotalSeconds;
                    if (age > _config.RekeySeconds && _lastSend > _sessionStarted)
                    {
                        if ((DateTime.UtcNow - _lastHandshakeSent).TotalSeconds >= _config.HandshakeRetrySeconds)
                            handshakeNeeded = true;
                    }
                    if (age > _config.RejectSeconds) invalidate = true;
                }
            }
            if (invalidate) { lock (_gate) { _sessionValid = false; } }
            if (handshakeNeeded) SendHandshake();
            if (_sessionValid && (DateTime.UtcNow - _lastSend).TotalSeconds >= _config.KeepaliveSeconds) SendKeepalive();
        }

        private void NextEndpointLocked()
        {
            if (_config.Endpoints.Count <= 1) { _handshakeAttempts = 0; return; }
            _endpointIndex = (_endpointIndex + 1) % _config.Endpoints.Count;
            _endpoint = _config.Endpoints[_endpointIndex];
            _handshakeAttempts = 0;
            LastError = "uç değişti: " + _endpoint;
        }

        public void Stop()
        {
            _running = false;
            _sessionValid = false;
            Socket socket = _socket;
            _socket = null;
            if (socket != null)
            {
                try { socket.Close(); } catch { }
            }
            if (_receiver != null) { try { _receiver.Join(1500); } catch { } _receiver = null; }
            if (_timer != null) { try { _timer.Join(1500); } catch { } _timer = null; }
        }

        public void Dispose()
        {
            Stop();
            _sessionEvent.Close();
        }
    }
}


