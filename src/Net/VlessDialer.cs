using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;

namespace Cable.Net
{
    /// <summary>
    /// VLESS (the Xray protocol) over TCP with optional TLS. The wire format is small enough to
    /// state completely: a version byte, the 16 byte UUID, an addon length, the command, the
    /// destination, then the payload. The server answers with a version byte and its own addons;
    /// everything after that is the remote stream.
    ///
    /// The UUID is deliberately kept out of logs and out of Display.
    /// </summary>
    internal sealed class VlessDialer : IDialer
    {
        private readonly OutboundSpec _spec;
        private readonly PhysicalInterface _physical;
        private readonly int _timeoutMs;

        public VlessDialer(OutboundSpec spec, PhysicalInterface physical, int timeoutMs)
        {
            _spec = spec;
            _physical = physical;
            _timeoutMs = timeoutMs;
        }

        public string Name { get { return "vless"; } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                Socket socket = null;
                try
                {
                    socket = DialUtil.ConnectTcp(_spec.Server, _spec.Port, _physical, _timeoutMs);
                    socket.ReceiveTimeout = _timeoutMs;
                    socket.SendTimeout = _timeoutMs;

                    Stream stream = new NetworkStream(socket, false);
                    if (_spec.Tls)
                    {
                        var ssl = new SslStream(stream, false, Validate);
                        ssl.AuthenticateAsClient(_spec.Sni, null, Protocols(), false);
                        stream = ssl;
                    }

                    byte[] header = BuildHeader(remote, port, host);
                    stream.Write(header, 0, header.Length);
                    stream.Flush();

                    IEgress inner = _spec.Tls ? (IEgress)new StreamEgress(stream) : new SocketEgress(socket);
                    done(new VlessEgress(inner), null);
                }
                catch (Exception ex)
                {
                    if (socket != null) { try { socket.Close(); } catch { } }
                    done(null, Describe(ex));
                }
            });
        }

        private bool Validate(object sender, System.Security.Cryptography.X509Certificates.X509Certificate certificate,
            System.Security.Cryptography.X509Certificates.X509Chain chain, SslPolicyErrors errors)
        {
            return _spec.Insecure || errors == SslPolicyErrors.None;
        }

        private static SslProtocols Protocols()
        {
            const SslProtocols tls13 = (SslProtocols)0x3000;
            return SslProtocols.Tls12 | tls13;
        }

        private byte[] BuildHeader(IPAddress remote, int port, string host)
        {
            byte[] address;
            byte atyp;
            if (!string.IsNullOrEmpty(host) && !IsLiteral(host))
            {
                byte[] name = System.Text.Encoding.ASCII.GetBytes(host);
                if (name.Length > 255) throw new InvalidOperationException("alan adı çok uzun");
                address = new byte[1 + name.Length];
                address[0] = (byte)name.Length;
                Buffer.BlockCopy(name, 0, address, 1, name.Length);
                atyp = 2;
            }
            else
            {
                IPAddress parsed;
                if (!string.IsNullOrEmpty(host) && IPAddress.TryParse(host, out parsed)) remote = parsed;
                address = remote.GetAddressBytes();
                atyp = (byte)(remote.AddressFamily == AddressFamily.InterNetworkV6 ? 3 : 1);
            }

            var header = new byte[1 + 16 + 1 + 1 + 2 + 1 + address.Length];
            int offset = 0;
            header[offset++] = 0;                       // version
            Buffer.BlockCopy(_spec.Uuid, 0, header, offset, 16);
            offset += 16;
            header[offset++] = 0;                       // no addons
            header[offset++] = 1;                       // command: TCP
            header[offset++] = (byte)(port >> 8);
            header[offset++] = (byte)port;
            header[offset++] = atyp;
            Buffer.BlockCopy(address, 0, header, offset, address.Length);
            return header;
        }

        private static bool IsLiteral(string value)
        {
            IPAddress parsed;
            return IPAddress.TryParse(value, out parsed);
        }

        private static string Describe(Exception ex)
        {
            var auth = ex as AuthenticationException;
            if (auth != null) return "TLS: " + auth.Message;
            return ex.Message;
        }
    }

    /// <summary>
    /// Strips the VLESS response header (version + addon length + addons) before handing the
    /// stream to the TCP terminator. The header can arrive split across TLS records, so bytes
    /// are buffered until it is complete; everything after it is delivered unchanged.
    /// </summary>
    internal sealed class VlessEgress : IEgress
    {
        private readonly IEgress _inner;
        private readonly object _gate = new object();
        private readonly byte[] _head = new byte[300];
        private Action<byte[], int> _onData;
        private int _headCount;
        private int _addonLength = -1;
        private bool _ready;

        public VlessEgress(IEgress inner) { _inner = inner; }

        public int Backlog { get { return _inner.Backlog; } }

        public void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError)
        {
            _onData = onData;
            _inner.Bind(OnInnerData, onClosed, onError);
        }

        private void OnInnerData(byte[] data, int length)
        {
            lock (_gate)
            {
                if (_ready)
                {
                    if (length > 0) _onData(data, length);
                    return;
                }

                int take = Math.Min(length, _head.Length - _headCount);
                Buffer.BlockCopy(data, 0, _head, _headCount, take);
                _headCount += take;

                if (_headCount < 2) return;
                if (_addonLength < 0) _addonLength = _head[1];
                int headerLength = 2 + _addonLength;
                if (_headCount < headerLength) return;

                _ready = true;
                int fromBuffer = _headCount - headerLength;
                int fromData = length - take;
                if (fromBuffer + fromData > 0)
                {
                    var rest = new byte[fromBuffer + fromData];
                    if (fromBuffer > 0) Buffer.BlockCopy(_head, headerLength, rest, 0, fromBuffer);
                    if (fromData > 0) Buffer.BlockCopy(data, take, rest, fromBuffer, fromData);
                    _onData(rest, rest.Length);
                }
                _headCount = 0;
            }
        }

        public void Send(byte[] data) { _inner.Send(data); }
        public void ShutdownSend() { _inner.ShutdownSend(); }
        public void Close() { _inner.Close(); }
    }

    /// <summary>SocketEgress's shape over a Stream, so a TLS session can carry the same queueing.</summary>
    internal sealed class StreamEgress : IEgress
    {
        private readonly object _gate = new object();
        private readonly Stream _stream;
        private readonly Queue<byte[]> _queue = new Queue<byte[]>();
        private readonly byte[] _buffer = new byte[65536];
        private Action<byte[], int> _onData;
        private Action _onClosed;
        private Action<string> _onError;
        private bool _sending;
        private bool _receiving;
        private bool _closed;
        private bool _shutdownSend;
        private int _backlog;

        public StreamEgress(Stream stream) { _stream = stream; }

        public int Backlog { get { lock (_gate) { return _backlog; } } }

        public void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError)
        {
            _onData = onData;
            _onClosed = onClosed;
            _onError = onError;
            StartReceive();
            lock (_gate) { StartSendLocked(); }
        }

        private void StartReceive()
        {
            lock (_gate)
            {
                if (_closed || _receiving) return;
                _receiving = true;
            }
            try { _stream.BeginRead(_buffer, 0, _buffer.Length, OnReceive, null); }
            catch (Exception ex) { Fail(ex.Message); }
        }

        private void OnReceive(IAsyncResult result)
        {
            int read;
            try { read = _stream.EndRead(result); }
            catch (Exception ex)
            {
                lock (_gate) { _receiving = false; }
                if (!_closed) Fail(ex.Message);
                return;
            }
            lock (_gate) { _receiving = false; }
            if (read <= 0)
            {
                Action closed = _onClosed;
                lock (_gate) { _closed = true; }
                if (closed != null) closed();
                return;
            }
            Action<byte[], int> handler = _onData;
            if (handler != null) handler(_buffer, read);
            StartReceive();
        }

        public void Send(byte[] data)
        {
            if (data == null || data.Length == 0) return;
            lock (_gate)
            {
                if (_closed) return;
                _queue.Enqueue(data);
                _backlog += data.Length;
                StartSendLocked();
            }
        }

        private void StartSendLocked()
        {
            if (_sending || _closed || _queue.Count == 0) return;
            byte[] next = _queue.Peek();
            _sending = true;
            try { _stream.BeginWrite(next, 0, next.Length, OnSend, null); }
            catch (Exception ex) { _sending = false; Fail(ex.Message); }
        }

        private void OnSend(IAsyncResult result)
        {
            lock (_gate)
            {
                _sending = false;
                if (_closed) return;
                try { _stream.EndWrite(result); }
                catch (Exception ex) { Fail(ex.Message); return; }
                if (_queue.Count > 0)
                {
                    byte[] head = _queue.Dequeue();
                    _backlog -= head.Length;
                }
                StartSendLocked();
            }
        }

        public void ShutdownSend()
        {
            lock (_gate) { _shutdownSend = true; }
            FlushShutdown();
        }

        private void FlushShutdown()
        {
            lock (_gate)
            {
                if (!_shutdownSend || _closed || _sending || _queue.Count > 0) return;
                _shutdownSend = false;
            }
            try { _stream.Flush(); } catch { }
        }

        private void Fail(string error)
        {
            Action<string> handler = _onError;
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
            }
            Close();
            if (handler != null) handler(error);
        }

        public void Close()
        {
            Stream stream = _stream;
            lock (_gate) { _closed = true; _queue.Clear(); _backlog = 0; }
            try { stream.Close(); } catch { }
        }
    }
}
