using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Cable.Net
{
    internal delegate void DialCallback(IEgress egress, string error);

    internal interface IDialer
    {
        string Name { get; }
        void Connect(IPAddress remote, int port, string host, DialCallback done);
    }

    /// <summary>Dials from the physical NIC, bypassing the tunnel's default route.</summary>
    internal sealed class DirectDialer : IDialer
    {
        private readonly PhysicalInterface _physical;
        private readonly int _timeoutMs;

        public DirectDialer(PhysicalInterface physical, int timeoutMs) { _physical = physical; _timeoutMs = timeoutMs; }

        public string Name { get { return "direct"; } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            bool v6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
            var socket = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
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
                var endpoint = new IPEndPoint(remote, port);
                IAsyncResult result = socket.BeginConnect(endpoint, null, null);
                var timer = new Timer(delegate(object state)
                {
                    try { socket.Close(); } catch { }
                }, null, _timeoutMs, Timeout.Infinite);
                result.AsyncWaitHandle.WaitOne(_timeoutMs);
                try { socket.EndConnect(result); }
                catch (Exception ex)
                {
                    timer.Dispose();
                    try { socket.Close(); } catch { }
                    done(null, ex.Message);
                    return;
                }
                timer.Dispose();
                done(new SocketEgress(socket), null);
            }
            catch (Exception ex)
            {
                try { socket.Close(); } catch { }
                done(null, ex.Message);
            }
        }
    }

    /// <summary>
    /// Dials from the physical NIC and rewrites the first TLS ClientHello into two records
    /// itself — the fragmenting proxy as a separate process is no longer needed.
    /// </summary>
    internal sealed class FragDirectDialer : IDialer
    {
        public static Action<string> Trace;

        private static string SafeLocal(Socket socket)
        {
            try { return socket.LocalEndPoint == null ? "-" : socket.LocalEndPoint.ToString(); } catch { return "-"; }
        }

        private readonly PhysicalInterface _physical;
        private readonly int _timeoutMs;

        public FragDirectDialer(PhysicalInterface physical, int timeoutMs)
        {
            _physical = physical;
            _timeoutMs = timeoutMs;
        }

        public string Name { get { return "frag"; } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            bool v6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
            var socket = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.NoDelay = true;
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
                IAsyncResult result = socket.BeginConnect(new IPEndPoint(remote, port), null, null);
                if (!result.AsyncWaitHandle.WaitOne(_timeoutMs))
                {
                    if (Trace != null) Trace("frag timeout local=" + SafeLocal(socket) + " -> " + remote + ":" + port);
                    try { socket.Close(); } catch { }
                    done(null, "zaman aşımı");
                    return;
                }
                try { socket.EndConnect(result); }
                catch (Exception ex)
                {
                    if (Trace != null) Trace("frag fail local=" + SafeLocal(socket) + " -> " + remote + ":" + port + " : " + ex.Message);
                    try { socket.Close(); } catch { }
                    done(null, ex.Message);
                    return;
                }
                var inner = new SocketEgress(socket);
                done(new SplittingEgress(inner), null);
            }
            catch (Exception ex)
            {
                try { socket.Close(); } catch { }
                done(null, ex.Message);
            }
        }
    }

    /// <summary>Dials through the local TLS-fragmenting HTTP proxy (DPI mode). The CONNECT handshake</summary>
    /// is short and on loopback, so it runs on a pool thread rather than an async state
    /// machine.
    /// </summary>
    internal sealed class FragDialer : IDialer
    {
        private readonly int _port;
        private readonly int _timeoutMs;

        public FragDialer(int port, int timeoutMs) { _port = port; _timeoutMs = timeoutMs; }

        public string Name { get { return "frag"; } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                Socket socket = null;
                try
                {
                    socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    socket.NoDelay = true;
                    IAsyncResult connecting = socket.BeginConnect(new IPEndPoint(IPAddress.Loopback, _port), null, null);
                    if (!connecting.AsyncWaitHandle.WaitOne(_timeoutMs))
                        throw new TimeoutException("parçalayıcıya bağlanılamadı");
                    socket.EndConnect(connecting);

                    string target = (string.IsNullOrEmpty(host) ? remote.ToString() : host) + ":" + port;
                    byte[] request = Encoding.ASCII.GetBytes("CONNECT " + target + " HTTP/1.1\r\nHost: " + target +
                                                             "\r\nProxy-Connection: keep-alive\r\n\r\n");
                    socket.SendTimeout = _timeoutMs;
                    socket.Send(request);

                    var header = new StringBuilder();
                    byte[] one = new byte[1];
                    socket.ReceiveTimeout = _timeoutMs;
                    while (header.Length < 8192)
                    {
                        int read = socket.Receive(one, 0, 1, SocketFlags.None);
                        if (read <= 0) break;
                        header.Append((char)one[0]);
                        if (header.Length >= 4 && header.ToString(header.Length - 4, 4) == "\r\n\r\n") break;
                    }
                    string text = header.ToString();
                    if (text.IndexOf(" 200", StringComparison.Ordinal) < 0)
                        throw new InvalidOperationException("parçalayıcı reddetti: " + FirstLine(text));
                    socket.ReceiveTimeout = 0;
                    done(new SocketEgress(socket), null);
                }
                catch (Exception ex)
                {
                    if (socket != null) { try { socket.Close(); } catch { } }
                    done(null, ex.Message);
                }
            });
        }

        private static string FirstLine(string header)
        {
            int index = header.IndexOf('\r');
            return index > 0 ? header.Substring(0, index) : header;
        }
    }

    /// <summary>
    /// Dials through WireGuard. The socket is bound to the WARP address that lives on our
    /// TUN adapter, so its packets come back to us and get wrapped into the tunnel; the
    /// kernel keeps doing TCP (congestion control, retransmission, windows).
    /// </summary>
    internal sealed class WarpDialer : IDialer
    {
        private readonly IPAddress _warpAddress;
        private readonly IPAddress _warpAddressV6;
        private readonly int _timeoutMs;

        public WarpDialer(IPAddress warpAddress, IPAddress warpAddressV6, int timeoutMs)
        {
            _warpAddress = warpAddress;
            _warpAddressV6 = warpAddressV6;
            _timeoutMs = timeoutMs;
        }

        public string Name { get { return "warp"; } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            bool v6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
            if (v6 && _warpAddressV6 == null)
            {
                // No v6 address was assigned by WARP: refuse instead of leaking the flow.
                done(null, "WARP hesabında IPv6 adresi yok");
                return;
            }
            var socket = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.Bind(new IPEndPoint(v6 ? _warpAddressV6 : _warpAddress, 0));
                IAsyncResult result = socket.BeginConnect(new IPEndPoint(remote, port), null, null);
                if (!result.AsyncWaitHandle.WaitOne(_timeoutMs))
                {
                    try { socket.Close(); } catch { }
                    done(null, "zaman aşımı");
                    return;
                }
                try { socket.EndConnect(result); }
                catch (Exception ex)
                {
                    try { socket.Close(); } catch { }
                    done(null, ex.Message);
                    return;
                }
                done(new SocketEgress(socket), null);
            }
            catch (Exception ex)
            {
                try { socket.Close(); } catch { }
                done(null, ex.Message);
            }
        }
    }
}

