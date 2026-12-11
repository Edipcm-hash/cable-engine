using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Cable.Net
{
    /// <summary>
    /// SOCKS5 (RFC 1928) with optional username/password (RFC 1929). The handshake is a few
    /// bytes on a fresh socket, so it runs on a pool thread instead of an async state machine;
    /// the bulk traffic then flows through the same SocketEgress the other dialers use.
    /// </summary>
    internal sealed class Socks5Dialer : IDialer
    {
        private readonly OutboundSpec _spec;
        private readonly PhysicalInterface _physical;
        private readonly int _timeoutMs;

        public Socks5Dialer(OutboundSpec spec, PhysicalInterface physical, int timeoutMs)
        {
            _spec = spec;
            _physical = physical;
            _timeoutMs = timeoutMs;
        }

        public string Name { get { return "socks5"; } }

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

                    bool withAuth = !string.IsNullOrEmpty(_spec.Username);
                    byte[] greeting = withAuth
                        ? new byte[] { 5, 2, 0, 2 }
                        : new byte[] { 5, 1, 0 };
                    socket.Send(greeting);

                    var reply = new byte[2];
                    DialUtil.ReadExact(socket, reply, 0, 2);
                    if (reply[0] != 5) throw new InvalidOperationException("SOCKS5 sunucusu değil (sürüm " + reply[0] + ")");
                    if (reply[1] == 0xFF) throw new InvalidOperationException("SOCKS5 yöntem kabul etmedi");
                    if (reply[1] == 2)
                    {
                        if (!withAuth) throw new InvalidOperationException("SOCKS5 kimlik doğrulama istedi, kullanıcı adı yok");
                        byte[] user = Encoding.UTF8.GetBytes(_spec.Username);
                        byte[] pass = Encoding.UTF8.GetBytes(_spec.Password);
                        if (user.Length > 255 || pass.Length > 255) throw new InvalidOperationException("SOCKS5 kimlik bilgisi çok uzun");
                        var auth = new byte[3 + user.Length + pass.Length];
                        auth[0] = 1;
                        auth[1] = (byte)user.Length;
                        Buffer.BlockCopy(user, 0, auth, 2, user.Length);
                        auth[2 + user.Length] = (byte)pass.Length;
                        Buffer.BlockCopy(pass, 0, auth, 3 + user.Length, pass.Length);
                        socket.Send(auth);
                        var authReply = new byte[2];
                        DialUtil.ReadExact(socket, authReply, 0, 2);
                        if (authReply[1] != 0) throw new InvalidOperationException("SOCKS5 kimlik doğrulama başarısız");
                    }

                    byte[] target = BuildConnect(remote, port, host);
                    socket.Send(target);

                    var head = new byte[4];
                    DialUtil.ReadExact(socket, head, 0, 4);
                    if (head[0] != 5) throw new InvalidOperationException("SOCKS5 yanıtı bozuk");
                    if (head[1] != 0) throw new InvalidOperationException("SOCKS5 bağlantı reddedildi (kod " + head[1] + ")");
                    DialUtil.ReadAddress(socket, head[3]);
                    var boundPort = new byte[2];
                    DialUtil.ReadExact(socket, boundPort, 0, 2);

                    socket.ReceiveTimeout = 0;
                    socket.SendTimeout = 0;
                    done(new SocketEgress(socket), null);
                }
                catch (Exception ex)
                {
                    if (socket != null) { try { socket.Close(); } catch { } }
                    done(null, ex.Message);
                }
            });
        }

        private static byte[] BuildConnect(IPAddress remote, int port, string host)
        {
            byte[] address;
            byte atyp;
            if (!string.IsNullOrEmpty(host) && !IsLiteral(host))
            {
                byte[] name = Encoding.ASCII.GetBytes(host);
                if (name.Length > 255) throw new InvalidOperationException("alan adı çok uzun");
                address = new byte[1 + name.Length];
                address[0] = (byte)name.Length;
                Buffer.BlockCopy(name, 0, address, 1, name.Length);
                atyp = 3;
            }
            else
            {
                IPAddress parsed;
                if (!string.IsNullOrEmpty(host) && IPAddress.TryParse(host, out parsed)) remote = parsed;
                address = remote.GetAddressBytes();
                atyp = (byte)(remote.AddressFamily == AddressFamily.InterNetworkV6 ? 4 : 1);
            }

            var request = new byte[4 + address.Length + 2];
            request[0] = 5;
            request[1] = 1;
            request[2] = 0;
            request[3] = atyp;
            Buffer.BlockCopy(address, 0, request, 4, address.Length);
            request[4 + address.Length] = (byte)(port >> 8);
            request[5 + address.Length] = (byte)port;
            return request;
        }

        private static bool IsLiteral(string value)
        {
            IPAddress parsed;
            return IPAddress.TryParse(value, out parsed);
        }
    }

    /// <summary>HTTP CONNECT proxy, with optional Basic proxy authentication.</summary>
    internal sealed class HttpConnectDialer : IDialer
    {
        private readonly OutboundSpec _spec;
        private readonly PhysicalInterface _physical;
        private readonly int _timeoutMs;

        public HttpConnectDialer(OutboundSpec spec, PhysicalInterface physical, int timeoutMs)
        {
            _spec = spec;
            _physical = physical;
            _timeoutMs = timeoutMs;
        }

        public string Name { get { return "http"; } }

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

                    string target = (string.IsNullOrEmpty(host) ? remote.ToString() : host) + ":" +
                                    port.ToString(CultureInfo.InvariantCulture);
                    var request = new StringBuilder();
                    request.Append("CONNECT ").Append(target).Append(" HTTP/1.1\r\n");
                    request.Append("Host: ").Append(target).Append("\r\n");
                    request.Append("Proxy-Connection: keep-alive\r\n");
                    if (!string.IsNullOrEmpty(_spec.Username))
                    {
                        string pair = _spec.Username + ":" + _spec.Password;
                        request.Append("Proxy-Authorization: Basic ")
                               .Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(pair))).Append("\r\n");
                    }
                    request.Append("\r\n");
                    socket.Send(Encoding.ASCII.GetBytes(request.ToString()));

                    var header = new StringBuilder();
                    var one = new byte[1];
                    while (header.Length < 16384)
                    {
                        int read = socket.Receive(one, 0, 1, SocketFlags.None);
                        if (read <= 0) throw new InvalidOperationException("proxy yanıtı kesildi");
                        header.Append((char)one[0]);
                        if (header.Length >= 4)
                        {
                            string tail = header.ToString(header.Length - 4, 4);
                            if (tail == "\r\n\r\n") break;
                        }
                    }
                    string text = header.ToString();
                    int space = text.IndexOf(' ');
                    if (space < 0 || space + 3 >= text.Length)
                        throw new InvalidOperationException("proxy yanıtı okunamadı");
                    string code = text.Substring(space + 1, 3);
                    if (code != "200")
                    {
                        int lineEnd = text.IndexOf('\r');
                        throw new InvalidOperationException("proxy reddetti: " + (lineEnd > 0 ? text.Substring(0, lineEnd) : code));
                    }

                    socket.ReceiveTimeout = 0;
                    socket.SendTimeout = 0;
                    done(new SocketEgress(socket), null);
                }
                catch (Exception ex)
                {
                    if (socket != null) { try { socket.Close(); } catch { } }
                    done(null, ex.Message);
                }
            });
        }
    }
}
