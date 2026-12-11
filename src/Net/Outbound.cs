using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Cable.Net
{
    /// <summary>
    /// What a scoped connection is handed to on the internet leg. Until v2.0 there were only
    /// three answers (direct, the fragmenting dialer, WireGuard); now a profile can name a
    /// SOCKS5, HTTP CONNECT or VLESS server instead, which is what lets a user bring their own
    /// server where WARP is blocked.
    /// </summary>
    internal enum OutboundKind
    {
        Direct,
        Dpi,
        Warp,
        Socks5,
        Http,
        Vless
    }

    internal sealed class OutboundSpec
    {
        public OutboundKind Kind = OutboundKind.Direct;
        public string Raw = "";
        public string Label = "";
        public string Server = "";
        public int Port;
        public string Username = "";
        public string Password = "";
        public byte[] Uuid;
        public bool Tls;
        public string Sni = "";
        public bool Insecure;
        public string Flow = "";

        /// <summary>Stable, log-safe name: never contains the password or the UUID.</summary>
        public string Display
        {
            get
            {
                string name = KindName(Kind);
                if (!string.IsNullOrEmpty(Label)) name += ":" + Label;
                if (Kind == OutboundKind.Socks5 || Kind == OutboundKind.Http || Kind == OutboundKind.Vless)
                    name += " " + Server + ":" + Port.ToString(CultureInfo.InvariantCulture);
                if (Kind == OutboundKind.Vless && Tls) name += " tls";
                return name;
            }
        }

        public static string KindName(OutboundKind kind)
        {
            switch (kind)
            {
                case OutboundKind.Direct: return "direct";
                case OutboundKind.Dpi: return "dpi";
                case OutboundKind.Warp: return "warp";
                case OutboundKind.Socks5: return "socks5";
                case OutboundKind.Http: return "http";
                case OutboundKind.Vless: return "vless";
                default: return "?";
            }
        }

        /// <summary>
        /// Accepts the URI forms a subscription or a user hands us:
        ///   direct:// · dpi:// · warp://
        ///   socks5://user:pass@host:1080
        ///   http://user:pass@host:8080
        ///   vless://uuid@host:443?encryption=none&amp;security=tls&amp;sni=example.com&amp;insecure=1&amp;type=tcp
        /// Only the TCP transport is implemented; unsupported options fail loudly instead of
        /// silently downgrading to plaintext.
        /// </summary>
        public static bool TryParse(string uri, out OutboundSpec spec, out string error)
        {
            spec = null;
            error = "";
            if (string.IsNullOrEmpty(uri)) { error = "çıkış tanımı boş"; return false; }
            string text = uri.Trim();

            // Bare "host:port" is a SOCKS5 server, the shortest useful form.
            if (text.IndexOf("://", StringComparison.Ordinal) < 0) text = "socks5://" + text;

            Uri parsed;
            if (!Uri.TryCreate(text, UriKind.Absolute, out parsed)) { error = "çıkış adresi çözülemedi: " + Redact(text); return false; }

            var result = new OutboundSpec();
            result.Raw = text;
            string scheme = parsed.Scheme.ToLowerInvariant();
            result.Label = parsed.Fragment.Length > 1 ? Uri.UnescapeDataString(parsed.Fragment.Substring(1)) : "";

            switch (scheme)
            {
                case "direct": result.Kind = OutboundKind.Direct; spec = result; return true;
                case "dpi":
                case "frag": result.Kind = OutboundKind.Dpi; spec = result; return true;
                case "warp": result.Kind = OutboundKind.Warp; spec = result; return true;
                case "socks5":
                case "socks": result.Kind = OutboundKind.Socks5; break;
                case "http":
                case "https": result.Kind = OutboundKind.Http; break;
                case "vless": result.Kind = OutboundKind.Vless; break;
                default: error = "desteklenmeyen çıkış türü: " + scheme; return false;
            }

            if (string.IsNullOrEmpty(parsed.Host)) { error = "çıkış sunucusu yok"; return false; }
            result.Server = parsed.Host;
            result.Port = parsed.Port > 0 ? parsed.Port : (scheme == "http" || scheme == "https" ? 8080 : 1080);

            if (!string.IsNullOrEmpty(parsed.UserInfo))
            {
                int colon = parsed.UserInfo.IndexOf(':');
                if (colon < 0) result.Username = Uri.UnescapeDataString(parsed.UserInfo);
                else
                {
                    result.Username = Uri.UnescapeDataString(parsed.UserInfo.Substring(0, colon));
                    result.Password = Uri.UnescapeDataString(parsed.UserInfo.Substring(colon + 1));
                }
            }

            if (result.Kind == OutboundKind.Vless)
            {
                result.Uuid = ParseUuid(result.Username);
                if (result.Uuid == null) { error = "vless uuid geçersiz"; return false; }
                result.Username = "";
                result.Password = "";

                Dictionary<string, string> query = ParseQuery(parsed.Query);
                string security = Get(query, "security");
                result.Tls = string.Equals(security, "tls", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(security, "reality", StringComparison.OrdinalIgnoreCase);
                string flow = Get(query, "flow");
                result.Flow = flow ?? "";
                if (string.Equals(security, "reality", StringComparison.OrdinalIgnoreCase))
                {
                    // REALITY needs a TLS 1.3 ClientHello with an encrypted key share. Shipping a
                    // half of it would be worse than refusing: it would look encrypted and not be.
                    error = "REALITY henüz desteklenmiyor (vless+tls kullanın)";
                    return false;
                }
                string transport = Get(query, "type");
                if (!string.IsNullOrEmpty(transport) && !string.Equals(transport, "tcp", StringComparison.OrdinalIgnoreCase))
                {
                    error = "vless taşıması desteklenmiyor: " + transport + " (yalnız tcp)";
                    return false;
                }
                string sni = Get(query, "sni");
                string peer = Get(query, "host");
                result.Sni = !string.IsNullOrEmpty(sni) ? sni : (!string.IsNullOrEmpty(peer) ? peer : result.Server);
                result.Insecure = Get(query, "insecure") == "1" || string.Equals(Get(query, "allowInsecure"), "1", StringComparison.Ordinal);
                string encryption = Get(query, "encryption");
                if (!string.IsNullOrEmpty(encryption) && !string.Equals(encryption, "none", StringComparison.OrdinalIgnoreCase))
                {
                    error = "vless şifrelemesi desteklenmiyor: " + encryption;
                    return false;
                }
            }

            spec = result;
            return true;
        }

        /// <summary>
        /// Reads a list a user can keep: one URI per line, optional "name | uri", comments with
        /// #. A whole-file base64 blob (what a subscription link returns) is decoded first.
        /// </summary>
        public static bool ParseFile(string path, out List<OutboundSpec> specs, out string error)
        {
            specs = new List<OutboundSpec>();
            error = "";
            string text;
            try { text = File.ReadAllText(path); }
            catch (Exception ex) { error = "çıkış dosyası okunamadı: " + ex.Message; return false; }

            string trimmed = text.Trim();
            if (trimmed.IndexOf("://", StringComparison.Ordinal) < 0 && trimmed.Length > 16 && LooksBase64(trimmed))
            {
                try { text = Encoding.UTF8.GetString(Convert.FromBase64String(trimmed)); }
                catch { /* not base64 after all; parse it as text */ }
            }

            int lineNumber = 0;
            foreach (string raw in text.Split('\n'))
            {
                lineNumber++;
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;

                string label = null;
                int bar = line.IndexOf('|');
                if (bar > 0 && line.IndexOf("://", StringComparison.Ordinal) > bar)
                {
                    label = line.Substring(0, bar).Trim();
                    line = line.Substring(bar + 1).Trim();
                }

                OutboundSpec spec;
                string lineError;
                if (!TryParse(line, out spec, out lineError))
                {
                    error = "satır " + lineNumber + ": " + lineError;
                    return false;
                }
                if (!string.IsNullOrEmpty(label)) spec.Label = label;
                specs.Add(spec);
            }
            if (specs.Count == 0) { error = "dosyada çıkış yok"; return false; }
            return true;
        }

        private static bool LooksBase64(string value)
        {
            foreach (char c in value)
            {
                if (char.IsLetterOrDigit(c) || c == '+' || c == '/' || c == '=' || char.IsWhiteSpace(c)) continue;
                return false;
            }
            return true;
        }

        public static IDialer CreateDialer(OutboundSpec spec, PhysicalInterface physical, int timeoutMs, IPAddress warpAddress)
        {
            return CreateDialer(spec, physical, timeoutMs, warpAddress, null);
        }

        public static IDialer CreateDialer(OutboundSpec spec, PhysicalInterface physical, int timeoutMs,
            IPAddress warpAddress, IPAddress warpAddressV6)
        {
            if (spec == null) return null;
            switch (spec.Kind)
            {
                case OutboundKind.Direct: return new DirectDialer(physical, timeoutMs);
                case OutboundKind.Dpi: return new FragDirectDialer(physical, timeoutMs);
                case OutboundKind.Warp:
                    if (warpAddress == null) throw new InvalidOperationException("warp çıkışı için WARP adresi gerekli");
                    return new WarpDialer(warpAddress, warpAddressV6, timeoutMs);
                case OutboundKind.Socks5: return new Socks5Dialer(spec, physical, timeoutMs);
                case OutboundKind.Http: return new HttpConnectDialer(spec, physical, timeoutMs);
                case OutboundKind.Vless: return new VlessDialer(spec, physical, timeoutMs);
                default: throw new InvalidOperationException("bilinmeyen çıkış");
            }
        }

        private static string Get(Dictionary<string, string> query, string key)
        {
            string value;
            return query.TryGetValue(key, out value) ? value : null;
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(query)) return result;
            foreach (string pair in query.TrimStart('?').Split('&'))
            {
                if (pair.Length == 0) continue;
                int equals = pair.IndexOf('=');
                if (equals < 0) result[pair] = "";
                else result[Uri.UnescapeDataString(pair.Substring(0, equals))] = Uri.UnescapeDataString(pair.Substring(equals + 1));
            }
            return result;
        }

        /// <summary>VLESS carries the RFC 4122 UUID in textual order, not in Guid byte order.</summary>
        public static byte[] ParseUuid(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string hex = value.Replace("-", "").Trim();
            if (hex.Length != 32) return null;
            var bytes = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                int high = HexValue(hex[i * 2]);
                int low = HexValue(hex[i * 2 + 1]);
                if (high < 0 || low < 0) return null;
                bytes[i] = (byte)((high << 4) | low);
            }
            return bytes;
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        private static string Redact(string uri)
        {
            int at = uri.IndexOf('@');
            int scheme = uri.IndexOf("://", StringComparison.Ordinal);
            if (at < 0 || scheme < 0 || at < scheme) return uri;
            return uri.Substring(0, scheme + 3) + "***" + uri.Substring(at);
        }
    }

    /// <summary>Shared TCP connect for proxy dialers: resolve, try each address, respect the timeout.</summary>
    internal static class DialUtil
    {
        public static Socket ConnectTcp(string host, int port, PhysicalInterface physical, int timeoutMs)
        {
            IPAddress address;
            var candidates = new List<IPAddress>();
            if (IPAddress.TryParse(host, out address)) candidates.Add(address);
            else
            {
                foreach (IPAddress found in System.Net.Dns.GetHostAddresses(host))
                    if (found.AddressFamily == AddressFamily.InterNetwork) candidates.Add(found);
            }
            if (candidates.Count == 0) throw new InvalidOperationException("sunucu adresi çözülemedi: " + host);

            Exception last = null;
            foreach (IPAddress candidate in candidates)
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    socket.NoDelay = true;
                    if (physical != null)
                    {
                        Interfaces.BindToInterface(socket, physical.Index);
                        socket.Bind(new IPEndPoint(physical.Address, 0));
                    }
                    IAsyncResult result = socket.BeginConnect(new IPEndPoint(candidate, port), null, null);
                    if (!result.AsyncWaitHandle.WaitOne(timeoutMs))
                    {
                        try { socket.Close(); } catch { }
                        last = new TimeoutException("bağlantı zaman aşımı: " + host + ":" + port);
                        continue;
                    }
                    socket.EndConnect(result);
                    return socket;
                }
                catch (Exception ex)
                {
                    try { socket.Close(); } catch { }
                    last = ex;
                }
            }
            throw last ?? new InvalidOperationException("bağlanamadı: " + host);
        }

        public static void ReadExact(Socket socket, byte[] buffer, int offset, int count)
        {
            int read = 0;
            while (read < count)
            {
                int got = socket.Receive(buffer, offset + read, count - read, SocketFlags.None);
                if (got <= 0) throw new System.IO.EndOfStreamException("çıkış sunucusu bağlantıyı kapattı");
                read += got;
            }
        }

        /// <summary>Reads a SOCKS5 style address: ATYP + address + 2 byte port.</summary>
        public static byte[] ReadAddress(Socket socket, int atyp)
        {
            if (atyp == 1) { var v4 = new byte[4]; ReadExact(socket, v4, 0, 4); return v4; }
            if (atyp == 4) { var v6 = new byte[16]; ReadExact(socket, v6, 0, 16); return v6; }
            if (atyp == 3)
            {
                var length = new byte[1];
                ReadExact(socket, length, 0, 1);
                var name = new byte[length[0]];
                ReadExact(socket, name, 0, name.Length);
                return name;
            }
            throw new InvalidOperationException("adres türü desteklenmiyor: " + atyp);
        }
    }
}
