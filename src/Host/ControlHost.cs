using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using Cable.Engine;
using Cable.Wg;
using Cable.Net;

namespace Cable.Host
{
    /// <summary>
    /// A long-lived cable-engine host: one process owns the tunnel and answers a tiny JSON
    /// control API on loopback, so a GUI (or a script) can start, stop and watch it without
    /// spawning anything per action.
    /// </summary>
    internal sealed class ControlHost : IDisposable
    {
        private readonly int _port;
        private readonly string _token;
        private readonly string _accountPath;
        private readonly List<string> _scope;
        private readonly List<string> _domains;
        private readonly string _logPath;
        private System.IO.StreamWriter _log;
        private HttpListener _listener;
        private Thread _thread;
        private CableEngine _engine;
        private CableProfile _profile;
        private volatile bool _running;
        private readonly object _gate = new object();
        private int _eventSeq;
        private readonly List<string> _events = new List<string>();
        private int _currentPort;

        public ControlHost(int port, string token, string accountPath, List<string> scope, List<string> domains, string logPath)
        {
            _logPath = logPath;
            _port = port;
            _token = token ?? "";
            _accountPath = accountPath;
            _scope = scope;
            _domains = domains;
        }

        public void Run()
        {
            int port = _port;
            while (port < _port + 20)
            {
                try
                {
                    var listener = new HttpListener();
                    listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
                    listener.Start();
                    _listener = listener;
                    _currentPort = port;
                    break;
                }
                catch { port++; }
            }
            if (_listener == null) throw new InvalidOperationException("kontrol portu açılamadı");

            _running = true;
            _thread = new Thread(Loop) { IsBackground = true, Name = "cable-http" };
            _thread.Start();
            DialersTrace();
            Log("host hazır · 127.0.0.1:" + _currentPort);
        }

        public int Port { get { return _currentPort; } }
        public string ScopeFile { get; set; }
        public string AdapterName { get; set; }
        /// <summary>Outbound URI (socks5://, http://, vless://) applied to scoped traffic.</summary>
        public string OutboundUri { get; set; }
        /// <summary>Repeatable outbounds: tried in order, first success wins.</summary>
        public List<string> OutboundUris { get; set; }
        /// <summary>A file of outbound URIs (or a base64 subscription blob).</summary>
        public string OutboundFile { get; set; }
        /// <summary>"block" captures and refuses IPv6 instead of letting it out on the line.</summary>
        public string IpV6 { get; set; }
        /// <summary>Explicit wintun.dll path; empty keeps the profile default.</summary>
        public string WintunPath { get; set; }
        /// <summary>Block scoped programs on the physical NIC so a crash cannot leak.</summary>
        public bool FailClosed { get; set; }

        private void DialersTrace()
        {
            FragDirectDialer.Trace = delegate(string message) { Log(message); };
        }

        private void Loop()
        {
            while (_running)
            {
                HttpListenerContext context;
                try { context = _listener.GetContext(); }
                catch { return; }
                try { Handle(context); }
                catch (Exception ex) { Write(context, 500, "{\"ok\":false,\"error\":\"" + Json.Escape(ex.Message) + "\"}"); }
            }
        }

        private void Handle(HttpListenerContext context)
        {
            string path = context.Request.Url.AbsolutePath;
            if (!string.IsNullOrEmpty(_token))
            {
                string provided = context.Request.Headers["X-Cable-Token"];
                if (!string.Equals(provided, _token, StringComparison.Ordinal))
                {
                    Write(context, 401, "{\"ok\":false,\"error\":\"token\"}");
                    return;
                }
            }

            if (path == "/v1/status")
            {
                Write(context, 200, StatusJson());
                return;
            }
            if (path == "/v1/events")
            {
                Write(context, 200, EventsJson());
                return;
            }
            if (path == "/v1/command" && context.Request.HttpMethod == "POST")
            {
                string body;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8)) body = reader.ReadToEnd();
                Write(context, 200, Command(body));
                return;
            }
            Write(context, 404, "{\"ok\":false,\"error\":\"yol yok\"}");
        }

        private static void Write(HttpListenerContext context, int status, string body)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            context.Response.StatusCode = status;
            context.Response.ContentType = "application/json; charset=utf-8";
            context.Response.ContentLength64 = bytes.Length;
            try { context.Response.OutputStream.Write(bytes, 0, bytes.Length); } catch { }
            try { context.Response.Close(); } catch { }
        }

        // ------------------------------------------------------------- commands --
        private string Command(string body)
        {
            string action = Json.Field(body, "action");
            if (string.IsNullOrEmpty(action)) return "{\"ok\":false,\"error\":\"action\"}";
            if (action == "shutdown")
            {
                Log("kapatma istendi");
                ThreadPool.QueueUserWorkItem(delegate
                {
                    Thread.Sleep(150);
                    _running = false;
                    try { _listener.Stop(); } catch { }
                    Dispose();
                    try { Console.Out.Flush(); } catch { }
                    Environment.Exit(0);
                });
                return "{\"ok\":true}";
            }
            if (action == "connect") return Connect(Json.Field(body, "mode"));
            if (action == "disconnect")
            {
                StopEngine();
                return "{\"ok\":true,\"status\":" + StatusJson() + "}";
            }
            if (action == "diag")
            {
                string target = Json.Field(body, "ip");
                int port = 443;
                var dialer = new FragDirectDialer(Interfaces.Find(), 8000);
                var done = new System.Threading.ManualResetEvent(false);
                string error = null;
                bool ok = false;
                var watch = System.Diagnostics.Stopwatch.StartNew();
                dialer.Connect(IPAddress.Parse(target), port, null, delegate(IEgress egress, string err)
                {
                    error = err;
                    ok = egress != null;
                    if (egress != null) egress.Close();
                    done.Set();
                });
                done.WaitOne(12000);
                watch.Stop();
                return "{\"ok\":" + (ok ? "true" : "false") + ",\"ms\":" + watch.ElapsedMilliseconds +
                       ",\"error\":\"" + Json.Escape(error) + "\"}";
            }
            if (action == "set-scope")
            {
                string processes = Json.Field(body, "processes");
                string domains = Json.Field(body, "domains");
                bool allApps = body.IndexOf("\"allApps\":true", StringComparison.Ordinal) >= 0;
                lock (_gate)
                {
                    if (_profile != null)
                    {
                        var names = new List<string>();
                        if (!string.IsNullOrEmpty(processes))
                            foreach (string name in processes.Split(',')) if (name.Trim().Length > 0) names.Add(name.Trim());
                        _profile.ProcessNames = names;
                        if (!string.IsNullOrEmpty(domains))
                        {
                            var suffixes = new List<string>();
                            foreach (string name in domains.Split(',')) if (name.Trim().Length > 0) suffixes.Add(name.Trim());
                            _profile.DomainSuffixes = suffixes;
                        }
                        _profile.AllApps = allApps;
                    }
                    CableEngine engine = _engine;
                    if (engine != null) engine.InvalidateDnsTags();
                }
                Log("kapsam güncellendi: " + processes);
                return "{\"ok\":true,\"status\":" + StatusJson() + "}";
            }
            if (action == "set-mode")
            {
                string mode = Json.Field(body, "mode");
                if (string.IsNullOrEmpty(mode)) return "{\"ok\":false,\"error\":\"mode\"}";
                bool restart = _engine != null;
                StopEngine();
                if (restart) return Connect(mode);
                return "{\"ok\":true}";
            }
            return "{\"ok\":false,\"error\":\"bilinmeyen action\"}";
        }

        private string Connect(string requestedMode)
        {
            lock (_gate)
            {
                StopEngineLocked();
                string mode = string.IsNullOrEmpty(requestedMode) ? "auto" : requestedMode;
                string chosen = mode;
                if (mode == "auto")
                {
                    chosen = TryWarp() ? "warp" : "dpi";
                    Log("auto: seçilen mod " + chosen);
                }
                try
                {
                    StartEngine(chosen);
                    return "{\"ok\":true,\"mode\":\"" + chosen + "\",\"status\":" + StatusJson() + "}";
                }
                catch (Exception ex)
                {
                    Log("başlatma hatası: " + ex.Message);
                    return "{\"ok\":false,\"error\":\"" + Json.Escape(ex.Message) + "\"}";
                }
            }
        }

        private bool TryWarp()
        {
            WarpAccountFile account = WarpAccountFile.Load(_accountPath);
            if (account == null) return false;
            var config = new WireGuardConfig();
            config.LocalPrivateKey = account.PrivateKey;
            config.PeerPublicKey = account.PeerPublicKey;
            config.Reserved = account.Reserved;
            config.Interface = Interfaces.Find();
            config.Endpoints.Add(new IPEndPoint(IPAddress.Parse("162.159.192.2"), 2408));
            try
            {
                using (var tunnel = new WireGuardTunnel(config))
                {
                    tunnel.Start();
                    return tunnel.HandshakeBlocking(2500);
                }
            }
            catch { return false; }
        }

        private void StartEngine(string mode)
        {
            WarpAccountFile account = null;
            var profile = new CableProfile();
            if (!string.IsNullOrEmpty(AdapterName)) profile.AdapterName = AdapterName;
            profile.Mode = mode;
            profile.Log = Log;
            profile.UseDnsTagScope = true;
            if (!string.IsNullOrEmpty(IpV6)) profile.IpV6 = IpV6;
            if (!string.IsNullOrEmpty(WintunPath)) profile.WintunPath = WintunPath;
            profile.FailClosed = FailClosed;
            if (!string.IsNullOrEmpty(OutboundFile))
            {
                List<OutboundSpec> fromFile;
                string fileError;
                if (!OutboundSpec.ParseFile(OutboundFile, out fromFile, out fileError))
                    throw new InvalidOperationException("çıkış dosyası geçersiz: " + fileError);
                profile.Outbounds.AddRange(fromFile);
            }
            if (OutboundUris != null)
            {
                foreach (string uri in OutboundUris)
                {
                    OutboundSpec outbound;
                    string outboundError;
                    if (!OutboundSpec.TryParse(uri, out outbound, out outboundError))
                        throw new InvalidOperationException("çıkış tanımı geçersiz: " + outboundError);
                    profile.Outbounds.Add(outbound);
                }
            }
            if (!string.IsNullOrEmpty(OutboundUri))
            {
                OutboundSpec outbound;
                string outboundError;
                if (!OutboundSpec.TryParse(OutboundUri, out outbound, out outboundError))
                    throw new InvalidOperationException("çıkış tanımı geçersiz: " + outboundError);
                profile.Outbounds.Add(outbound);
            }
            if (profile.Outbounds.Count > 0) Log("çıkış: " + profile.Outbounds.Count + " aday");
            foreach (string name in _scope) profile.ProcessNames.Add(name);
            if (!string.IsNullOrEmpty(ScopeFile))
            {
                if (Cable.Engine.ScopeFile.Load(ScopeFile, profile)) Log("kapsam dosyası yüklendi: " + ScopeFile);
                else Log("kapsam dosyası okunamadı: " + ScopeFile);
            }
            foreach (string domain in _domains) profile.DomainSuffixes.Add(domain);

            if (mode == "warp")
            {
                account = WarpAccountFile.Load(_accountPath);
                if (account == null) throw new InvalidOperationException("WARP hesabı yok");
                profile.WarpAddress = IPAddress.Parse(account.AddressV4);
                IPAddress warpV6;
                if (!string.IsNullOrEmpty(account.AddressV6) &&
                    IPAddress.TryParse(account.AddressV6.Split('/')[0], out warpV6)) profile.WarpAddressV6 = warpV6;
                var config = new WireGuardConfig();
                config.LocalPrivateKey = account.PrivateKey;
                config.PeerPublicKey = account.PeerPublicKey;
                config.Reserved = account.Reserved;
                config.Endpoints.Add(new IPEndPoint(IPAddress.Parse("162.159.192.2"), 2408));
                profile.WireGuard = config;
            }

            var engine = new CableEngine(profile);
            engine.Start();
            _engine = engine;
            _profile = profile;
            Log("tünel bağlı · " + mode);
        }

        private void StopEngine()
        {
            lock (_gate) { StopEngineLocked(); }
        }

        private void StopEngineLocked()
        {
            if (_engine == null) return;
            try { _engine.Stop(); } catch { }
            _engine = null;
            _profile = null;
        }

        // --------------------------------------------------------------- output --
        private string StatusJson()
        {
            CableStatus status = _engine == null ? new CableStatus() : _engine.Status;
            var json = new StringBuilder();
            json.Append("{");
            json.Append("\"app\":\"CableEngine\",\"version\":\"").Append(Json.Escape(AppInfo.Version)).Append("\",\"build\":\"").Append(Json.Escape(AppInfo.Commit)).Append("\",");
            json.Append("\"port\":").Append(_currentPort).Append(",");
            json.Append("\"running\":").Append(status.Running ? "true" : "false").Append(",");
            json.Append("\"mode\":\"").Append(Json.Escape(status.Mode)).Append("\",");
            json.Append("\"outbound\":\"").Append(Json.Escape(status.Outbound)).Append("\",");
            json.Append("\"adapter\":\"").Append(Json.Escape(status.Adapter)).Append("\",");
            json.Append("\"tun\":\"").Append(Json.Escape(status.TunAddress)).Append("\",");
            json.Append("\"healthy\":").Append(status.TunnelHealthy ? "true" : "false").Append(",");
            json.Append("\"connections\":").Append(status.ActiveConnections).Append(",");
            json.Append("\"tcpTotal\":").Append(status.TcpConnections).Append(",");
            json.Append("\"packetsIn\":").Append(status.PacketsIn).Append(",");
            json.Append("\"packetsOut\":").Append(status.PacketsOut).Append(",");
            json.Append("\"v6Rejected\":").Append(status.V6Rejected).Append(",");
            json.Append("\"v6Tunneled\":").Append(status.V6Tunneled).Append(",");
            json.Append("\"failClosed\":").Append(status.FailClosed ? "true" : "false").Append(",");
            json.Append("\"blockedPrograms\":").Append(status.BlockedPrograms).Append(",");
            json.Append("\"bytesUp\":").Append(status.BytesUp).Append(",");
            json.Append("\"bytesDown\":").Append(status.BytesDown).Append(",");
            json.Append("\"handshakeMs\":").Append(status.HandshakeMs).Append(",");
            json.Append("\"latencyMs\":").Append(status.LatencyMs).Append(",");
            json.Append("\"rxBps\":").Append(status.RxBps).Append(",");
            json.Append("\"txBps\":").Append(status.TxBps).Append(",");
            json.Append("\"endpoint\":\"").Append(Json.Escape(status.Endpoint)).Append("\",");
            json.Append("\"error\":\"").Append(Json.Escape(status.LastError)).Append("\",");
            json.Append("\"history\":["); 
            for (int i = 0; i < status.History.Count; i++) { if (i > 0) json.Append(","); json.Append(status.History[i]); }
            json.Append("],");
            json.Append("\"latencySamples\":[");
            for (int i = 0; i < status.LatencySamples.Count; i++) { if (i > 0) json.Append(","); json.Append(status.LatencySamples[i]); }
            json.Append("],");
            json.Append("\"topApps\":[");
            for (int i = 0; i < status.TopApps.Count; i++)
            {
                if (i > 0) json.Append(",");
                json.Append("{\"name\":\"").Append(Json.Escape(status.TopApps[i].Name))
                    .Append("\",\"up\":").Append(status.TopApps[i].Up)
                    .Append(",\"down\":").Append(status.TopApps[i].Down).Append("}");
            }
            json.Append("],");
            json.Append("\"events\":").Append(EventsJson());
            json.Append("}");
            return json.ToString();
        }

        private string EventsJson()
        {
            var builder = new StringBuilder();
            builder.Append("[");
            List<string> snapshot;
            lock (_gate) { snapshot = new List<string>(_events); }
            int start = snapshot.Count > 50 ? snapshot.Count - 50 : 0;
            for (int i = start; i < snapshot.Count; i++)
            {
                if (i > start) builder.Append(",");
                builder.Append("\"").Append(Json.Escape(snapshot[i])).Append("\"");
            }
            builder.Append("]");
            return builder.ToString();
        }

        private void Log(string message)
        {
            string line = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + " " + message;
            lock (_gate)
            {
                _events.Add(line);
                _eventSeq++;
                if (_events.Count > 400) _events.RemoveAt(0);
            }
            Console.WriteLine(line);
            try
            {
                if (_log == null) _log = new System.IO.StreamWriter(_logPath, true, Encoding.UTF8);
                _log.WriteLine(line);
                _log.Flush();
            }
            catch { }
        }

        public void Dispose()
        {
            _running = false;
            try { if (_listener != null) _listener.Stop(); } catch { }
            StopEngine();
            try { if (_thread != null) _thread.Join(1000); } catch { }
        }
    }

    internal static class Json
    {
        public static string Escape(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            var builder = new StringBuilder(value.Length + 8);
            foreach (char c in value)
            {
                switch (c)
                {
                    case '"': builder.Append("\\\""); break;
                    case '\\': builder.Append("\\\\"); break;
                    case '\n': builder.Append("\\n"); break;
                    case '\r': builder.Append("\\r"); break;
                    case '\t': builder.Append("\\t"); break;
                    default:
                        if (c < 0x20) builder.Append("\\u").Append(((int)c).ToString("x4"));
                        else builder.Append(c);
                        break;
                }
            }
            return builder.ToString();
        }

        /// <summary>Reads a flat string field; enough for the tiny command bodies we accept.</summary>
        public static string Field(string json, string name)
        {
            if (string.IsNullOrEmpty(json)) return null;
            int index = json.IndexOf("\"" + name + "\"", StringComparison.Ordinal);
            if (index < 0) return null;
            int colon = json.IndexOf(':', index);
            if (colon < 0) return null;
            int start = json.IndexOf('"', colon + 1);
            if (start < 0) return null;
            var builder = new StringBuilder();
            for (int i = start + 1; i < json.Length; i++)
            {
                char c = json[i];
                if (c == '\\' && i + 1 < json.Length)
                {
                    i++;
                    builder.Append(json[i]);
                    continue;
                }
                if (c == '"') return builder.ToString();
                builder.Append(c);
            }
            return null;
        }
    }
}










