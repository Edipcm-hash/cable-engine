using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using Cable.Net;
using Cable.Tcp;
using Cable.Tun;
using Cable.Wg;

namespace Cable.Engine
{
    /// <summary>
    /// Wires the pieces into one tunnel: TUN adapter and routes, TCP terminator with a scope
    /// decision per connection, the fragmenting or WireGuard egress, and (later) DNS and UDP.
    ///
    /// In WARP mode the TUN carries two roles at once, told apart by the source address:
    ///   172.20.0.1 (the app)  -> terminate, then dial out bound to the WARP address
    ///   WARP address          -> our own egress sockets; wrap the packet and send it to WG
    /// Replies from WG are injected back into the TUN, where the Windows TCP stack picks
    /// them up, so congestion control and retransmission never leave the kernel.
    /// </summary>
    internal sealed class CableEngine : IDisposable
    {
        private readonly CableProfile _profile;
        private readonly object _gate = new object();
        private readonly CableStatus _status = new CableStatus();
        private readonly List<string> _recent = new List<string>();

        private TunDevice _tun;
        private TcpStack _stack;
        private Thread _timer;
        private volatile bool _running;
        private PhysicalInterface _physical;
        private IDialer _frag;
        private IDialer _direct;
        private IDialer _warp;
        private IDialer _primary;
        private WireGuardTunnel _wireGuard;
        private UdpRelay _udp;
        private Dns.DnsResolver _dns;
        private KillSwitch _killSwitch;
        private long _wgPackets;
        private long _v6Rejected;
        private long _v6Tunneled;
        private bool _routesInstalled;


        public CableEngine(CableProfile profile)
        {
            if (profile == null) throw new ArgumentNullException("profile");
            _profile = profile;
        }

        public CableStatus Status
        {
            get
            {
                lock (_gate)
                {
                    _status.Recent = new List<string>(_recent);
                    return _status;
                }
            }
        }

        private void Log(string message)
        {
            EventHandler<string> handler = null;
            lock (_gate)
            {
                _recent.Add(DateTime.Now.ToString("HH:mm:ss") + " " + message);
                while (_recent.Count > 200) _recent.RemoveAt(0);
                _status.Recent = null;
            }
            if (handler == null) { }
            Action<string> sink = _profile.Log;
            if (sink != null) sink(message);
        }

        public void Start()
        {
            if (_running) return;
            _physical = Interfaces.Find();
            if (_physical == null) throw new InvalidOperationException("fiziksel ağ arayüzü bulunamadı");

            _status.Adapter = _profile.AdapterName;
            _status.TunAddress = _profile.TunnelAddress + "/" + _profile.TunnelPrefix;
            _status.Mode = _profile.Mode;
            _status.StartedAt = DateTime.Now;

            _tun = TunDevice.Open(_profile.WintunPath, _profile.AdapterName, "Cable Engine Tunnel", 0x200000);

            if (_profile.Mode == "warp" && (_profile.WireGuard == null || _profile.WarpAddress == null))
                throw new InvalidOperationException("WARP modu için hesap ve WireGuard yapılandırması gerekli");

            // Fast path: netsh addressed by interface index (~300 ms). If the freshly created
            // adapter is not addressable yet, fall back to one PowerShell call (~1 s).
            string warpText = _profile.Mode == "warp" && _profile.WarpAddress != null ? _profile.WarpAddress.ToString() : "";
            string warpV6Text = _profile.Mode == "warp" && _profile.WarpAddressV6 != null ? _profile.WarpAddressV6.ToString() : "";
            string[] dnsServers = new string[] { "1.1.1.1", "8.8.8.8" };
            string fastError;
            int tunnelIndex = Interfaces.IndexFromLuid(_tun.Luid);
            bool configured = FastConfig.Configure(tunnelIndex, _profile.TunnelAddress.ToString(), _profile.TunnelPrefix,
                _profile.Mtu, warpText, dnsServers, _physical.Index,
                _physical.Gateway == null ? null : _physical.Gateway.ToString(), NextHop(), out fastError);
            if (!configured)
            {
                Log("hızlı yapılandırma olmadı (" + fastError + "), PowerShell'e dönülüyor");
                string output;
                configured = NetworkConfig.ConfigureTunnel(_profile.AdapterName, _profile.TunnelAddress.ToString(),
                    _profile.TunnelPrefix, _profile.Mtu, warpText, dnsServers,
                    _physical.Name, _physical.Gateway == null ? null : _physical.Gateway.ToString(),
                    NextHop(), out output);
                if (!configured) throw new InvalidOperationException("ağ yapılandırması başarısız: " + output);
            }
            if (!NetworkConfig.IsAddressLocal(_profile.TunnelAddress.ToString()))
                throw new InvalidOperationException("tünel adresi bağlanamadı (DAD?)");
            _routesInstalled = true;

            if (_profile.IpV6 == "block" || _profile.IpV6 == "tunnel")
            {
                string v6Error;
                bool v6 = FastConfig.ConfigureV6(tunnelIndex, _profile.V6CaptureAddress, _profile.V6Prefix, _profile.Mtu, warpV6Text, out v6Error);
                if (!v6)
                {
                    Log("IPv6 yapılandırması hızlı yoldan olmadı (" + v6Error + "), PowerShell'e dönülüyor");
                    if (!NetworkConfig.ConfigureV6(_profile.AdapterName, _profile.V6CaptureAddress, _profile.V6Prefix,
                            _profile.Mtu, warpV6Text, out v6Error))
                        Log("uyarı: IPv6 bloğu etkin değil, v6 trafiği sızabilir: " + v6Error);
                }
            }

            if (_profile.FailClosed)
            {
                _killSwitch = new KillSwitch(_physical.Name);
                _killSwitch.Exclude(SelfPath());
                List<string> programs = KillSwitch.ResolvePaths(_profile.ProcessNames);
                if (_killSwitch.Install(programs))
                    Log("kill switch: " + _killSwitch.Installed + " kural · " + _physical.Name);
                else Log("uyarı: kill switch kurulamadı, kapsam düşerse gerçek hatta döner");
                _status.FailClosed = true;
                _status.BlockedPrograms = _killSwitch.Count;
            }

            _direct = new DirectDialer(_physical, _profile.DialTimeoutMs);
            _frag = _profile.FragPort > 0
                ? (IDialer)new FragDialer(_profile.FragPort, _profile.DialTimeoutMs)
                : new FragDirectDialer(_physical, _profile.DialTimeoutMs);
            _warp = _profile.Mode == "warp" ? new WarpDialer(_profile.WarpAddress, _profile.WarpAddressV6, _profile.DialTimeoutMs) : null;

            // A profile outbound (SOCKS5, HTTP CONNECT, VLESS, warp, direct) replaces the mode's
            // default for scoped traffic. Several of them form a failover chain.
            if (_profile.Outbounds.Count > 0)
            {
                List<OutboundSpec> specs = _profile.Outbounds;
                if (specs.Count == 1)
                {
                    _primary = OutboundSpec.CreateDialer(specs[0], _physical, _profile.DialTimeoutMs, _profile.WarpAddress, _profile.WarpAddressV6);
                    _status.Outbound = specs[0].Display;
                }
                else
                {
                    var chain = new OutboundChain();
                    foreach (OutboundSpec spec in specs)
                    {
                        if (spec.Kind == OutboundKind.Warp && _profile.Mode != "warp")
                            throw new InvalidOperationException("warp çıkışı için --mode warp gerekli");
                        chain.Add(OutboundSpec.CreateDialer(spec, _physical, _profile.DialTimeoutMs, _profile.WarpAddress, _profile.WarpAddressV6), spec.Display);
                    }
                    _primary = chain;
                    _status.Outbound = chain.Display;
                }
            }
            else
            {
                _status.Outbound = _profile.Mode == "warp" ? "warp" : "dpi";
            }

            if (_profile.Mode == "warp")
            {
                _profile.WireGuard.Interface = _physical;
                _wireGuard = new WireGuardTunnel(_profile.WireGuard);
                _wireGuard.OnPacket = OnWireGuardPacket;
                _wireGuard.Start();
            }

            // DNS goes through the tunnel as DoH: the ISP answers on UDP/53 are poisoned.
            _dns = new Dns.DnsResolver(_profile.DomainSuffixes);
            _udp = new UdpRelay(_profile.TunnelAddress, _profile.WarpAddress, _profile.WarpAddressV6, _physical,
                delegate(byte[] packet) { TunDevice tun = _tun; if (tun != null) tun.Send(packet, packet.Length); },
                delegate(byte[] packet, int length) { WireGuardTunnel wg = _wireGuard; if (wg != null) wg.Send(packet, length); },
                _dns);
            IPAddress v6Capture = null;
            if (_profile.IpV6 == "tunnel") IPAddress.TryParse(_profile.V6CaptureAddress, out v6Capture);
            _stack = new TcpStack(_profile.TunnelAddress, v6Capture, new ScopeRouter(this), delegate(byte[] packet) { _tun.Send(packet, packet.Length); });
            _stack.LogSink = Log;

            _running = true;
            _tun.Start(OnTunPacket);

            _timer = new Thread(TimerLoop) { IsBackground = true, Name = "cable-timer" };
            _timer.Start();

            _status.Running = true;
            _status.TunUp = true;
            Log("tünel başladı · " + _profile.Mode + " · " + _profile.TunnelAddress + " · " + _physical +
                " · çıkış " + _status.Outbound);

        }

        private void InstallRoutes()
        {
            string error;
            bool ok = true;
            ok &= NetworkConfig.AddRoute(_profile.AdapterName, "0.0.0.0", 1, NextHop(), 1, out error);
            ok &= NetworkConfig.AddRoute(_profile.AdapterName, "128.0.0.0", 1, NextHop(), 1, out error);
            // Shadow routes so interface-bound sockets (WG, direct dials) can still resolve
            // a route through the physical adapter while the tunnel owns the default path.
            if (_physical.Gateway != null)
            {
                NetworkConfig.AddRoute(_physical.Name, "0.0.0.0", 1, _physical.Gateway.ToString(), 9000, out error);
                NetworkConfig.AddRoute(_physical.Name, "128.0.0.0", 1, _physical.Gateway.ToString(), 9000, out error);
            }
            _routesInstalled = ok;
            if (!ok) Log("uyarı: bazı rotalar kurulamadı: " + error);
        }

        private string NextHop()
        {
            return NextHopAddress(_profile.TunnelAddress).ToString();
        }

        private static IPAddress NextHopAddress(IPAddress tunnelAddress)
        {
            byte[] bytes = tunnelAddress.GetAddressBytes();
            bytes[3] = (byte)(bytes[3] + 1);
            return new IPAddress(bytes);
        }

        private void RemoveRoutes()
        {
            if (!_routesInstalled) return;
            NetworkConfig.DeleteRoute(_profile.AdapterName, "0.0.0.0", 1, NextHop());
            NetworkConfig.DeleteRoute(_profile.AdapterName, "128.0.0.0", 1, NextHop());
            if (_physical != null && _physical.Gateway != null)
            {
                NetworkConfig.DeleteRoute(_physical.Name, "0.0.0.0", 1, _physical.Gateway.ToString());
                NetworkConfig.DeleteRoute(_physical.Name, "128.0.0.0", 1, _physical.Gateway.ToString());
            }
            _routesInstalled = false;
        }

        public void Stop()
        {
            if (!_running && _tun == null) return;
            _running = false;
            if (_timer != null) { try { _timer.Join(800); } catch { } _timer = null; }
            if (_stack != null) { try { _stack.CloseAll(); } catch { } _stack = null; }
            if (_wireGuard != null) { try { _wireGuard.Dispose(); } catch { } _wireGuard = null; }
            if (_udp != null) { try { _udp.Dispose(); } catch { } _udp = null; }
            if (_dns != null) { try { _dns.Dispose(); } catch { } _dns = null; }
            RemoveRoutes();
            if (_tun != null) { try { _tun.Dispose(); } catch { } _tun = null; }
            if (_killSwitch != null) { try { _killSwitch.RemoveAll(); } catch { } _killSwitch = null; }
            lock (_gate)
            {
                _status.Running = false;
                _status.TunUp = false;
                _status.TunnelHealthy = false;
            }
            Log("tünel durdu");
        }

        // ------------------------------------------------------------ data path --
        private void OnTunPacket(byte[] packet, int length)
        {
            if (packet != null && length > 0 && (packet[0] >> 4) == 6)
            {
                // Our own v6 egress sockets are bound to the WARP address that lives on the
                // adapter; those packets come back here and must be wrapped into WireGuard.
                IpPacket ownV6;
                if (_profile.Mode == "warp" && _profile.WarpAddressV6 != null &&
                    Ipv6.TryParse(packet, length, out ownV6) && ownV6.Source.Equals(_profile.WarpAddressV6))
                {
                    WireGuardTunnel ownTunnel = _wireGuard;
                    if (ownTunnel != null && ownTunnel.Send(packet, length))
                        Interlocked.Increment(ref _wgPackets);
                    return;
                }

                // In block mode we capture v6 and answer with a refusal, so a scoped app
                // cannot silently leave on the real line.
                if (_profile.IpV6 == "block")
                {
                    Interlocked.Increment(ref _v6Rejected);
                    byte[] refuse = Ipv6.BuildReject(packet, length);
                    TunDevice tun = _tun;
                    if (refuse != null && tun != null) tun.Send(refuse, refuse.Length);
                    return;
                }
                if (_profile.IpV6 == "tunnel")
                {
                    IpPacket v6;
                    if (!Ipv6.TryParse(packet, length, out v6)) return;
                    Interlocked.Increment(ref _v6Tunneled);
                    if (v6.Protocol == Ipv4.ProtocolTcp)
                    {
                        TcpStack v6Stack = _stack;
                        if (v6Stack != null) v6Stack.HandlePacket(packet, length);
                    }
                    else if (v6.Protocol == Ipv4.ProtocolUdp)
                    {
                        UdpRelay v6Relay = _udp;
                        if (v6Relay != null) v6Relay.HandleFromTun(packet, length, v6);
                    }
                }
                return;
            }

            IpPacket ip;
            if (!Ipv4.TryParse(packet, length, out ip)) return;

            if (_profile.Mode == "warp" && _profile.WarpAddress != null && ip.Source.Equals(_profile.WarpAddress))
            {
                // our own egress socket heading for the internet: this is what WG carries
                WireGuardTunnel wireGuard = _wireGuard;
                if (wireGuard != null && wireGuard.Send(packet, length))
                {
                    Interlocked.Increment(ref _wgPackets);
                }
                return;
            }

            if (ip.Protocol == Ipv4.ProtocolTcp)
            {
                TcpStack stack = _stack;
                if (stack != null) stack.HandlePacket(packet, length);
            }
            else if (ip.Protocol == Ipv4.ProtocolUdp)
            {
                UdpRelay udp = _udp;
                if (udp != null) udp.HandleFromTun(packet, length, ip);
            }
        }

        private void OnWireGuardPacket(byte[] packet)
        {
            TunDevice tun = _tun;
            if (tun == null) return;
            IpPacket ip;
            bool parsed = Ipv4.TryParse(packet, packet.Length, out ip);
            if (!parsed && _profile.WarpAddressV6 != null) parsed = Ipv6.TryParse(packet, packet.Length, out ip);
            if (parsed && ip.Protocol == Ipv4.ProtocolUdp)
            {
                UdpRelay udp = _udp;
                if (udp != null) udp.HandleFromWireGuard(packet, packet.Length, ip);
                return;
            }
            tun.Send(packet, packet.Length);
        }

        private void TimerLoop()
        {
            while (_running)
            {
                Thread.Sleep(100);
                try
                {
                    TcpStack stack = _stack;
                    if (stack != null) stack.Tick();
                    UdpRelay udp = _udp;
                    if (udp != null) udp.Tick();
                    UpdateStatus();
                    if ((DateTime.UtcNow - _lastProbe).TotalSeconds >= 15)
                    {
                        _lastProbe = DateTime.UtcNow;
                        ProbeLatency();
                    }
                }
                catch (Exception ex) { Log("timer: " + ex.Message); }
            }
        }

        public void UpdateStatus()
        {
            TcpStack stack = _stack;
            TunDevice tun = _tun;
            lock (_gate)
            {
                if (stack != null)
                {
                    _status.ActiveConnections = stack.Count;
                    _status.TcpConnections = stack.ConnectionsOpened;
                }
                if (tun != null)
                {
                    _status.PacketsIn = tun.PacketsIn;
                    _status.PacketsOut = tun.PacketsOut;
                }
                _status.V6Rejected = Interlocked.Read(ref _v6Rejected);
                _status.V6Tunneled = Interlocked.Read(ref _v6Tunneled);
                _status.FailClosed = _profile.FailClosed;
                _status.BlockedPrograms = _killSwitch == null ? 0 : _killSwitch.Installed;
                if (_wireGuard != null)
                {
                    _status.HandshakeMs = _wireGuard.HandshakeRttMs;
                    _status.Endpoint = _wireGuard.Endpoint == null ? "" : _wireGuard.Endpoint.ToString();
                    _status.BytesUp = _wireGuard.BytesSent;
                    _status.BytesDown = _wireGuard.BytesReceived;
                    _status.TunnelHealthy = _wireGuard.SessionValid;
                }
                else
                {
                    // DPI: the tunnel is as healthy as the last end-to-end probe.
                    _status.TunnelHealthy = _status.LatencyMs > 0 && _status.LatencyMs < 4000;
                }
                SampleTraffic();
                SampleApps();
            }
        }

        private readonly object _appGate = new object();
        private readonly Dictionary<string, string> _flowOwners = new Dictionary<string, string>(StringComparer.Ordinal);
        private readonly Dictionary<string, long[]> _appLastSeen = new Dictionary<string, long[]>(StringComparer.Ordinal);
        private readonly Dictionary<string, long[]> _appTotals = new Dictionary<string, long[]>(StringComparer.Ordinal);

        /// <summary>
        /// Per-application traffic, the replacement for Clash's /connections view. Live
        /// connections contribute their delta since the previous sample; totals survive the
        /// connection so the dashboard does not lose them on close.
        /// </summary>
        private void SampleApps()
        {
            TcpStack stack = _stack;
            if (stack == null) return;
            List<TcpConnection> connections = stack.Snapshot();
            lock (_appGate)
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (TcpConnection connection in connections)
                {
                    seen.Add(connection.Key);
                    string owner;
                    if (!_flowOwners.TryGetValue(connection.Key, out owner) || string.IsNullOrEmpty(owner))
                        owner = connection.Host;
                    if (string.IsNullOrEmpty(owner)) owner = "bilinmiyor";

                    long[] last;
                    if (!_appLastSeen.TryGetValue(connection.Key, out last))
                    {
                        last = new long[2];
                        _appLastSeen[connection.Key] = last;
                    }
                    long[] totals;
                    if (!_appTotals.TryGetValue(owner, out totals))
                    {
                        totals = new long[2];
                        _appTotals[owner] = totals;
                    }
                    totals[0] += Math.Max(0, connection.BytesUp - last[0]);
                    totals[1] += Math.Max(0, connection.BytesDown - last[1]);
                    last[0] = connection.BytesUp;
                    last[1] = connection.BytesDown;
                }
                _status.TopApps.Clear();
                foreach (KeyValuePair<string, long[]> pair in _appTotals)
                {
                    var app = new AppTraffic();
                    app.Name = pair.Key;
                    app.Up = pair.Value[0];
                    app.Down = pair.Value[1];
                    _status.TopApps.Add(app);
                }
                _status.TopApps.Sort(delegate(AppTraffic left, AppTraffic right)
                {
                    return (right.Up + right.Down).CompareTo(left.Up + left.Down);
                });
                while (_status.TopApps.Count > 8) _status.TopApps.RemoveAt(8);
                if (_flowOwners.Count > 4096) _flowOwners.Clear();
                if (_appLastSeen.Count > 4096) _appLastSeen.Clear();
            }
        }

        private long _lastRx, _lastTx;
        private DateTime _lastSample = DateTime.MinValue;
        private DateTime _lastProbe = DateTime.MinValue;
        private volatile bool _probeBusy;

        /// <summary>Per-second rates and a 60 point history, which is what the dashboard draws.</summary>
        private void SampleTraffic()
        {
            CableStatus status = _status;
            if (_tun == null) return;
            long rx = _tun.BytesIn;
            long tx = _tun.BytesOut;
            if (_lastSample == DateTime.MinValue)
            {
                _lastSample = DateTime.UtcNow;
                _lastRx = rx;
                _lastTx = tx;
                return;
            }
            double seconds = (DateTime.UtcNow - _lastSample).TotalSeconds;
            if (seconds < 1.0) return;
            long deltaRx = rx - _lastRx;
            long deltaTx = tx - _lastTx;
            if (deltaRx < 0) deltaRx = 0;
            if (deltaTx < 0) deltaTx = 0;
            _lastRx = rx;
            _lastTx = tx;
            _lastSample = DateTime.UtcNow;
            status.RxBps = (long)(deltaRx / seconds);
            status.TxBps = (long)(deltaTx / seconds);
            status.BytesUp = tx;
            status.BytesDown = rx;
            status.History.Add(status.RxBps);
            while (status.History.Count > 60) status.History.RemoveAt(0);
        }

        /// <summary>
        /// Measures the real path a scoped connection would take: a TCP connect through the
        /// mode's own dialer. Runs off the timer thread so a slow probe never stalls packets.
        /// </summary>
        private void ProbeLatency()
        {
            if (_probeBusy) return;
            IDialer dialer = _primary ?? (_profile.Mode == "warp" ? (IDialer)_warp : _frag);
            if (dialer == null) return;
            _probeBusy = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                var watch = System.Diagnostics.Stopwatch.StartNew();
                var done = new ManualResetEvent(false);
                bool ok = false;
                try
                {
                    dialer.Connect(IPAddress.Parse("1.1.1.1"), 443, null, delegate(IEgress egress, string error)
                    {
                        if (egress != null)
                        {
                            ok = true;
                            egress.Close();
                        }
                        done.Set();
                    });
                    if (done.WaitOne(5000)) watch.Stop();
                }
                catch { }
                int ms = ok ? (int)watch.ElapsedMilliseconds : -1;
                lock (_gate)
                {
                    _status.LatencyMs = ms;
                    if (ok)
                    {
                        _status.LatencySamples.Add(ms);
                        while (_status.LatencySamples.Count > 20) _status.LatencySamples.RemoveAt(0);
                        _status.LastError = "";
                    }
                    else
                    {
                        _status.LastError = "gecikme ölçülemedi";
                    }
                }
                _probeBusy = false;
            });
        }

        // ---------------------------------------------------------------- scope --
        private sealed class ScopeRouter : ITcpRouter
        {
            private readonly CableEngine _engine;
            public ScopeRouter(CableEngine engine) { _engine = engine; }

            public IDialer Route(TcpSegment syn, out string host)
            {
                host = null;
                return _engine.SelectDialer(syn);
            }
        }

        private IDialer SelectDialer(TcpSegment syn)
        {
            FlowOwner owner = ProcessLookup.ForTcp(syn.Destination, syn.DestinationPort, syn.SourcePort);
            string key = syn.Destination + ":" + syn.DestinationPort + ":" + syn.SourcePort;
            lock (_appGate)
            {
                _flowOwners[key] = owner == null ? "" : owner.ImageName;
            }
            // The engine's own resolver and probes must follow the tunnel too.
            bool scoped = owner != null && owner.Pid == System.Diagnostics.Process.GetCurrentProcess().Id;
            if (!scoped) scoped = IsScoped(owner, syn.Destination);
            // NOTE: a DNS tag must not widen the scope while an external fragmenting proxy is
            // in use: the proxy dials the same tagged addresses and would loop into the tunnel.
            // Kept for the in-process fragmenter, where the helper cannot be a separate process.
            // Domain rules are independent of process rules (same as sing-box): a connection
            // to a scoped domain is tunneled whichever process opened it. Scope changes must
            // clear the tag table, otherwise a disabled profile keeps matching old addresses.
            if (!scoped && _profile.UseDnsTagScope && _dns != null && _dns.TagFor(syn.Destination) != null) scoped = true;
            if (!scoped)
            {
                if (_profile.AllApps && !IsPrivate(syn.Destination)) scoped = true;
            }
            if (scoped && _profile.FailClosed && _killSwitch != null && owner != null &&
                !string.IsNullOrEmpty(owner.ImagePath))
            {
                KillSwitch guard = _killSwitch;
                string imagePath = owner.ImagePath;
                ThreadPool.QueueUserWorkItem(delegate { try { guard.Ensure(imagePath); } catch { } });
            }
            if (!scoped) return _direct;

            if (_primary != null) return _primary;
            if (_profile.Mode == "warp") return _warp;
            return _frag ?? _direct;
        }

        private bool IsScoped(FlowOwner owner, IPAddress destination)
        {
            if (owner == null) return false;
            foreach (string name in _profile.ProcessNames)
            {
                if (string.Equals(owner.ImageName, name, StringComparison.OrdinalIgnoreCase)) return true;
            }
            foreach (string prefix in _profile.ProcessPrefixes)
            {
                if (!string.IsNullOrEmpty(owner.ImagePath) &&
                    owner.ImagePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static string SelfPath()
        {
            try { return System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName; }
            catch { return ""; }
        }

        private static bool IsPrivate(IPAddress address)
        {
            byte[] bytes = address.GetAddressBytes();
            if (bytes[0] == 10) return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 169 && bytes[1] == 254) return true;
            if (bytes[0] == 127) return true;
            return false;
        }

        /// <summary>Called when the scope changes: old domain→IP tags must not keep scoping.</summary>
        public void InvalidateDnsTags()
        {
            Dns.DnsResolver resolver = _dns;
            if (resolver != null) resolver.ClearTags();
        }

        public void Dispose()
        {
            Stop();
        }
    }
}







