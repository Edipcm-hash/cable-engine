using System;
using System.Collections.Generic;
using System.Net;
using Cable.Net;

namespace Cable.Engine
{
    internal sealed class CableProfile
    {
        public string Mode = "dpi";                 // warp | dpi

        /// <summary>Where scoped connections go on the internet leg. Null keeps the mode default.</summary>
        public OutboundSpec Outbound;

        /// <summary>Several outbounds: tried in order, first success wins (a profile/subscription).</summary>
        public List<OutboundSpec> Outbounds = new List<OutboundSpec>();

        public string AdapterName = "Cable";
        public string WintunPath = @"C:\ProgramData\NestOfNET\wintun.dll";
        public IPAddress TunnelAddress = IPAddress.Parse("172.20.0.1");
        public int TunnelPrefix = 30;
        public int Mtu = 1280;

        /// <summary>"off" or "block": in block mode IPv6 packets are captured and refused.</summary>
        public string IpV6 = "off";
        /// <summary>Block scoped programs on the physical NIC so a crash cannot leak.</summary>
        public bool FailClosed;
        public string V6CaptureAddress = "fd00:cab1:e::1";
        public int V6Prefix = 126;

        public int FragPort = 0;   // 0 = in-process TLS recorder; >0 = external proxy (tests only)

        public IPAddress WarpAddress;
        public Wg.WireGuardConfig WireGuard;

        public bool AllApps;
        public List<string> ProcessNames = new List<string>();
        public List<string> ProcessPrefixes = new List<string>();
        public List<string> DomainSuffixes = new List<string>();

        public bool UseDnsTagScope = false;
        public int DialTimeoutMs = 8000;
        public Action<string> Log;
    }

    internal sealed class AppTraffic
    {
        public string Name = "";
        public long Up;
        public long Down;
        public string Display { get { return Name + " · ↓" + Down + " ↑" + Up; } }
    }

    internal sealed class CableStatus
    {
        public bool Running;
        public string Mode = "";
        public string Adapter = "";
        public string TunAddress = "";
        public bool TunUp;
        public bool TunnelHealthy;
        public string Outbound = "";
        public string LastError = "";
        public int ActiveConnections;
        public long TcpConnections;
        public long BytesUp;
        public long BytesDown;
        public long PacketsIn;
        public long PacketsOut;
        public long V6Rejected;
        public long V6Tunneled;
        public bool FailClosed;
        public int BlockedPrograms;
        public int LatencyMs = -1;
        public long RxBps;
        public long TxBps;
        public List<long> History = new List<long>();
        public List<int> LatencySamples = new List<int>();
        public List<AppTraffic> TopApps = new List<AppTraffic>();
        public int HandshakeMs = -1;
        public string Endpoint = "";
        public DateTime StartedAt;
        public List<string> Recent = new List<string>();
    }
}




