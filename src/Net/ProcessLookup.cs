using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Cable.Net
{
    internal sealed class FlowOwner
    {
        public int Pid;
        public string ImageName = "";
        public string ImagePath = "";
        public override string ToString() { return ImageName + " (" + Pid + ")"; }
    }

    /// <summary>
    /// Maps a captured 4-tuple back to the process that owns it. The owner table is cached
    /// for a short interval: a browser opening ten sockets should not pay for ten full
    /// GetExtendedTcpTable scans. A missing entry forces one refresh so a new connection is
    /// not misrouted. Image paths have their own 30 s cache.
    /// </summary>
    internal static class ProcessLookup
    {
        private const int AfInet = 2;
        private const int TcpTableOwnerPidAll = 5;
        private const int UdpTableOwnerPid = 1;
        private const uint ErrorInsufficientBuffer = 122;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int addressFamily, int tableClass, uint reserved);
        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int addressFamily, int tableClass, uint reserved);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder name, ref int size);

        private const uint ProcessQueryLimitedInformation = 0x1000;
        private static readonly TimeSpan TableTtl = TimeSpan.FromMilliseconds(250);
        private static readonly object Gate = new object();

        private sealed class CacheEntry
        {
            public FlowOwner Owner;
            public DateTime At;
        }

        // The owner table is indexed by the exact 4-tuple, so a SYN lookup is a hash hit
        // instead of a linear scan over every socket on the machine.
        private static Dictionary<long, int> _tcpIndex;
        private static DateTime _tcpAt = DateTime.MinValue;
        private static Dictionary<int, int> _udpIndex;
        private static DateTime _udpAt = DateTime.MinValue;

        private static readonly Dictionary<int, CacheEntry> ImageCache = new Dictionary<int, CacheEntry>();

        public static FlowOwner ForTcp(IPAddress remote, int remotePort, int localPort)
        {
            uint remoteValue = RemoteValue(remote);
            int remotePortNetwork = NetworkPort(remotePort);
            int localPortNetwork = NetworkPort(localPort);
            int pid = 0;
            lock (Gate)
            {
                if (_tcpIndex == null || DateTime.UtcNow - _tcpAt > TableTtl) RefreshTcpLocked();
                pid = FindTcpLocked(remoteValue, remotePortNetwork, localPortNetwork);
                if (pid == 0)
                {
                    RefreshTcpLocked();
                    pid = FindTcpLocked(remoteValue, remotePortNetwork, localPortNetwork);
                }
            }
            if (pid == 0) return null;
            var owner = new FlowOwner();
            owner.Pid = pid;
            FillImage(owner);
            return owner;
        }

        public static FlowOwner ForUdp(int localPort)
        {
            int localPortNetwork = NetworkPort(localPort);
            int pid = 0;
            lock (Gate)
            {
                if (_udpIndex == null || DateTime.UtcNow - _udpAt > TableTtl) RefreshUdpLocked();
                pid = FindUdpLocked(localPortNetwork);
                if (pid == 0)
                {
                    RefreshUdpLocked();
                    pid = FindUdpLocked(localPortNetwork);
                }
            }
            if (pid == 0) return null;
            var owner = new FlowOwner();
            owner.Pid = pid;
            FillImage(owner);
            return owner;
        }

        private static long TcpKey(uint remoteAddress, int remotePort, int localPort)
        {
            // 16 + 16 + 32 bits: exactly the 4-tuple, no string allocation per lookup.
            return ((long)localPort << 48) | ((long)remotePort << 32) | (long)remoteAddress;
        }

        private static int FindTcpLocked(uint remoteAddress, int remotePort, int localPort)
        {
            int pid;
            return _tcpIndex != null && _tcpIndex.TryGetValue(TcpKey(remoteAddress, remotePort, localPort), out pid) ? pid : 0;
        }

        private static int FindUdpLocked(int localPort)
        {
            int pid;
            return _udpIndex != null && _udpIndex.TryGetValue(localPort, out pid) ? pid : 0;
        }

        private static void RefreshTcpLocked()
        {
            IntPtr table = IntPtr.Zero;
            try
            {
                int size = 0;
                uint status = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (status != ErrorInsufficientBuffer && status != 0) return;
                if (size <= 0) return;
                table = Marshal.AllocHGlobal(size);
                status = GetExtendedTcpTable(table, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (status != 0) return;

                int count = Marshal.ReadInt32(table);
                IntPtr row = new IntPtr(table.ToInt64() + 4);
                var index = new Dictionary<long, int>(count);
                for (int i = 0; i < count; i++)
                {
                    // MIB_TCPROW_OWNER_PID: state(0) localAddr(4) localPort(8) remoteAddr(12)
                    //                       remotePort(16) owningPid(20)
                    IntPtr current = new IntPtr(row.ToInt64() + i * 24);
                    int localPort = Marshal.ReadInt32(current, 8);
                    uint remoteAddress = (uint)Marshal.ReadInt32(current, 12);
                    int remotePort = Marshal.ReadInt32(current, 16);
                    int pid = Marshal.ReadInt32(current, 20);
                    if (pid != 0) index[TcpKey(remoteAddress, remotePort, localPort)] = pid;
                }
                _tcpIndex = index;
                _tcpAt = DateTime.UtcNow;
            }
            catch { }
            finally
            {
                if (table != IntPtr.Zero) Marshal.FreeHGlobal(table);
            }
        }

        private static void RefreshUdpLocked()
        {
            IntPtr table = IntPtr.Zero;
            try
            {
                int size = 0;
                uint status = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AfInet, UdpTableOwnerPid, 0);
                if (status != ErrorInsufficientBuffer && status != 0) return;
                if (size <= 0) return;
                table = Marshal.AllocHGlobal(size);
                status = GetExtendedUdpTable(table, ref size, false, AfInet, UdpTableOwnerPid, 0);
                if (status != 0) return;

                int count = Marshal.ReadInt32(table);
                IntPtr row = new IntPtr(table.ToInt64() + 4);
                var index = new Dictionary<int, int>(count);
                for (int i = 0; i < count; i++)
                {
                    IntPtr current = new IntPtr(row.ToInt64() + i * 12);
                    int localPort = Marshal.ReadInt32(current, 4);
                    int pid = Marshal.ReadInt32(current, 8);
                    if (pid != 0) index[localPort] = pid;
                }
                _udpIndex = index;
                _udpAt = DateTime.UtcNow;
            }
            catch { }
            finally
            {
                if (table != IntPtr.Zero) Marshal.FreeHGlobal(table);
            }
        }

        private static uint RemoteValue(IPAddress remote)
        {
            byte[] bytes = remote.GetAddressBytes();
            return (uint)(bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24));
        }

        private static int NetworkPort(int port)
        {
            return ((port & 0xFF) << 8) | ((port >> 8) & 0xFF);
        }

        private static void FillImage(FlowOwner owner)
        {
            lock (Gate)
            {
                CacheEntry cached;
                if (ImageCache.TryGetValue(owner.Pid, out cached) && (DateTime.UtcNow - cached.At).TotalSeconds < 30)
                {
                    owner.ImageName = cached.Owner.ImageName;
                    owner.ImagePath = cached.Owner.ImagePath;
                    return;
                }
            }
            string path = ImagePath(owner.Pid);
            owner.ImagePath = path;
            owner.ImageName = string.IsNullOrEmpty(path) ? "" : System.IO.Path.GetFileName(path);
            lock (Gate)
            {
                var entry = new CacheEntry();
                entry.Owner = owner;
                entry.At = DateTime.UtcNow;
                if (ImageCache.Count > 512) ImageCache.Clear();
                ImageCache[owner.Pid] = entry;
            }
        }

        private static string ImagePath(int pid)
        {
            IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (handle == IntPtr.Zero) return "";
            try
            {
                var builder = new StringBuilder(1024);
                int size = builder.Capacity;
                if (QueryFullProcessImageNameW(handle, 0, builder, ref size)) return builder.ToString();
                return "";
            }
            finally { CloseHandle(handle); }
        }
    }
}
