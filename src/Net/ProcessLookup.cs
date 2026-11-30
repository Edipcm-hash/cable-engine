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
    /// Maps a captured 4-tuple back to the process that owns it, the same way sing-box does
    /// on Windows: the kernel's TCP/UDP owner tables plus the image path. This is what makes
    /// a real per-process split possible, and it is also what keeps the tunnel's own helper
    /// traffic out of the tunnel.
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

        private sealed class CacheEntry
        {
            public FlowOwner Owner;
            public DateTime At;
        }

        private static readonly object Gate = new object();
        private static readonly Dictionary<int, CacheEntry> Cache = new Dictionary<int, CacheEntry>();

        public static FlowOwner ForTcp(IPAddress remote, int remotePort, int localPort)
        {
            IntPtr table = IntPtr.Zero;
            try
            {
                int size = 0;
                uint status = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (status != ErrorInsufficientBuffer && status != 0) return null;
                if (size <= 0) return null;
                table = Marshal.AllocHGlobal(size);
                status = GetExtendedTcpTable(table, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (status != 0) return null;

                int count = Marshal.ReadInt32(table);
                IntPtr row = new IntPtr(table.ToInt64() + 4);
                byte[] remoteBytes = remote.GetAddressBytes();
                uint remoteValue = (uint)(remoteBytes[0] | (remoteBytes[1] << 8) | (remoteBytes[2] << 16) | (remoteBytes[3] << 24));
                int remotePortNetwork = ((remotePort & 0xFF) << 8) | ((remotePort >> 8) & 0xFF);
                int localPortNetwork = ((localPort & 0xFF) << 8) | ((localPort >> 8) & 0xFF);

                for (int i = 0; i < count; i++)
                {
                    // MIB_TCPROW_OWNER_PID: state(0) localAddr(4) localPort(8) remoteAddr(12)
                    //                       remotePort(16) owningPid(20)
                    IntPtr current = new IntPtr(row.ToInt64() + i * 24);
                    int localPortValue = Marshal.ReadInt32(current, 8);
                    uint remoteAddress = (uint)Marshal.ReadInt32(current, 12);
                    int remotePortValue = Marshal.ReadInt32(current, 16);
                    int pid = Marshal.ReadInt32(current, 20);
                    if (localPortValue == localPortNetwork && remotePortValue == remotePortNetwork && remoteAddress == remoteValue)
                    {
                        var owner = new FlowOwner();
                        owner.Pid = pid;
                        FillImage(owner);
                        return owner;
                    }
                }
                return null;
            }
            catch { return null; }
            finally
            {
                if (table != IntPtr.Zero) Marshal.FreeHGlobal(table);
            }
        }

        public static FlowOwner ForUdp(int localPort)
        {
            IntPtr table = IntPtr.Zero;
            try
            {
                int size = 0;
                uint status = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AfInet, UdpTableOwnerPid, 0);
                if (status != ErrorInsufficientBuffer && status != 0) return null;
                if (size <= 0) return null;
                table = Marshal.AllocHGlobal(size);
                status = GetExtendedUdpTable(table, ref size, false, AfInet, UdpTableOwnerPid, 0);
                if (status != 0) return null;

                int count = Marshal.ReadInt32(table);
                IntPtr row = new IntPtr(table.ToInt64() + 4);
                int localPortNetwork = ((localPort & 0xFF) << 8) | ((localPort >> 8) & 0xFF);
                for (int i = 0; i < count; i++)
                {
                    IntPtr current = new IntPtr(row.ToInt64() + i * 12);
                    int localPortValue = Marshal.ReadInt32(current, 4);
                    int pid = Marshal.ReadInt32(current, 8);
                    if (localPortValue == localPortNetwork)
                    {
                        var owner = new FlowOwner();
                        owner.Pid = pid;
                        FillImage(owner);
                        return owner;
                    }
                }
                return null;
            }
            catch { return null; }
            finally
            {
                if (table != IntPtr.Zero) Marshal.FreeHGlobal(table);
            }
        }

        private static void FillImage(FlowOwner owner)
        {
            lock (Gate)
            {
                CacheEntry cached;
                if (Cache.TryGetValue(owner.Pid, out cached) && (DateTime.UtcNow - cached.At).TotalSeconds < 30)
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
                Cache[owner.Pid] = entry;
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

