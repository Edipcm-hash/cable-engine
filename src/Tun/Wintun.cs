using System;
using System.Runtime.InteropServices;

namespace Cable.Tun
{
    /// <summary>
    /// wintun.dll loaded from an explicit path (no PATH surgery, no copy next to the exe)
    /// with delegates resolved by hand. The API is tiny and stable since 0.14.
    /// </summary>
    internal static class Wintun
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryW(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr module);

        [StructLayout(LayoutKind.Sequential)]
        internal struct Guid
        {
            public uint Data1;
            public ushort Data2;
            public ushort Data3;
            public byte Data4a, Data4b, Data4c, Data4d, Data4e, Data4f, Data4g, Data4h;
            public static Guid Parse(string text)
            {
                Guid guid = new Guid();
                string[] parts = text.Trim('{', '}').Split('-');
                guid.Data1 = Convert.ToUInt32(parts[0], 16);
                guid.Data2 = Convert.ToUInt16(parts[1], 16);
                guid.Data3 = Convert.ToUInt16(parts[2], 16);
                string tail = parts[3] + parts[4];
                guid.Data4a = Convert.ToByte(tail.Substring(0, 2), 16);
                guid.Data4b = Convert.ToByte(tail.Substring(2, 2), 16);
                guid.Data4c = Convert.ToByte(tail.Substring(4, 2), 16);
                guid.Data4d = Convert.ToByte(tail.Substring(6, 2), 16);
                guid.Data4e = Convert.ToByte(tail.Substring(8, 2), 16);
                guid.Data4f = Convert.ToByte(tail.Substring(10, 2), 16);
                guid.Data4g = Convert.ToByte(tail.Substring(12, 2), 16);
                guid.Data4h = Convert.ToByte(tail.Substring(14, 2), 16);
                return guid;
            }
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr CreateAdapterDelegate([MarshalAs(UnmanagedType.LPWStr)] string name,
            [MarshalAs(UnmanagedType.LPWStr)] string tunnelType, ref Guid requestedGuid);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr OpenAdapterDelegate([MarshalAs(UnmanagedType.LPWStr)] string name);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate void CloseAdapterDelegate(IntPtr adapter);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr StartSessionDelegate(IntPtr adapter, uint capacity);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate void EndSessionDelegate(IntPtr session);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr GetReadWaitEventDelegate(IntPtr session);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr ReceivePacketDelegate(IntPtr session, out uint packetSize);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate void ReleaseReceivePacketDelegate(IntPtr session, IntPtr packet);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate IntPtr AllocateSendPacketDelegate(IntPtr session, uint packetSize);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate void SendPacketDelegate(IntPtr session, IntPtr packet);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate void GetAdapterLuidDelegate(IntPtr adapter, out ulong luid);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate bool GetRunningDriverVersionDelegate(out uint version);

        private static IntPtr _module;

        internal static CreateAdapterDelegate CreateAdapter;
        internal static OpenAdapterDelegate OpenAdapter;
        internal static CloseAdapterDelegate CloseAdapter;
        internal static StartSessionDelegate StartSession;
        internal static EndSessionDelegate EndSession;
        internal static GetReadWaitEventDelegate GetReadWaitEvent;
        internal static ReceivePacketDelegate ReceivePacket;
        internal static ReleaseReceivePacketDelegate ReleaseReceivePacket;
        internal static AllocateSendPacketDelegate AllocateSendPacket;
        internal static SendPacketDelegate SendPacket;
        internal static GetAdapterLuidDelegate GetAdapterLuid;
        internal static GetRunningDriverVersionDelegate GetRunningDriverVersion;

        public static void Load(string path)
        {
            if (_module != IntPtr.Zero) return;
            IntPtr module = LoadLibraryW(path);
            if (module == IntPtr.Zero)
                throw new InvalidOperationException("wintun.dll yüklenemedi (" + Marshal.GetLastWin32Error() + "): " + path);
            CreateAdapter = Bind<CreateAdapterDelegate>(module, "WintunCreateAdapter");
            OpenAdapter = Bind<OpenAdapterDelegate>(module, "WintunOpenAdapter");
            CloseAdapter = Bind<CloseAdapterDelegate>(module, "WintunCloseAdapter");
            StartSession = Bind<StartSessionDelegate>(module, "WintunStartSession");
            EndSession = Bind<EndSessionDelegate>(module, "WintunEndSession");
            GetReadWaitEvent = Bind<GetReadWaitEventDelegate>(module, "WintunGetReadWaitEvent");
            ReceivePacket = Bind<ReceivePacketDelegate>(module, "WintunReceivePacket");
            ReleaseReceivePacket = Bind<ReleaseReceivePacketDelegate>(module, "WintunReleaseReceivePacket");
            AllocateSendPacket = Bind<AllocateSendPacketDelegate>(module, "WintunAllocateSendPacket");
            SendPacket = Bind<SendPacketDelegate>(module, "WintunSendPacket");
            GetAdapterLuid = Bind<GetAdapterLuidDelegate>(module, "WintunGetAdapterLUID");
            GetRunningDriverVersion = Bind<GetRunningDriverVersionDelegate>(module, "WintunGetRunningDriverVersion");
            _module = module;
        }

        private static T Bind<T>(IntPtr module, string name) where T : class
        {
            IntPtr address = GetProcAddress(module, name);
            if (address == IntPtr.Zero) throw new EntryPointNotFoundException("wintun export yok: " + name);
            return (T)(object)Marshal.GetDelegateForFunctionPointer(address, typeof(T));
        }

        public static void Unload()
        {
            if (_module == IntPtr.Zero) return;
            FreeLibrary(_module);
            _module = IntPtr.Zero;
        }
    }
}
