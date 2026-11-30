using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Cable.Tun
{
    /// <summary>
    /// One TUN adapter and one wintun session. Packets read here are what the kernel sends
    /// (apps and our own egress sockets); packets written here are handed to the kernel as
    /// received traffic.
    /// </summary>
    internal sealed class TunDevice : IDisposable
    {
        private const uint ErrorNoMoreItems = 259;
        private static readonly Wintun.Guid AdapterGuid = Wintun.Guid.Parse("8f3d1c26-5f4a-4f83-9a1e-7b2c5d4e9a10");

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        private IntPtr _adapter;
        private IntPtr _session;
        private IntPtr _waitEvent;
        private Thread _reader;
        private volatile bool _running;
        private Action<byte[], int> _onPacket;

        public string Name { get; private set; }

        /// <summary>NET_LUID of the adapter, which maps to the IP interface index.</summary>
        public ulong Luid
        {
            get
            {
                if (_adapter == IntPtr.Zero) return 0;
                ulong luid;
                Wintun.GetAdapterLuid(_adapter, out luid);
                return luid;
            }
        }
        public long PacketsIn;
        public long PacketsOut;
        public long BytesIn;
        public long BytesOut;
        public string LastError = "";

        private TunDevice() { }

        public static TunDevice Open(string wintunPath, string name, string tunnelType, uint capacity)
        {
            Wintun.Load(wintunPath);
            var device = new TunDevice();
            device.Name = name;
            Wintun.Guid guid = AdapterGuid;
            IntPtr adapter = Wintun.OpenAdapter(name);
            if (adapter == IntPtr.Zero)
            {
                adapter = Wintun.CreateAdapter(name, tunnelType, ref guid);
            }
            if (adapter == IntPtr.Zero)
                throw new InvalidOperationException("TUN adaptörü açılamadı (" + Marshal.GetLastWin32Error() + ")");
            device._adapter = adapter;
            IntPtr session = Wintun.StartSession(adapter, capacity);
            if (session == IntPtr.Zero)
            {
                Wintun.CloseAdapter(adapter);
                throw new InvalidOperationException("TUN oturumu başlatılamadı (" + Marshal.GetLastWin32Error() + ")");
            }
            device._session = session;
            device._waitEvent = Wintun.GetReadWaitEvent(session);
            return device;
        }

        public void Start(Action<byte[], int> onPacket)
        {
            if (_reader != null) return;
            _onPacket = onPacket;
            _running = true;
            _reader = new Thread(ReadLoop) { IsBackground = true, Name = "cable-tun-rx" };
            _reader.Start();
        }

        private void ReadLoop()
        {
            byte[] buffer = new byte[65535];
            while (_running)
            {
                uint size;
                IntPtr packet = Wintun.ReceivePacket(_session, out size);
                if (packet == IntPtr.Zero)
                {
                    uint error = (uint)Marshal.GetLastWin32Error();
                    if (error == ErrorNoMoreItems)
                    {
                        WaitForSingleObject(_waitEvent, 1000);
                        continue;
                    }
                    if (!_running) return;
                    LastError = "receive: " + error;
                    Thread.Sleep(10);
                    continue;
                }
                try
                {
                    if (size <= 0 || size > buffer.Length) continue;
                    Marshal.Copy(packet, buffer, 0, (int)size);
                }
                finally
                {
                    Wintun.ReleaseReceivePacket(_session, packet);
                }
                Interlocked.Increment(ref PacketsIn);
                Interlocked.Add(ref BytesIn, size);
                Action<byte[], int> handler = _onPacket;
                if (handler != null)
                {
                    try { handler(buffer, (int)size); }
                    catch (Exception ex) { LastError = "handler: " + ex.Message; }
                }
            }
        }

        public bool Send(byte[] packet, int length)
        {
            if (_session == IntPtr.Zero) return false;
            IntPtr buffer = Wintun.AllocateSendPacket(_session, (uint)length);
            if (buffer == IntPtr.Zero)
            {
                LastError = "allocate: " + Marshal.GetLastWin32Error();
                return false;
            }
            Marshal.Copy(packet, 0, buffer, length);
            Wintun.SendPacket(_session, buffer);
            Interlocked.Increment(ref PacketsOut);
            Interlocked.Add(ref BytesOut, length);
            return true;
        }

        public void Stop()
        {
            _running = false;
            if (_reader != null)
            {
                try { _reader.Join(2000); } catch { }
                _reader = null;
            }
            if (_session != IntPtr.Zero)
            {
                try { Wintun.EndSession(_session); } catch { }
                _session = IntPtr.Zero;
            }
            if (_adapter != IntPtr.Zero)
            {
                try { Wintun.CloseAdapter(_adapter); } catch { }
                _adapter = IntPtr.Zero;
            }
        }

        public void Dispose() { Stop(); }
    }
}


