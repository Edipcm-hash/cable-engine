using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Cable.Net
{
    internal sealed class PhysicalInterface
    {
        public int Index;
        public IPAddress Address;
        public IPAddress Gateway;
        public string Name = "";
        public override string ToString() { return Name + " #" + Index + " " + Address; }
    }

    /// <summary>
    /// Finds the adapter that really reaches the internet. A tunnel holds the default route
    /// while it runs, so "the default route" is not enough: we need the physical NIC with a
    /// gateway and a routable IPv4 address. Every outbound socket that must bypass the
    /// tunnel is then pinned with IP_UNICAST_IF to this index.
    /// </summary>
    internal static class Interfaces
    {
        private const int IpUnicastIf = 31;

        public static PhysicalInterface Find()
        {
            PhysicalInterface best = null;
            try
            {
                foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                    if (adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (IsTunnelLike(adapter)) continue;

                    IPInterfaceProperties properties = adapter.GetIPProperties();
                    IPv4InterfaceProperties v4;
                    try { v4 = properties.GetIPv4Properties(); }
                    catch { v4 = null; }
                    if (v4 == null) continue;

                    bool hasGateway = false;
                    IPAddress gatewayAddress = null;
                    foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses)
                    {
                        if (gateway.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !gateway.Address.Equals(IPAddress.Any))
                        {
                            hasGateway = true;
                            gatewayAddress = gateway.Address;
                            break;
                        }
                    }
                    if (!hasGateway) continue;

                    IPAddress address = null;
                    foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (unicast.Address.ToString().StartsWith("169.254.")) continue;
                        if (IPAddress.IsLoopback(unicast.Address)) continue;
                        address = unicast.Address;
                        break;
                    }
                    if (address == null) continue;

                    if (best == null)
                    {
                        best = new PhysicalInterface { Index = v4.Index, Address = address, Gateway = gatewayAddress, Name = adapter.Name };
                    }
                }
            }
            catch { }
            return best;
        }

        private static bool IsTunnelLike(NetworkInterface adapter)
        {
            string text = (adapter.Description + " " + adapter.Name).ToLowerInvariant();
            return text.Contains("wintun") || text.Contains("sing-tun") || text.Contains("wireguard") ||
                   text.Contains("tap-") || text.Contains("openvpn") || text.Contains("cable");
        }

        [System.Runtime.InteropServices.DllImport("iphlpapi.dll")]
        private static extern int ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

        /// <summary>Turns the adapter LUID into the IP interface index without any WMI/net command.</summary>
        public static int IndexFromLuid(ulong luid)
        {
            try
            {
                uint index;
                if (ConvertInterfaceLuidToIndex(ref luid, out index) == 0) return (int)index;
            }
            catch { }
            return 0;
        }

        /// <summary>IPv6 has its own level and option number for the same idea.</summary>
        public static void BindToInterfaceV6(Socket socket, int interfaceIndex)
        {
            byte[] raw = BitConverter.GetBytes(interfaceIndex);
            Array.Reverse(raw);
            socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)31, raw);
        }

        /// <summary>Pins a socket to one interface (Windows IP_UNICAST_IF, network byte order).</summary>
        public static void BindToInterface(Socket socket, int interfaceIndex)
        {
            byte[] raw = BitConverter.GetBytes(interfaceIndex);
            Array.Reverse(raw);
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastIf, raw);
        }
    }
}


