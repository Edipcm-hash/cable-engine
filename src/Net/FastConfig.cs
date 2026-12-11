using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Cable.Net
{
    /// <summary>
    /// The fast tunnel setup: everything through netsh addressed by interface *index*, which
    /// cannot resolve to a stale interface object the way a name can. Eight calls cost about
    /// 300 ms, versus ~1 s just to start PowerShell once.
    /// </summary>
    internal static class FastConfig
    {
        public static bool Configure(int tunnelIndex, string address, int prefixLength, int mtu,
            string warpAddress, string[] dns, int physicalIndex, string physicalGateway, string tunnelNextHop,
            out string error)
        {
            error = "";
            if (tunnelIndex <= 0) { error = "tünel indeksi yok"; return false; }

            Run("interface ipv4 set interface " + tunnelIndex + " dadtransmits=0 metric=1");
            Run("interface ipv4 set subinterface " + tunnelIndex + " mtu=" + mtu.ToString(CultureInfo.InvariantCulture) + " store=active");
            Run("interface ipv4 set address " + tunnelIndex + " static " + address + " " + NetworkConfig.PrefixToMask(prefixLength));

            var watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 3000 && !NetworkConfig.IsAddressLocal(address))
                System.Threading.Thread.Sleep(20);
            if (!NetworkConfig.IsAddressLocal(address))
            {
                error = "adres bağlanmadı";
                return false;
            }

            if (!string.IsNullOrEmpty(warpAddress) && !NetworkConfig.IsAddressLocal(warpAddress))
            {
                Run("interface ipv4 add address " + tunnelIndex + " " + warpAddress + " 255.255.255.255");
                watch = Stopwatch.StartNew();
                while (watch.ElapsedMilliseconds < 2000 && !NetworkConfig.IsAddressLocal(warpAddress))
                    System.Threading.Thread.Sleep(20);
            }

            if (dns != null && dns.Length > 0)
            {
                Run("interface ipv4 set dnsservers name=" + tunnelIndex + " static " + dns[0] + " primary");
            }

            // A previous instance may have been killed before it could clean up; delete
            // stale tunnel and shadow routes first so the new ones never fight them.
            Run("interface ipv4 delete route 0.0.0.0/1 " + tunnelIndex + " " + tunnelNextHop + " store=active");
            Run("interface ipv4 delete route 128.0.0.0/1 " + tunnelIndex + " " + tunnelNextHop + " store=active");
            if (physicalIndex > 0 && !string.IsNullOrEmpty(physicalGateway))
            {
                Run("interface ipv4 delete route 0.0.0.0/1 " + physicalIndex + " " + physicalGateway + " store=active");
                Run("interface ipv4 delete route 128.0.0.0/1 " + physicalIndex + " " + physicalGateway + " store=active");
            }
            Run("interface ipv4 add route 0.0.0.0/1 " + tunnelIndex + " " + tunnelNextHop + " metric=1 store=active");
            Run("interface ipv4 add route 128.0.0.0/1 " + tunnelIndex + " " + tunnelNextHop + " metric=1 store=active");
            if (physicalIndex > 0 && !string.IsNullOrEmpty(physicalGateway))
            {
                Run("interface ipv4 add route 0.0.0.0/1 " + physicalIndex + " " + physicalGateway + " metric=9000 store=active");
                Run("interface ipv4 add route 128.0.0.0/1 " + physicalIndex + " " + physicalGateway + " metric=9000 store=active");
            }
            return true;
        }

        /// <summary>
        /// IPv6 capture for block mode: an address on the tunnel and two on-link halves of the
        /// address space, so every v6 packet from a scoped app reaches us instead of the line.
        /// </summary>
        public static bool ConfigureV6(int tunnelIndex, string address, int prefixLength, int mtu,
            string warpV6Address, out string error)
        {
            error = "";
            if (tunnelIndex <= 0) { error = "tünel indeksi yok"; return false; }

            Run("interface ipv6 set interface " + tunnelIndex + " dadtransmits=0 metric=1");
            Run("interface ipv6 set subinterface " + tunnelIndex + " mtu=" + mtu.ToString(CultureInfo.InvariantCulture) + " store=active");
            Run("interface ipv6 add address " + tunnelIndex + " " + address);
            Run("interface ipv6 delete route prefix=::/1 interface=" + tunnelIndex);
            Run("interface ipv6 delete route prefix=8000::/1 interface=" + tunnelIndex);

            var watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 3000 && !NetworkConfig.IsAddressLocal6(address))
                System.Threading.Thread.Sleep(20);

            if (!string.IsNullOrEmpty(warpV6Address) && !NetworkConfig.IsAddressLocal6(warpV6Address))
            {
                Run("interface ipv6 add address " + tunnelIndex + " " + warpV6Address);
                var warpWatch = Stopwatch.StartNew();
                while (warpWatch.ElapsedMilliseconds < 2000 && !NetworkConfig.IsAddressLocal6(warpV6Address))
                    System.Threading.Thread.Sleep(20);
            }

            Run("interface ipv6 add route prefix=::/1 interface=" + tunnelIndex + " metric=1 store=active");
            Run("interface ipv6 add route prefix=8000::/1 interface=" + tunnelIndex + " metric=1 store=active");

            // Prove it: a route that is not in the table would leave the leak open silently.
            string table = RunCapture("interface ipv6 show route level=active");
            if (table.IndexOf("::/1", StringComparison.Ordinal) < 0 ||
                table.IndexOf("8000::/1", StringComparison.Ordinal) < 0)
            {
                error = "v6 rotaları tabloda görünmüyor";
                return false;
            }
            if (!NetworkConfig.IsAddressLocal6(address))
            {
                error = "v6 adresi bağlanmadı";
                return false;
            }
            return true;
        }

        public static void RemoveV6(int tunnelIndex)
        {
            if (tunnelIndex <= 0) return;
            Run("interface ipv6 delete route prefix=::/1 interface=" + tunnelIndex);
            Run("interface ipv6 delete route prefix=8000::/1 interface=" + tunnelIndex);
        }

        private static void Run(string arguments)
        {
            try
            {
                var info = new ProcessStartInfo("netsh.exe", arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                using (Process process = Process.Start(info))
                {
                    process.BeginOutputReadLine();
                    process.WaitForExit(4000);
                }
            }
            catch { }
        }

        private static string RunCapture(string arguments)
        {
            try
            {
                var info = new ProcessStartInfo("netsh.exe", arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                info.StandardOutputEncoding = Encoding.UTF8;
                using (Process process = Process.Start(info))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    process.WaitForExit(4000);
                    return output;
                }
            }
            catch { return ""; }
        }
    }
}
