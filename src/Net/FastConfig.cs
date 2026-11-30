using System;
using System.Diagnostics;
using System.Globalization;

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
    }
}



