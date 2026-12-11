using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Cable.Net
{
    /// <summary>
    /// Adapter addressing and routing. netsh proved unreliable on freshly created wintun
    /// adapters (it can resolve a stale interface object and silently do nothing), so the
    /// configuration goes through the NetTCPIP PowerShell cmdlets, and "the address is live"
    /// is proven by binding a socket instead of trusting an exit code.
    /// </summary>
    internal static class NetworkConfig
    {
        public static bool RunPs(string script, out string output)
        {
            var info = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -");
            info.UseShellExecute = false;
            info.RedirectStandardInput = true;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            info.CreateNoWindow = true;
            info.StandardOutputEncoding = Encoding.UTF8;
            info.StandardErrorEncoding = Encoding.UTF8;
            try
            {
                using (Process process = Process.Start(info))
                {
                    process.StandardInput.Write(script);
                    process.StandardInput.Close();
                    string stdout = process.StandardOutput.ReadToEnd();
                    string stderr = process.StandardError.ReadToEnd();
                    process.WaitForExit(20000);
                    output = (stdout + " " + stderr).Trim();
                    return process.ExitCode == 0;
                }
            }
            catch (Exception ex)
            {
                output = ex.Message;
                return false;
            }
        }

        public static bool Run(string arguments, out string output)
        {
            var info = new ProcessStartInfo("netsh.exe", arguments);
            info.UseShellExecute = false;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            info.CreateNoWindow = true;
            using (Process process = Process.Start(info))
            {
                output = (process.StandardOutput.ReadToEnd() + " " + process.StandardError.ReadToEnd()).Trim();
                process.WaitForExit(15000);
                return process.ExitCode == 0;
            }
        }

        public static bool WaitForInterface(string adapter, int timeoutMs)
        {
            var watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMs)
            {
                string output;
                if (RunPs("(Get-NetAdapter -Name '" + adapter + "' -ErrorAction SilentlyContinue) -ne $null", out output) &&
                    output.Trim().Equals("True", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                System.Threading.Thread.Sleep(150);
            }
            return false;
        }

        public static bool IsAddressLocal(string address)
        {
            try
            {
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    socket.Bind(new IPEndPoint(IPAddress.Parse(address), 0));
                    return true;
                }
            }
            catch { return false; }
        }

        public static bool IsAddressLocal6(string address)
        {
            try
            {
                using (var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
                {
                    socket.Bind(new IPEndPoint(IPAddress.Parse(address), 0));
                    return true;
                }
            }
            catch { return false; }
        }

        /// <summary>
        /// Fallback for IPv6 capture when the netsh fast path fails: address, MTU and the two
        /// on-link halves. The route check is what proves the block is real, not just configured.
        /// </summary>
        public static bool ConfigureV6(string adapter, string address, int prefixLength, int mtu,
            string warpV6Address, out string error)
        {
            error = "";
            var script = new StringBuilder();
            script.Append("$ErrorActionPreference='SilentlyContinue';");
            script.Append("$n='").Append(adapter).Append("';");
            script.Append("Set-NetIPInterface -InterfaceAlias $n -AddressFamily IPv6 -DadTransmits 0;");
            script.Append("New-NetIPAddress -InterfaceAlias $n -IPAddress '").Append(address)
                  .Append("' -PrefixLength ").Append(prefixLength.ToString(CultureInfo.InvariantCulture)).Append(" | Out-Null;");
            if (!string.IsNullOrEmpty(warpV6Address))
                script.Append("New-NetIPAddress -InterfaceAlias $n -IPAddress '").Append(warpV6Address)
                      .Append("' -PrefixLength 128 | Out-Null;");
            script.Append("Set-NetIPInterface -InterfaceAlias $n -AddressFamily IPv6 -NlMtu ")
                  .Append(mtu.ToString(CultureInfo.InvariantCulture)).Append(";");
            script.Append("Remove-NetRoute -DestinationPrefix '::/1' -InterfaceAlias $n -Confirm:$false | Out-Null;");
            script.Append("Remove-NetRoute -DestinationPrefix '8000::/1' -InterfaceAlias $n -Confirm:$false | Out-Null;");
            script.Append("New-NetRoute -DestinationPrefix '::/1' -InterfaceAlias $n -RouteMetric 1 | Out-Null;");
            script.Append("New-NetRoute -DestinationPrefix '8000::/1' -InterfaceAlias $n -RouteMetric 1 | Out-Null;");
            script.Append("if ((Get-NetRoute -DestinationPrefix '::/1' -InterfaceAlias $n -ErrorAction SilentlyContinue) -and ");
            script.Append("(Get-NetRoute -DestinationPrefix '8000::/1' -InterfaceAlias $n -ErrorAction SilentlyContinue)) { 'V6OK' } else { 'V6FAIL' }");
            string output;
            RunPs(script.ToString(), out output);
            if (output.IndexOf("V6OK", StringComparison.Ordinal) < 0)
            {
                error = "v6 rotaları kurulamadı: " + output.Trim();
                return false;
            }
            if (!IsAddressLocal6(address))
            {
                error = "v6 adresi bağlanmadı (DAD?)";
                return false;
            }
            return true;
        }

        public static bool SetAddress(string adapter, string address, int prefixLength, int mtu, out string error)
        {
            error = "";
            // wintun has no ARP and never answers DAD probes, so the address can sit in
            // "Tentative" forever; binding to it then fails. TUN adapters turn DAD off.
            string dad;
            RunPs("Set-NetIPInterface -InterfaceAlias '" + adapter + "' -AddressFamily IPv4 -DadTransmits 0 -ErrorAction SilentlyContinue", out dad);
            for (int attempt = 0; attempt < 12; attempt++)
            {
                string check;
                bool present = RunPs("(Get-NetIPAddress -InterfaceAlias '" + adapter + "' -IPAddress '" + address +
                                     "' -ErrorAction SilentlyContinue) -ne $null", out check) &&
                               check.IndexOf("True", StringComparison.OrdinalIgnoreCase) >= 0;
                if (present)
                {
                    for (int wait = 0; wait < 10 && !IsAddressLocal(address); wait++) System.Threading.Thread.Sleep(150);
                    if (mtu > 0) SetMtu(adapter, mtu);
                    return IsAddressLocal(address);
                }
                string output;
                RunPs("Remove-NetIPAddress -InterfaceAlias '" + adapter + "' -IPAddress '" + address +
                      "' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null;" +
                      "try { New-NetIPAddress -InterfaceAlias '" + adapter + "' -IPAddress '" + address +
                      "' -PrefixLength " + prefixLength.ToString(CultureInfo.InvariantCulture) +
                      " -ErrorAction Stop | Out-Null; 'eklendi' } catch { 'HATA: ' + $_.Exception.Message }", out output);
                System.Threading.Thread.Sleep(400);
                error = output;
            }
            return false;
        }

        /// <summary>
        /// Configures the freshly created adapter and both route sets in ONE PowerShell call.
        /// Six separate starts of powershell.exe cost ~2.5 s; one costs ~400 ms, which is the
        /// difference between a sluggish and a snappy connect.
        /// </summary>
        public static bool ConfigureTunnel(string adapter, string address, int prefixLength, int mtu,
            string warpAddress, string[] dns, string physicalName, string physicalGateway, string tunnelNextHop,
            out string output)
        {
            var script = new StringBuilder();
            script.Append("$ErrorActionPreference='SilentlyContinue';");
            script.Append("$n='").Append(adapter).Append("';");
            script.Append("for($i=0;$i -lt 80;$i++){ if(Get-NetAdapter -Name $n -ErrorAction SilentlyContinue){break}; Start-Sleep -Milliseconds 100 };");
            script.Append("Set-NetIPInterface -InterfaceAlias $n -AddressFamily IPv4 -DadTransmits 0;");
            script.Append("New-NetIPAddress -InterfaceAlias $n -IPAddress '").Append(address)
                  .Append("' -PrefixLength ").Append(prefixLength.ToString(CultureInfo.InvariantCulture)).Append(" | Out-Null;");
            if (!string.IsNullOrEmpty(warpAddress))
                script.Append("New-NetIPAddress -InterfaceAlias $n -IPAddress '").Append(warpAddress).Append("' -PrefixLength 32 | Out-Null;");
            script.Append("Set-NetIPInterface -InterfaceAlias $n -NlMtu ").Append(mtu.ToString(CultureInfo.InvariantCulture)).Append(";");
            script.Append("Set-NetIPInterface -InterfaceAlias $n -InterfaceMetric 1;");
            if (dns != null && dns.Length > 0)
            {
                script.Append("Set-DnsClientServerAddress -InterfaceAlias $n -ServerAddresses @(");
                for (int i = 0; i < dns.Length; i++)
                {
                    if (i > 0) script.Append(",");
                    script.Append("'").Append(dns[i]).Append("'");
                }
                script.Append(");");
            }
            script.Append("New-NetRoute -DestinationPrefix '0.0.0.0/1' -InterfaceAlias $n -NextHop '").Append(tunnelNextHop).Append("' -RouteMetric 1 -Policy ActiveStore | Out-Null;");
            script.Append("New-NetRoute -DestinationPrefix '128.0.0.0/1' -InterfaceAlias $n -NextHop '").Append(tunnelNextHop).Append("' -RouteMetric 1 -Policy ActiveStore | Out-Null;");
            if (!string.IsNullOrEmpty(physicalName) && !string.IsNullOrEmpty(physicalGateway))
            {
                script.Append("New-NetRoute -DestinationPrefix '0.0.0.0/1' -InterfaceAlias '").Append(physicalName).Append("' -NextHop '").Append(physicalGateway).Append("' -RouteMetric 9000 -Policy ActiveStore | Out-Null;");
                script.Append("New-NetRoute -DestinationPrefix '128.0.0.0/1' -InterfaceAlias '").Append(physicalName).Append("' -NextHop '").Append(physicalGateway).Append("' -RouteMetric 9000 -Policy ActiveStore | Out-Null;");
            }
            script.Append("'CONFIGURED'");
            bool ok = RunPs(script.ToString(), out output);
            return ok && output.IndexOf("CONFIGURED", StringComparison.Ordinal) >= 0;
        }

        public static void SetDns(string adapter, params string[] servers)
        {
            string list = "";
            foreach (string server in servers)
            {
                if (list.Length > 0) list += ",";
                list += "'" + server + "'";
            }
            string output;
            RunPs("Set-DnsClientServerAddress -InterfaceAlias '" + adapter + "' -ServerAddresses @(" + list +
                  ") -ErrorAction SilentlyContinue; Set-NetIPInterface -InterfaceAlias '" + adapter +
                  "' -InterfaceMetric 1 -ErrorAction SilentlyContinue", out output);
        }

        public static void SetMtu(string adapter, int mtu)
        {
            string output;
            RunPs("Set-NetIPInterface -InterfaceAlias '" + adapter + "' -NlMtu " +
                  mtu.ToString(CultureInfo.InvariantCulture) + " -ErrorAction SilentlyContinue", out output);
        }

        public static bool AddRoute(string adapter, string destination, int prefixLength, string nextHop, int metric, out string error)
        {
            string prefix = destination + "/" + prefixLength.ToString(CultureInfo.InvariantCulture);
            string output;
            bool ok = RunPs("New-NetRoute -DestinationPrefix '" + prefix + "' -InterfaceAlias '" + adapter +
                            "' -NextHop '" + nextHop + "' -RouteMetric " + metric.ToString(CultureInfo.InvariantCulture) +
                            " -Policy ActiveStore -ErrorAction Stop", out output);
            if (!ok && (output.IndexOf("already exists", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        output.IndexOf("ObjectAlreadyExists", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                error = "";
                return true;
            }
            error = ok ? "" : output;
            return ok;
        }

        public static void DeleteRoute(string adapter, string destination, int prefixLength, string nextHop)
        {
            string prefix = destination + "/" + prefixLength.ToString(CultureInfo.InvariantCulture);
            string output;
            RunPs("Remove-NetRoute -DestinationPrefix '" + prefix + "' -InterfaceAlias '" + adapter +
                  "' -NextHop '" + nextHop + "' -Confirm:$false -ErrorAction SilentlyContinue", out output);
        }

        public static string PrefixToMask(int prefixLength)
        {
            uint mask = prefixLength <= 0 ? 0u : prefixLength >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefixLength));
            return ((mask >> 24) & 0xFF) + "." + ((mask >> 16) & 0xFF) + "." + ((mask >> 8) & 0xFF) + "." + (mask & 0xFF);
        }

        public static bool HasAddress(string adapter, string address)
        {
            string output;
            Run("interface ipv4 show addresses \"" + adapter + "\"", out output);
            return output.IndexOf(address, StringComparison.Ordinal) >= 0;
        }
    }
}





