using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using Cable.Engine;
using Cable.Net;
using Cable.Wg;

namespace Cable.Compat
{
    /// <summary>
    /// Drop-in for `sing-box run -c config.json`: translates the subset of the sing-box schema
    /// that WarpCord/NetCord generate into a Cable Engine profile and runs the tunnel. This is
    /// what lets the legacy apps switch engines by replacing one binary, without touching their
    /// config builder, scheduled tasks, status scripts or GUI.
    /// </summary>
    internal static class SingBoxCompat
    {
        public static int Run(string[] args)
        {
            string configPath = null;
            for (int i = 0; i < args.Length; i++)
            {
                if ((args[i] == "-c" || args[i] == "--config") && i + 1 < args.Length) configPath = args[++i];
            }
            if (string.IsNullOrEmpty(configPath) || !File.Exists(configPath))
            {
                Console.Error.WriteLine("cable run: -c <config.json> gerekli");
                return 2;
            }

            CableProfile profile;
            string error;
            if (!TryTranslate(configPath, out profile, out error))
            {
                Console.Error.WriteLine("cable run: " + error);
                return 6;
            }

            Console.WriteLine("Cable Engine (sing-box uyumluluk) · " + profile.Mode + " · " +
                              profile.AdapterName + " " + profile.TunnelAddress + "/" + profile.TunnelPrefix);
            var engine = new CableEngine(profile);
            var stop = new ManualResetEvent(false);
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; stop.Set(); };
            try
            {
                engine.Start();
                Console.WriteLine("CABLE_READY");
                Console.Out.Flush();
                stop.WaitOne();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("cable run: " + ex.GetType().Name + ": " + ex.Message);
                return 7;
            }
            finally
            {
                try { engine.Stop(); } catch { }
            }
            return 0;
        }

        /// <summary>Validation for sing-box's "check -c file": no system changes.</summary>
        public static int Check(string[] args)
        {
            string configPath = null;
            for (int i = 0; i < args.Length; i++)
                if ((args[i] == "-c" || args[i] == "--config") && i + 1 < args.Length) configPath = args[++i];
            if (string.IsNullOrEmpty(configPath) || !File.Exists(configPath))
            {
                Console.Error.WriteLine("cable check: -c <config.json> gerekli");
                return 2;
            }
            CableProfile profile;
            string error;
            if (!TryTranslate(configPath, out profile, out error))
            {
                Console.Error.WriteLine("config gecersiz: " + error);
                return 1;
            }
            Console.WriteLine("config gecerli · " + profile.Mode + " · " + profile.AdapterName);
            return 0;
        }

        public static bool TryTranslate(string configPath, out CableProfile profile, out string error)
        {
            profile = null;
            error = "";
            Dictionary<string, object> root;
            try { root = MiniJson.ParseObject(File.ReadAllText(configPath)); }
            catch (Exception ex) { error = "config okunamadı: " + ex.Message; return false; }
            if (root == null) { error = "config JSON değil"; return false; }

            var result = new CableProfile();
            result.Log = delegate(string message) { Console.WriteLine(message); };

            // ---- TUN inbound ----
            List<object> inbounds = MiniJson.ArrayAt(root, "inbounds");
            Dictionary<string, object> tun = null;
            if (inbounds != null)
            {
                foreach (object item in inbounds)
                {
                    var candidate = item as Dictionary<string, object>;
                    if (candidate != null && string.Equals(MiniJson.StringAt(candidate, "type", ""), "tun", StringComparison.OrdinalIgnoreCase))
                    {
                        tun = candidate;
                        break;
                    }
                }
            }
            if (tun == null) { error = "tun inbound yok"; return false; }

            string adapter = MiniJson.StringAt(tun, "interface_name", "Cable");
            if (!string.IsNullOrEmpty(adapter)) result.AdapterName = adapter;

            string address = "";
            List<string> addresses = MiniJson.StringsAt(tun, "address");
            if (addresses.Count > 0) address = addresses[0];
            if (string.IsNullOrEmpty(address)) { error = "tun adresi yok"; return false; }
            int slash = address.IndexOf('/');
            int prefix = 30;
            if (slash > 0 && int.TryParse(address.Substring(slash + 1), out prefix)) address = address.Substring(0, slash);
            IPAddress tunnelAddress;
            if (!IPAddress.TryParse(address, out tunnelAddress)) { error = "tun adresi geçersiz"; return false; }
            result.TunnelAddress = tunnelAddress;
            result.TunnelPrefix = prefix;
            long mtu = MiniJson.LongAt(tun, "mtu", 1280);
            result.Mtu = (int)Math.Min(mtu > 0 ? mtu : 1280, 1280);   // WG floor is 1280

            // ---- WireGuard endpoint ----
            List<object> endpoints = MiniJson.ArrayAt(root, "endpoints");
            Dictionary<string, object> wireguard = null;
            if (endpoints != null)
            {
                foreach (object item in endpoints)
                {
                    var candidate = item as Dictionary<string, object>;
                    if (candidate != null && string.Equals(MiniJson.StringAt(candidate, "type", ""), "wireguard", StringComparison.OrdinalIgnoreCase))
                    {
                        wireguard = candidate;
                        break;
                    }
                }
            }

            if (wireguard != null)
            {
                result.Mode = "warp";
                List<string> warpAddresses = MiniJson.StringsAt(wireguard, "address");
                if (warpAddresses.Count == 0) { error = "wireguard adresi yok"; return false; }
                string warp = warpAddresses[0];
                int warpSlash = warp.IndexOf('/');
                if (warpSlash > 0) warp = warp.Substring(0, warpSlash);
                IPAddress warpAddress;
                if (!IPAddress.TryParse(warp, out warpAddress)) { error = "wireguard adresi geçersiz"; return false; }
                result.WarpAddress = warpAddress;

                var config = new WireGuardConfig();
                try
                {
                    config.LocalPrivateKey = Convert.FromBase64String(MiniJson.StringAt(wireguard, "private_key", ""));
                }
                catch { error = "private_key base64 değil"; return false; }
                if (config.LocalPrivateKey.Length != 32) { error = "private_key 32 bayt olmalı"; return false; }

                List<object> peers = MiniJson.ArrayAt(wireguard, "peers");
                if (peers == null || peers.Count == 0) { error = "wireguard peer yok"; return false; }
                var peer = peers[0] as Dictionary<string, object>;
                if (peer == null) { error = "peer nesnesi değil"; return false; }
                try { config.PeerPublicKey = Convert.FromBase64String(MiniJson.StringAt(peer, "public_key", "")); }
                catch { error = "public_key base64 değil"; return false; }
                if (config.PeerPublicKey.Length != 32) { error = "public_key 32 bayt olmalı"; return false; }

                string peerAddress = MiniJson.StringAt(peer, "address", "");
                long peerPort = MiniJson.LongAt(peer, "port", 2408);
                IPAddress peerIp;
                if (!IPAddress.TryParse(peerAddress, out peerIp)) { error = "uç adresi geçersiz"; return false; }
                config.Endpoints.Add(new IPEndPoint(peerIp, (int)peerPort));

                List<object> reserved = MiniJson.ArrayAt(peer, "reserved");
                if (reserved != null)
                {
                    for (int i = 0; i < 3 && i < reserved.Count; i++)
                    {
                        long value = 0;
                        if (reserved[i] != null) long.TryParse(Convert.ToString(reserved[i], CultureInfo.InvariantCulture), out value);
                        config.Reserved[i] = (byte)value;
                    }
                }
                long keepalive = MiniJson.LongAt(peer, "persistent_keepalive_interval", 25);
                config.KeepaliveSeconds = (int)(keepalive > 0 ? keepalive : 25);
                result.WireGuard = config;
            }
            else
            {
                result.Mode = "dpi";
            }

            // ---- Route rules ----
            Dictionary<string, object> route = MiniJson.ObjectAt(root, "route");
            List<object> rules = route == null ? null : MiniJson.ArrayAt(route, "rules");
            if (rules != null)
            {
                foreach (object item in rules)
                {
                    var rule = item as Dictionary<string, object>;
                    if (rule == null) continue;
                    string action = MiniJson.StringAt(rule, "action", "");
                    if (string.Equals(action, "sniff", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(action, "hijack-dns", StringComparison.OrdinalIgnoreCase)) continue;
                    if (rule.ContainsKey("ip_is_private")) continue;
                    foreach (string domain in MiniJson.StringsAt(rule, "domain_suffix"))
                        if (!result.DomainSuffixes.Contains(domain)) result.DomainSuffixes.Add(domain);
                    foreach (string name in MiniJson.StringsAt(rule, "process_name"))
                        if (!result.ProcessNames.Contains(name)) result.ProcessNames.Add(name);
                    foreach (string pattern in MiniJson.StringsAt(rule, "process_path_regex"))
                    {
                        string pathPrefix = ToPathPrefix(pattern);
                        if (pathPrefix.Length > 2 && !result.ProcessPrefixes.Contains(pathPrefix)) result.ProcessPrefixes.Add(pathPrefix);
                    }
                }
            }
            string final = route == null ? "direct" : MiniJson.StringAt(route, "final", "direct");
            result.AllApps = !string.Equals(final, "direct", StringComparison.OrdinalIgnoreCase);
            result.UseDnsTagScope = true;

            if (result.ProcessNames.Count == 0 && result.DomainSuffixes.Count == 0 && !result.AllApps)
            {
                error = "kapsam boş (ne süreç ne alan adı)";
                return false;
            }

            profile = result;
            return true;
        }

        private static string ToPathPrefix(string pattern)
        {
            string value = pattern ?? "";
            if (value.StartsWith("(?i)", StringComparison.OrdinalIgnoreCase)) value = value.Substring(4);
            value = value.TrimStart('^');
            if (value.EndsWith(".*$", StringComparison.Ordinal)) value = value.Substring(0, value.Length - 3);
            else if (value.EndsWith("$", StringComparison.Ordinal)) value = value.Substring(0, value.Length - 1);
            return value.Replace("\\\\", "\\");
        }
    }
}
