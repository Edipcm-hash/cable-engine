using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;

namespace Cable.Net
{
    /// <summary>
    /// Fail-closed: while the tunnel is up, each scoped program is blocked on the *physical*
    /// interface, so the only path left is the TUN adapter. When the engine dies the routes go
    /// away but the firewall rules stay, which is exactly the point: the apps that were promised
    /// the tunnel cannot fall back to the real line. The next start removes them before it adds
    /// its own, and a clean stop removes them too.
    ///
    /// Rules are named with a fixed prefix so cleanup never has to remember anything, and every
    /// rule is scoped to one interface alias — blocking "any" interface would also cut the TUN.
    /// </summary>
    internal sealed class KillSwitch : IDisposable
    {
        public const string NamePrefix = "Cable-Block-";

        private readonly object _gate = new object();
        private readonly object _applyGate = new object();
        private readonly HashSet<string> _programs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly string _interfaceAlias;
        private int _installed;

        public KillSwitch(string interfaceAlias)
        {
            _interfaceAlias = interfaceAlias ?? "";
        }

        public int Count { get { lock (_gate) { return _programs.Count; } } }

        /// <summary>The engine binary itself must never be blocked: its dialer uses the NIC.</summary>
        public void Exclude(string path)
        {
            if (!string.IsNullOrEmpty(path)) _excluded.Add(path);
        }

        /// <summary>Removes rules left by a previous run, then installs one per program.</summary>
        public bool Install(IEnumerable<string> programs)
        {
            if (string.IsNullOrEmpty(_interfaceAlias)) return false;
            var list = new List<string>();
            lock (_gate)
            {
                _programs.Clear();
                if (programs != null)
                {
                    foreach (string program in programs)
                        if (!string.IsNullOrEmpty(program) && _programs.Add(program)) list.Add(program);
                }
            }
            return Apply(list, true);
        }

        /// <summary>Adds one program (a scoped app that appeared after start). Cheap when known.</summary>
        public bool Ensure(string program)
        {
            if (string.IsNullOrEmpty(_interfaceAlias) || string.IsNullOrEmpty(program)) return false;
            if (_excluded.Contains(program)) return true;
            lock (_gate)
            {
                if (!_programs.Add(program)) return true;
            }
            return Apply(new List<string> { program }, false);
        }

        public void RemoveAll()
        {
            lock (_gate) { _programs.Clear(); _installed = 0; }
            string ignored;
            RunPs("Get-NetFirewallRule -DisplayName '" + NamePrefix + "*' -ErrorAction SilentlyContinue | " +
                  "Remove-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null; 'DONE'", out ignored);
        }

        private bool Apply(List<string> programs, bool clearFirst)
        {
            lock (_applyGate)
            {
                return ApplyLocked(programs, clearFirst);
            }
        }

        private bool ApplyLocked(List<string> programs, bool clearFirst)
        {
            var script = new StringBuilder();
            script.Append("$ErrorActionPreference='SilentlyContinue';");
            if (clearFirst) script.Append("Get-NetFirewallRule -DisplayName '").Append(NamePrefix)
                .Append("*' | Remove-NetFirewallRule | Out-Null;");
            int index = 0;
            foreach (string program in programs)
            {
                index++;
                script.Append("New-NetFirewallRule -DisplayName '").Append(NamePrefix)
                      .Append(index.ToString("D4")).Append("' -Direction Outbound -Program '")
                      .Append(Escape(program)).Append("' -InterfaceAlias '").Append(Escape(_interfaceAlias))
                      .Append("' -Action Block -Profile Any -ErrorAction SilentlyContinue | Out-Null;");
            }
            script.Append("'KS=' + @(Get-NetFirewallRule -DisplayName '").Append(NamePrefix)
                  .Append("*' -ErrorAction SilentlyContinue).Count");
            string output;
            bool ok = RunPs(script.ToString(), out output);
            var marker = System.Text.RegularExpressions.Regex.Match(output, "KS=(\\d+)");
            int count = 0;
            if (marker.Success) int.TryParse(marker.Groups[1].Value, out count);
            else if (ok) count = programs.Count;
            lock (_gate) { _installed = count; }
            return ok && count >= programs.Count;
        }

        public int Installed { get { lock (_gate) { return _installed; } } }

        /// <summary>Resolves the running instances of a scope's image names to real paths.</summary>
        public static List<string> ResolvePaths(IEnumerable<string> imageNames)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in imageNames)
            {
                if (string.IsNullOrEmpty(name)) continue;
                string bare = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? name.Substring(0, name.Length - 4)
                    : name;
                try
                {
                    foreach (Process process in Process.GetProcessesByName(bare))
                    {
                        try
                        {
                            string path = process.MainModule.FileName;
                            if (!string.IsNullOrEmpty(path) && seen.Add(path)) result.Add(path);
                        }
                        catch { }
                    }
                }
                catch { }
                try
                {
                    var info = new ProcessStartInfo("where.exe", bare + ".exe");
                    info.UseShellExecute = false;
                    info.CreateNoWindow = true;
                    info.RedirectStandardOutput = true;
                    info.RedirectStandardError = true;
                    using (Process process = Process.Start(info))
                    {
                        string output = process.StandardOutput.ReadToEnd();
                        process.WaitForExit(2000);
                        foreach (string line in output.Split('\n'))
                        {
                            string path = line.Trim();
                            if (path.Length > 3 && seen.Add(path)) result.Add(path);
                        }
                    }
                }
                catch { }
            }
            return result;
        }

        private static string Escape(string value)
        {
            return value.Replace("'", "''");
        }

        private static bool RunPs(string script, out string output)
        {
            return NetworkConfig.RunPs(script, out output);
        }

        public void Dispose()
        {
            RemoveAll();
        }
    }
}
