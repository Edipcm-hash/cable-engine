using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace Cable.Engine
{
    /// <summary>
    /// Reads NestOfNET's scope.json so the engine can be driven by the same file the app
    /// already writes: process image names, path prefixes (its regexes are literal prefixes)
    /// and domain suffixes. Unknown keys are ignored on purpose.
    /// </summary>
    internal static class ScopeFile
    {
        public static bool Load(string path, CableProfile profile)
        {
            if (profile == null || string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
            string text;
            try { text = File.ReadAllText(path); }
            catch { return false; }

            Match allApps = Regex.Match(text, "\"allApps\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
            if (allApps.Success) profile.AllApps = allApps.Groups[1].Value.Equals("true", StringComparison.OrdinalIgnoreCase);

            AddRange(profile.ProcessNames, ExtractArray(text, "processNames"));
            AddRange(profile.DomainSuffixes, ExtractArray(text, "domainSuffixes"));
            foreach (string pattern in ExtractArray(text, "pathRegexes"))
            {
                string prefix = ToPathPrefix(pattern);
                if (prefix.Length > 2) profile.ProcessPrefixes.Add(prefix);
            }
            return true;
        }

        private static void AddRange(List<string> target, List<string> values)
        {
            foreach (string value in values)
            {
                if (string.IsNullOrEmpty(value)) continue;
                if (!target.Contains(value)) target.Add(value);
            }
        }

        private static List<string> ExtractArray(string json, string name)
        {
            var values = new List<string>();
            Match match = Regex.Match(json, "\"" + name + "\"\\s*:\\s*\\[([^\\]]*)\\]", RegexOptions.Singleline);
            if (!match.Success) return values;
            foreach (Match item in Regex.Matches(match.Groups[1].Value, "\"((?:[^\"\\\\]|\\\\.)*)\""))
            {
                values.Add(Unescape(item.Groups[1].Value));
            }
            return values;
        }

        /// <summary>Turns `(?i)^C:\\Apps\\.*$` into `C:\Apps\` — a literal path prefix.</summary>
        private static string ToPathPrefix(string pattern)
        {
            string value = pattern;
            if (value.StartsWith("(?i)", StringComparison.OrdinalIgnoreCase)) value = value.Substring(4);
            value = value.TrimStart('^');
            if (value.EndsWith(".*$", StringComparison.Ordinal)) value = value.Substring(0, value.Length - 3);
            else if (value.EndsWith("$", StringComparison.Ordinal)) value = value.Substring(0, value.Length - 1);
            return Unescape(value);
        }

        private static string Unescape(string value)
        {
            return value.Replace("\\\\", "\\").Replace("\\\"", "\"");
        }
    }
}
