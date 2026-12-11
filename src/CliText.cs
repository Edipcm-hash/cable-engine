using System;

namespace Cable
{
    /// <summary>
    /// The CLI speaks Turkish by default and English on request (`--lang en` or CABLE_LANG=en).
    /// Only the operator-facing strings are translated; logs and diagnostics keep the language
    /// they were written in, because a half-translated log is harder to read than a consistent one.
    /// </summary>
    internal static class CliText
    {
        public static bool English;

        public static string T(string turkish, string english)
        {
            return English ? english : turkish;
        }

        public static bool WantsEnglish(string[] args)
        {
            string language = Environment.GetEnvironmentVariable("CABLE_LANG");
            if (!string.IsNullOrEmpty(language))
                return language.StartsWith("en", StringComparison.OrdinalIgnoreCase);
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (args[i] == "--lang" && args[i + 1].StartsWith("en", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
    }
}
