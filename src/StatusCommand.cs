using System;
using System.IO;
using System.Net;
using System.Text;

namespace Cable
{
    /// <summary>Reads the running host's status over loopback (for scripts and smoke tests).</summary>
    internal static class StatusCommand
    {
        public static int Run(string[] args)
        {
            int port = 9098;
            string token = "";
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--port" && i + 1 < args.Length) { int.TryParse(args[++i], out port); continue; }
                if (args[i] == "--token" && i + 1 < args.Length) { token = args[++i]; continue; }
            }
            try
            {
                var request = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + "/v1/status");
                request.Timeout = 4000;
                if (!string.IsNullOrEmpty(token)) request.Headers["X-Cable-Token"] = token;
                using (var response = (HttpWebResponse)request.GetResponse())
                using (var reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                {
                    Console.WriteLine(reader.ReadToEnd());
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("host yok: " + ex.Message);
                return 8;
            }
        }
    }
}
