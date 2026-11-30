using System;
using System.Net;
using Cable.Net;

namespace Cable
{
    internal static class TlsTestCommand
    {
        public static int Run(string[] args)
        {
            string host = args.Length > 1 ? args[1] : "one.one.one.one";
            IPAddress ip = args.Length > 2 ? IPAddress.Parse(args[2]) : IPAddress.Parse("1.1.1.1");
            WebResult result = Web.GetPinned(host, ip, 443, "/", 10, null);
            Console.WriteLine("tls-test " + host + " (" + ip + "): " + (result.Ok ? "OK " + result.Status : "HATA " + result.Error) + " " + result.Ms + " ms");
            return result.Ok ? 0 : 7;
        }
    }
}
