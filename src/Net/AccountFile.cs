using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text.RegularExpressions;

namespace Cable.Net
{
    internal sealed class WarpAccountFile
    {
        public byte[] PrivateKey;
        public byte[] PublicKey;
        public byte[] PeerPublicKey;
        public byte[] Reserved = new byte[3];
        public string AddressV4 = "";
        public string AddressV6 = "";
        public string EndpointV4 = "";
        public int[] Ports = new int[0];

        public static WarpAccountFile Load(string path)
        {
            if (!File.Exists(path)) return null;
            string text = File.ReadAllText(path);
            var account = new WarpAccountFile();
            account.AddressV4 = Field(text, "addressV4");
            account.AddressV6 = Field(text, "addressV6");
            account.EndpointV4 = Field(text, "endpointV4");
            string privateKey = Field(text, "privateKey");
            string publicKey = Field(text, "publicKey");
            string peerKey = Field(text, "peerPublicKey");
            if (string.IsNullOrEmpty(privateKey) || string.IsNullOrEmpty(peerKey) || string.IsNullOrEmpty(account.AddressV4))
                return null;
            try
            {
                account.PrivateKey = Convert.FromBase64String(privateKey);
                account.PeerPublicKey = Convert.FromBase64String(peerKey);
                if (!string.IsNullOrEmpty(publicKey)) account.PublicKey = Convert.FromBase64String(publicKey);
            }
            catch { return null; }
            if (account.PrivateKey.Length != 32 || account.PeerPublicKey.Length != 32) return null;

            Match reserved = Regex.Match(text, "\"reserved\"\\s*:\\s*\\[([^\\]]*)\\]", RegexOptions.IgnoreCase);
            if (reserved.Success)
            {
                MatchCollection numbers = Regex.Matches(reserved.Groups[1].Value, "(\\d+)");
                for (int i = 0; i < 3 && i < numbers.Count; i++)
                    account.Reserved[i] = (byte)int.Parse(numbers[i].Groups[1].Value, CultureInfo.InvariantCulture);
            }
            Match ports = Regex.Match(text, "\"ports\"\\s*:\\s*\\[([^\\]]*)\\]", RegexOptions.IgnoreCase);
            if (ports.Success)
            {
                MatchCollection numbers = Regex.Matches(ports.Groups[1].Value, "(\\d+)");
                var values = new int[numbers.Count];
                for (int i = 0; i < numbers.Count; i++) values[i] = int.Parse(numbers[i].Groups[1].Value, CultureInfo.InvariantCulture);
                account.Ports = values;
            }
            return account;
        }

        private static string Field(string json, string name)
        {
            // WarpCord's legacy account.json uses PascalCase ("PrivateKey"), NestOfNET's uses
            // camelCase ("privateKey"); both must load.
            Match match = Regex.Match(json, "\"" + name + "\"\\s*:\\s*\"([^\"]*)\"", RegexOptions.IgnoreCase);
            return match.Success ? match.Groups[1].Value : "";
        }

        public static string DefaultPath
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "NestOfNET", "account.json");
            }
        }
    }
}

