using System;
using System.Text;
using Cable.Wg;

namespace Cable
{
    /// <summary>
    /// Prints one initiation for fixed inputs so it can be compared byte for byte with the
    /// independent Python reference in test/reference_wg.py.
    /// </summary>
    internal static class InitVectorCommand
    {
        public static int Run(string[] args)
        {
            if (args.Length < 5)
            {
                Console.Error.WriteLine("kullanım: cable.exe --init-vector <clientPrivHex> <serverPubHex> <ephHex> <tsHex> <reserved r,g,b>");
                return 2;
            }
            byte[] clientPrivate = FromHex(args[1]);
            byte[] serverPublic = FromHex(args[2]);
            byte[] ephemeral = FromHex(args[3]);
            byte[] timestamp = FromHex(args[4]);
            byte[] reserved = new byte[3];
            string[] parts = args[5].Split(',');
            for (int i = 0; i < 3 && i < parts.Length; i++) reserved[i] = (byte)int.Parse(parts[i]);

            byte[] clientPublic = Curve25519.PublicKey(clientPrivate);
            var handshake = new NoiseHandshake(clientPrivate, clientPublic, serverPublic);
            handshake.LocalIndex = 0x12345678;
            handshake.Reserved = reserved;
            handshake.TestEphemeralPrivate = ephemeral;
            handshake.TestTimestamp = timestamp;
            byte[] packet = handshake.CreateInitiation(true);

            Console.WriteLine("clientPublic " + Hex(clientPublic));
            Console.WriteLine("ephemeralPublic " + Hex(handshake.EphemeralPublic));
            Console.WriteLine("packet " + Hex(packet));
            Console.WriteLine("ck " + Hex(handshake.LastChainingKey));
            Console.WriteLine("hash " + Hex(handshake.LastHash));
            return 0;
        }

        private static byte[] FromHex(string hex)
        {
            byte[] result = new byte[hex.Length / 2];
            for (int i = 0; i < result.Length; i++) result[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return result;
        }

        private static string Hex(byte[] data)
        {
            var builder = new StringBuilder(data.Length * 2);
            foreach (byte b in data) builder.Append(b.ToString("x2"));
            return builder.ToString();
        }
    }
}
