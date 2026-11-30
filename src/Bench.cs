using System;
using System.Diagnostics;
using System.Globalization;

namespace Cable
{
    /// <summary>Throughput of the pieces that matter for a tunnel: AEAD and the handshake.</summary>
    internal static class Bench
    {
        public static int Run(string[] args)
        {
            int seconds = 3;
            for (int i = 1; i < args.Length - 1; i++)
            {
                if (args[i] == "--seconds" && !int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds))
                    seconds = 3;
            }
            if (seconds < 1) seconds = 1;
            if (seconds > 30) seconds = 30;

            Console.WriteLine("Cable Engine bench ({0} s)", seconds);
            byte[] key = Wg.NoiseHandshake.RandomBytes(32);
            byte[] nonce = new byte[12];
            byte[] payload = new byte[1400];
            new Random(1).NextBytes(payload);

            var watch = Stopwatch.StartNew();
            long bytes = 0;
            long packets = 0;
            while (watch.Elapsed.TotalSeconds < seconds)
            {
                for (int i = 0; i < 200; i++)
                {
                    byte[] sealedPacket = Wg.Aead.Seal(key, nonce, payload, 0, payload.Length, null);
                    bytes += sealedPacket.Length;
                    packets++;
                }
            }
            watch.Stop();
            double mbit = bytes * 8.0 / 1e6 / watch.Elapsed.TotalSeconds;
            Console.WriteLine("  AEAD seal  : {0:F0} Mbit/s ({1} paket/s, {2:F0} MB/s)",
                mbit, packets / watch.Elapsed.TotalSeconds, bytes / 1024.0 / 1024.0 / watch.Elapsed.TotalSeconds);

            watch = Stopwatch.StartNew();
            int rounds = 20;
            for (int i = 0; i < rounds; i++)
            {
                byte[] a = Wg.NoiseHandshake.RandomBytes(32);
                byte[] b = Wg.NoiseHandshake.RandomBytes(32);
                byte[] bPub = Wg.Curve25519.PublicKey(b);
                Wg.Curve25519.ScalarMult(a, bPub);
            }
            watch.Stop();
            Console.WriteLine("  X25519 DH  : {0:F1} ms/тур", watch.Elapsed.TotalMilliseconds / rounds);
            Console.WriteLine("  X25519 DH  : {0:F1} ms/el sıkışma (4 DH)", watch.Elapsed.TotalMilliseconds / rounds * 4);
            return 0;
        }
    }
}
