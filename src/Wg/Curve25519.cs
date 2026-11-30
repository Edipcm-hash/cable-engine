using System;
using System.Numerics;

namespace Cable.Wg
{
    /// <summary>
    /// X25519 (RFC 7748) for WireGuard. BigInteger is not constant-time, but the key is
    /// held in process memory only and used for one static and one ephemeral exchange per
    /// handshake; the previous engines had the same property. Every intermediate value is
    /// normalised into 0..P-1 so negative residues cannot leak into the wire format.
    /// </summary>
    internal static class Curve25519
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger A24 = new BigInteger(121665);

        private static BigInteger Mod(BigInteger value)
        {
            BigInteger result = value % P;
            return result.Sign < 0 ? result + P : result;
        }

        private static BigInteger ToBig(byte[] bytes)
        {
            byte[] copy = new byte[bytes.Length + 1];
            Array.Copy(bytes, copy, bytes.Length);
            return new BigInteger(copy);
        }

        private static byte[] To32(BigInteger value)
        {
            byte[] raw = value.ToByteArray();
            byte[] result = new byte[32];
            Array.Copy(raw, result, Math.Min(32, raw.Length));
            return result;
        }

        public static byte[] ScalarMult(byte[] scalar, byte[] point)
        {
            if (scalar == null || scalar.Length != 32) throw new ArgumentException("scalar must be 32 bytes", "scalar");
            if (point == null || point.Length != 32) throw new ArgumentException("point must be 32 bytes", "point");

            byte[] k = new byte[32];
            Array.Copy(scalar, k, 32);
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;

            byte[] u = new byte[32];
            Array.Copy(point, u, 32);
            u[31] &= 127;

            BigInteger kInt = ToBig(k);
            BigInteger x1 = ToBig(u);
            BigInteger x2 = BigInteger.One, z2 = BigInteger.Zero, x3 = x1, z3 = BigInteger.One;
            BigInteger swap = BigInteger.Zero;

            for (int t = 254; t >= 0; t--)
            {
                BigInteger kt = (kInt >> t) & BigInteger.One;
                swap ^= kt;
                Swap(swap, ref x2, ref x3);
                Swap(swap, ref z2, ref z3);
                swap = kt;

                BigInteger a = Mod(x2 + z2);
                BigInteger aa = Mod(a * a);
                BigInteger b = Mod(x2 - z2);
                BigInteger bb = Mod(b * b);
                BigInteger e = Mod(aa - bb);
                BigInteger c = Mod(x3 + z3);
                BigInteger d = Mod(x3 - z3);
                BigInteger da = Mod(d * a);
                BigInteger cb = Mod(c * b);
                BigInteger sum = Mod(da + cb);
                BigInteger diff = Mod(da - cb);

                x3 = Mod(sum * sum);
                z3 = Mod(x1 * Mod(diff * diff));
                x2 = Mod(aa * bb);
                z2 = Mod(e * Mod(aa + Mod(A24 * e)));
            }

            Swap(swap, ref x2, ref x3);
            Swap(swap, ref z2, ref z3);
            BigInteger inverse = BigInteger.ModPow(z2, P - 2, P);
            return To32(Mod(x2 * inverse));
        }

        private static void Swap(BigInteger swap, ref BigInteger a, ref BigInteger b)
        {
            BigInteger delta = Mod(swap * Mod(a - b));
            a = Mod(a - delta);
            b = Mod(b + delta);
        }

        public static byte[] PublicKey(byte[] privateKey)
        {
            byte[] basePoint = new byte[32];
            basePoint[0] = 9;
            return ScalarMult(privateKey, basePoint);
        }
    }
}
