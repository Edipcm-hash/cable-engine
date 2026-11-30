using System;

namespace Cable.Net
{
    /// <summary>
    /// TLS ClientHello record splitting (RFC 8446 allows a handshake message to span several
    /// records). The cut is placed in the middle of the SNI host name, so neither record
    /// contains a complete domain — that is what defeats the SNI filter without a driver and
    /// without hiding the client's IP.
    /// </summary>
    internal static class TlsFrag
    {
        /// <summary>
        /// Re-frames the first ClientHello record into two records cut inside the SNI.
        /// Returns false until the buffer holds a complete ClientHello record.
        /// </summary>
        public static bool TrySplit(byte[] buffer, int length, out byte[] first, out byte[] second)
        {
            first = null;
            second = null;
            if (buffer == null || length < 5) return false;
            if (buffer[0] != 0x16) return false;                     // TLS handshake
            if (buffer[1] != 0x03) return false;                     // SSL/TLS version family
            int recordLength = (buffer[3] << 8) | buffer[4];
            if (recordLength < 40 || recordLength > 16384) return false;
            if (length < 5 + recordLength) return false;
            if (buffer[5] != 0x01) return false;                     // ClientHello

            int[] sni = FindSni(buffer, 5 + recordLength);
            int cut;
            string reason;
            if (sni != null && sni[1] > 2)
            {
                cut = (sni[0] - 5) + sni[1] / 2;                     // middle of the host name
                reason = "sni@" + sni[0] + " len " + sni[1];
            }
            else
            {
                cut = recordLength / 2;
                reason = "no sni";
            }
            if (cut <= 0 || cut >= recordLength) return false;

            first = BuildRecord(buffer, 0, cut);
            second = BuildRecord(buffer, cut, recordLength - cut);
            return true;
        }


        private static byte[] BuildRecord(byte[] source, int offset, int length)
        {
            byte[] record = new byte[5 + length];
            record[0] = 0x16;
            record[1] = source[1];
            record[2] = source[2];
            record[3] = (byte)(length >> 8);
            record[4] = (byte)length;
            Buffer.BlockCopy(source, 5 + offset, record, 5, length);
            return record;
        }

        /// <summary>Locates the SNI host name inside the ClientHello; returns {offset, length}.</summary>
        public static int[] FindSni(byte[] payload, int length)
        {
            try
            {
                int handshake = 5;                    // record header
                if (length < handshake + 4) return null;
                if (payload[handshake] != 0x01) return null;

                int offset = handshake + 4;           // handshake header
                if (offset + 2 + 32 > length) return null;
                offset += 2 + 32;                     // version + random

                if (offset >= length) return null;
                int sessionId = payload[offset];
                offset += 1 + sessionId;

                if (offset + 2 > length) return null;
                int cipherSuites = (payload[offset] << 8) | payload[offset + 1];
                offset += 2 + cipherSuites;

                if (offset >= length) return null;
                int compression = payload[offset];
                offset += 1 + compression;

                if (offset + 2 > length) return null;
                int extensions = (payload[offset] << 8) | payload[offset + 1];
                offset += 2;
                int end = Math.Min(length, offset + extensions);

                while (offset + 4 <= end)
                {
                    int type = (payload[offset] << 8) | payload[offset + 1];
                    int size = (payload[offset + 2] << 8) | payload[offset + 3];
                    offset += 4;
                    if (offset + size > end) return null;
                    if (type == 0x0000)                 // server_name
                    {
                        int cursor = offset;
                        if (cursor + 2 > end) return null;
                        int listLength = (payload[cursor] << 8) | payload[cursor + 1];
                        cursor += 2;
                        int listEnd = Math.Min(end, cursor + listLength);
                        while (cursor + 3 <= listEnd)
                        {
                            int nameType = payload[cursor];
                            int nameLength = (payload[cursor + 1] << 8) | payload[cursor + 2];
                            cursor += 3;
                            if (cursor + nameLength > listEnd) return null;
                            if (nameType == 0 && nameLength > 0) return new int[] { cursor, nameLength };
                            cursor += nameLength;
                        }
                        return null;
                    }
                    offset += size;
                }
            }
            catch { }
            return null;
        }

        public static bool LooksLikeHandshake(byte[] buffer, int length)
        {
            return buffer != null && length >= 3 && buffer[0] == 0x16 && buffer[1] == 0x03;
        }

        public static int RecordLength(byte[] buffer, int length)
        {
            if (buffer == null || length < 5) return -1;
            return (buffer[3] << 8) | buffer[4];
        }
    }
}

