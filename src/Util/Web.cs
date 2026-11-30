using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace Cable.Net
{
    internal sealed class WebResult
    {
        public bool Ok;
        public int Status;
        public string Body = "";
        public string Error = "";
        public long Ms;
    }

    /// <summary>
    /// A pinned HTTPS GET: connect to a known IP, present the real host name for SNI and
    /// certificate validation, then read the response. Pinning matters in tests because the
    /// tunnel only routes the /32 addresses the test installed.
    /// </summary>
    internal static class Web
    {
        public static WebResult GetPlain(string host, IPAddress address, int port, string path, int timeoutSec, IPAddress localBind)
        {
            var result = new WebResult();
            var watch = Stopwatch.StartNew();
            TcpClient client = null;
            try
            {
                client = new TcpClient();
                client.NoDelay = true;
                if (localBind != null) client.Client.Bind(new IPEndPoint(localBind, 0));
                IAsyncResult connecting = client.BeginConnect(address, port, null, null);
                if (!connecting.AsyncWaitHandle.WaitOne(timeoutSec * 1000))
                {
                    result.Error = "bağlantı zaman aşımı";
                    return result;
                }
                client.EndConnect(connecting);
                NetworkStream stream = client.GetStream();
                stream.ReadTimeout = timeoutSec * 1000;
                stream.WriteTimeout = timeoutSec * 1000;
                string request = "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: CableEngine/0.1\r\n\r\n";
                byte[] payload = Encoding.ASCII.GetBytes(request);
                stream.Write(payload, 0, payload.Length);
                stream.Flush();
                byte[] buffer = new byte[4096];
                int read = 0;
                try { read = stream.Read(buffer, 0, buffer.Length); } catch (IOException) { }
                watch.Stop();
                result.Ms = watch.ElapsedMilliseconds;
                result.Body = Encoding.ASCII.GetString(buffer, 0, read);
                int lineEnd = result.Body.IndexOf("\r\n", StringComparison.Ordinal);
                string statusLine = lineEnd > 0 ? result.Body.Substring(0, lineEnd) : result.Body;
                string[] parts = statusLine.Split(' ');
                if (parts.Length >= 2) int.TryParse(parts[1], out result.Status);
                result.Ok = read > 0 && result.Body.StartsWith("HTTP/", StringComparison.Ordinal);
                if (!result.Ok) result.Error = "yanıt yok/beklenmedik";
                return result;
            }
            catch (Exception ex)
            {
                watch.Stop();
                result.Ms = watch.ElapsedMilliseconds;
                result.Error = ex.GetType().Name + ": " + ex.Message;
                return result;
            }
            finally
            {
                if (client != null) { try { client.Close(); } catch { } }
            }
        }

        public static WebResult GetPinned(string host, IPAddress address, int port, string path, int timeoutSec, IPAddress localBind)
        {
            var result = new WebResult();
            var watch = Stopwatch.StartNew();
            TcpClient client = null;
            SslStream ssl = null;
            try
            {
                client = new TcpClient();
                client.NoDelay = true;
                if (localBind != null) client.Client.Bind(new IPEndPoint(localBind, 0));
                IAsyncResult connecting = client.BeginConnect(address, port, null, null);
                if (!connecting.AsyncWaitHandle.WaitOne(timeoutSec * 1000))
                {
                    result.Error = "bağlantı zaman aşımı";
                    return result;
                }
                client.EndConnect(connecting);

                NetworkStream stream = client.GetStream();
                stream.ReadTimeout = timeoutSec * 1000;
                stream.WriteTimeout = timeoutSec * 1000;

                ssl = new SslStream(stream, false, delegate(object sender, System.Security.Cryptography.X509Certificates.X509Certificate certificate,
                    System.Security.Cryptography.X509Certificates.X509Chain chain, SslPolicyErrors errors)
                {
                    return errors == SslPolicyErrors.None;
                });
                try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
                ssl.AuthenticateAsClient(host, null, System.Security.Authentication.SslProtocols.Tls12, true);

                string request = "GET " + path + " HTTP/1.1\r\nHost: " + host +
                                 "\r\nUser-Agent: CableEngine/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n";
                byte[] payload = Encoding.ASCII.GetBytes(request);
                ssl.Write(payload, 0, payload.Length);
                ssl.Flush();

                var body = new StringBuilder();
                byte[] buffer = new byte[8192];
                int total = 0;
                while (total < 256 * 1024)
                {
                    int read;
                    try { read = ssl.Read(buffer, 0, buffer.Length); }
                    catch (IOException) { break; }
                    if (read <= 0) break;
                    total += read;
                    body.Append(Encoding.UTF8.GetString(buffer, 0, read));
                }
                watch.Stop();
                result.Ms = watch.ElapsedMilliseconds;
                string text = body.ToString();
                int lineEnd = text.IndexOf("\r\n", StringComparison.Ordinal);
                string statusLine = lineEnd > 0 ? text.Substring(0, lineEnd) : text;
                string[] parts = statusLine.Split(' ');
                if (parts.Length >= 2) int.TryParse(parts[1], out result.Status);
                result.Ok = result.Status >= 200 && result.Status < 300;
                if (!result.Ok) result.Error = "HTTP " + result.Status;
                int bodyStart = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                result.Body = bodyStart > 0 ? text.Substring(bodyStart + 4) : text;
                return result;
            }
            catch (Exception ex)
            {
                watch.Stop();
                result.Ms = watch.ElapsedMilliseconds;
                result.Error = ex.GetType().Name + ": " + ex.Message +
                               (ex.InnerException != null ? " <- " + ex.InnerException.GetType().Name + ": " + ex.InnerException.Message : "");
                return result;
            }
            finally
            {
                if (ssl != null) { try { ssl.Dispose(); } catch { } }
                if (client != null) { try { client.Close(); } catch { } }
            }
        }
    }
}





