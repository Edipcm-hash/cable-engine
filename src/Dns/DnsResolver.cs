using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading.Tasks;

namespace Cable.Dns
{
    /// <summary>
    /// Resolves DNS for the tunnel. DoH is used on purpose: the ISP's UDP/53 answers are
    /// poisoned here, and the request has to survive the same SNI filtering the tunnel is
    /// fighting. The DoH request goes to 1.1.1.1 by address, so it needs no DNS itself; on
    /// this machine it is captured by our own TUN and travels through the tunnel, which is
    /// exactly the route a poisoned answer cannot influence.
    /// </summary>
    internal sealed class DnsResolver : IDisposable
    {
        private sealed class Entry
        {
            public byte[] Response;
            public DateTime Expiry;
        }

        private static readonly string[] Servers = new string[]
        {
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query"
        };

        private readonly object _gate = new object();
        private readonly Dictionary<string, Entry> _cache = new Dictionary<string, Entry>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _tags = new Dictionary<string, string>(StringComparer.Ordinal);
        private readonly HttpClient _client;
        private readonly List<string> _suffixes;

        public static string LastError = "";

        public long Hits;
        public long Misses;
        public long Failures;

        public DnsResolver(List<string> suffixes)
        {
            _suffixes = suffixes ?? new List<string>();
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
            var handler = new HttpClientHandler();
            handler.UseProxy = false;
            var client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(6);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("CableEngine/0.1");
            _client = client;
        }

        /// <summary>Last scoped suffix that resolved to this address, used as a scope hint.</summary>
        public string TagFor(IPAddress address)
        {
            lock (_gate)
            {
                string tag;
                return _tags.TryGetValue(address.ToString(), out tag) ? tag : null;
            }
        }

        public void ClearTags()
        {
            lock (_gate) { _tags.Clear(); }
        }

        public byte[] Resolve(byte[] query, int length, out string domain)
        {
            domain = "";
            DnsQuestion question;
            if (!DnsWire.TryParseQuestion(query, length, out question)) return null;
            domain = question.Name;
            string key = question.Name + "|" + question.Type;
            lock (_gate)
            {
                Entry cached;
                if (_cache.TryGetValue(key, out cached) && cached.Expiry > DateTime.UtcNow)
                {
                    Hits++;
                    return DnsWire.WithId(cached.Response, question.Id);
                }
            }

            byte[] request = new byte[length];
            Buffer.BlockCopy(query, 0, request, 0, length);
            request[0] = 0; request[1] = 0;
            byte[] response = null;
            foreach (string server in Servers)
            {
                response = Query(server, request);
                if (response != null) break;
            }
            if (response == null)
            {
                Failures++;
                return null;
            }
            Misses++;

            int ttl;
            List<IPAddress> addresses = DnsWire.ReadAddresses(response, response.Length, out ttl);
            if (ttl < 30) ttl = 30;
            if (ttl > 900) ttl = 900;
            lock (_gate)
            {
                var entry = new Entry();
                entry.Response = response;
                entry.Expiry = DateTime.UtcNow.AddSeconds(ttl);
                _cache[key] = entry;
                if (_cache.Count > 512) _cache.Clear();
                if (IsScoped(question.Name))
                {
                    foreach (IPAddress address in addresses)
                        _tags[address.ToString()] = question.Name;
                    if (_tags.Count > 2048) _tags.Clear();
                }
            }
            return DnsWire.WithId(response, question.Id);
        }

        private bool IsScoped(string name)
        {
            foreach (string suffix in _suffixes)
            {
                if (name.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private byte[] Query(string server, byte[] request)
        {
            try
            {
                using (var content = new ByteArrayContent(request))
                {
                    content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                    using (var message = new HttpRequestMessage(HttpMethod.Post, server))
                    {
                        message.Content = content;
                        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
                        using (HttpResponseMessage response = _client.SendAsync(message).GetAwaiter().GetResult())
                        {
                            if (!response.IsSuccessStatusCode) return null;
                            byte[] body = response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                            if (body == null || body.Length < 12) return null;
                            return body;
                        }
                    }
                }
            }
            catch (Exception ex) { LastError = ex.GetType().Name + ": " + ex.Message; return null; }
        }

        public void Dispose()
        {
            try { _client.Dispose(); } catch { }
        }
    }
}


