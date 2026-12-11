using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;

namespace Cable.Dns
{
    /// <summary>
    /// Resolves DNS for the tunnel. DoH is used on purpose: the ISP's UDP/53 answers are
    /// poisoned here, and the request has to survive the same SNI filtering the tunnel is
    /// fighting. The DoH request goes to 1.1.1.1 by address, so it needs no DNS itself; on
    /// this machine it is captured by our own TUN and travels through the tunnel, which is
    /// exactly the route a poisoned answer cannot influence.
    ///
    /// Cost control: bounded positive/negative cache, one in-flight DoH query per name
    /// (single-flight), and a keep-alive pool wide enough that parallel page loads do not
    /// serialize on the default two-connection limit.
    /// </summary>
    internal sealed class DnsResolver : IDisposable
    {
        private sealed class Entry
        {
            public byte[] Response;     // null = negative cache (SERVFAIL path, no re-query storm)
            public DateTime Expiry;
        }

        private sealed class Flight
        {
            public readonly ManualResetEventSlim Done = new ManualResetEventSlim(false);
            public byte[] Response;
        }

        private const int MaxCacheEntries = 512;
        private const int MaxTagEntries = 2048;
        private const int NegativeTtlSeconds = 5;
        private const int FlightTimeoutMs = 8000;
        private const int MaxConnectionsPerServer = 16;

        private static readonly string[] Servers = new string[]
        {
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query"
        };

        private readonly object _gate = new object();
        private readonly Dictionary<string, Entry> _cache = new Dictionary<string, Entry>(StringComparer.Ordinal);
        private readonly Dictionary<string, Flight> _flights = new Dictionary<string, Flight>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _tags = new Dictionary<string, string>(StringComparer.Ordinal);
        private readonly Queue<string> _tagOrder = new Queue<string>();
        private readonly HttpClient _client;
        private readonly List<string> _suffixes;

        public static string LastError = "";

        public long Hits;
        public long Misses;
        public long Failures;
        public long NegativeHits;
        public long Coalesced;

        public DnsResolver(List<string> suffixes)
        {
            _suffixes = suffixes ?? new List<string>();
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
            var handler = new HttpClientHandler();
            handler.UseProxy = false;
            handler.UseCookies = false;
            var client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(6);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("CableEngine/0.1");
            _client = client;

            // DoH is polled by every page load at once; the default limit of two sockets per
            // endpoint turns that into a queue. Raise it once, per server, not process-wide.
            foreach (string server in Servers)
            {
                try
                {
                    ServicePoint point = ServicePointManager.FindServicePoint(new Uri(server));
                    if (point.ConnectionLimit < MaxConnectionsPerServer) point.ConnectionLimit = MaxConnectionsPerServer;
                    point.Expect100Continue = false;
                }
                catch { }
            }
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
            lock (_gate)
            {
                _tags.Clear();
                _tagOrder.Clear();
            }
        }

        /// <summary>Drops cached answers; used by diagnostics to measure a cold query path.</summary>
        public void ClearCache()
        {
            lock (_gate) { _cache.Clear(); }
        }

        public byte[] Resolve(byte[] query, int length, out string domain)
        {
            domain = "";
            DnsQuestion question;
            if (!DnsWire.TryParseQuestion(query, length, out question)) return null;
            domain = question.Name;
            string key = question.Name + "|" + question.Type;

            Flight flight;
            bool owner = false;
            lock (_gate)
            {
                Entry cached;
                if (_cache.TryGetValue(key, out cached))
                {
                    if (cached.Expiry > DateTime.UtcNow)
                    {
                        if (cached.Response != null)
                        {
                            Hits++;
                            return DnsWire.WithId(cached.Response, question.Id);
                        }
                        NegativeHits++;
                        return null;
                    }
                    _cache.Remove(key);
                }

                if (_flights.TryGetValue(key, out flight))
                {
                    Coalesced++;
                }
                else
                {
                    flight = new Flight();
                    _flights[key] = flight;
                    owner = true;
                }
            }

            if (!owner)
            {
                // Another worker is already asking the same DoH question; share its answer
                // instead of opening a second TLS connection for the same name.
                flight.Done.Wait(FlightTimeoutMs);
                byte[] shared = flight.Response;
                if (shared == null) return null;
                Interlocked.Increment(ref Hits);
                return DnsWire.WithId(shared, question.Id);
            }

            byte[] response = null;
            try
            {
                byte[] request = new byte[length];
                Buffer.BlockCopy(query, 0, request, 0, length);
                request[0] = 0; request[1] = 0;
                foreach (string server in Servers)
                {
                    response = Query(server, request);
                    if (response != null) break;
                }

                DateTime now = DateTime.UtcNow;
                if (response == null)
                {
                    Interlocked.Increment(ref Failures);
                    lock (_gate)
                    {
                        StoreLocked(key, null, now.AddSeconds(NegativeTtlSeconds));
                    }
                    return null;
                }
                Interlocked.Increment(ref Misses);

                int ttl;
                List<IPAddress> addresses = DnsWire.ReadAddresses(response, response.Length, out ttl);
                if (ttl < 30) ttl = 30;
                if (ttl > 900) ttl = 900;
                lock (_gate)
                {
                    StoreLocked(key, response, now.AddSeconds(ttl));
                    if (IsScoped(question.Name))
                    {
                        foreach (IPAddress address in addresses) StoreTagLocked(address.ToString(), question.Name);
                    }
                }
                return DnsWire.WithId(response, question.Id);
            }
            finally
            {
                flight.Response = response;
                lock (_gate) { _flights.Remove(key); }
                flight.Done.Set();
            }
        }

        private void StoreLocked(string key, byte[] response, DateTime expiry)
        {
            var entry = new Entry();
            entry.Response = response;
            entry.Expiry = expiry;
            _cache[key] = entry;
            if (_cache.Count <= MaxCacheEntries) return;

            // Drop expired entries first, then the ones that expire soonest. Clearing the
            // whole cache here caused bursty re-resolution after every 512 names.
            DateTime now = DateTime.UtcNow;
            var remove = new List<string>();
            foreach (KeyValuePair<string, Entry> pair in _cache)
            {
                if (pair.Value.Expiry <= now) remove.Add(pair.Key);
            }
            foreach (string expired in remove) _cache.Remove(expired);
            if (_cache.Count <= MaxCacheEntries) return;

            var order = new List<KeyValuePair<string, Entry>>(_cache);
            order.Sort(delegate(KeyValuePair<string, Entry> a, KeyValuePair<string, Entry> b)
            {
                return a.Value.Expiry.CompareTo(b.Value.Expiry);
            });
            int drop = _cache.Count - MaxCacheEntries + MaxCacheEntries / 8;
            for (int i = 0; i < drop && i < order.Count; i++) _cache.Remove(order[i].Key);
        }

        private void StoreTagLocked(string address, string name)
        {
            if (!_tags.ContainsKey(address))
            {
                _tagOrder.Enqueue(address);
            }
            _tags[address] = name;
            while (_tagOrder.Count > MaxTagEntries)
            {
                string oldest = _tagOrder.Dequeue();
                _tags.Remove(oldest);
            }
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
