using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;

namespace Cable.Net
{
    /// <summary>
    /// Tries outbounds in order until one connects. This is the smallest useful shape of a
    /// "profile": a list of servers where the next one covers the previous one's failure, which
    /// is what a user with a subscription actually needs when one endpoint is blocked.
    ///
    /// Attempts are sequential on purpose: the first success wins, and a failure is only visible
    /// after the dialer's own timeout, so a chain adds no traffic of its own.
    /// </summary>
    internal sealed class OutboundChain : IDialer
    {
        private sealed class Attempt
        {
            public DialCallback Done;
            public int Finished;
            public string LastError = "";
            public void Finish(IEgress egress, string error)
            {
                if (Interlocked.Exchange(ref Finished, 1) != 0) return;
                Done(egress, error);
            }
        }

        private readonly List<IDialer> _dialers = new List<IDialer>();
        private readonly List<string> _names = new List<string>();

        public OutboundChain() { }

        public void Add(IDialer dialer, string name)
        {
            if (dialer == null) return;
            _dialers.Add(dialer);
            _names.Add(string.IsNullOrEmpty(name) ? dialer.Name : name);
        }

        public int Count { get { return _dialers.Count; } }

        public string Name { get { return "chain"; } }

        public string Display { get { return string.Join(" > ", _names.ToArray()); } }

        public void Connect(IPAddress remote, int port, string host, DialCallback done)
        {
            if (_dialers.Count == 0) { done(null, "çıkış yok"); return; }
            var attempt = new Attempt();
            attempt.Done = done;
            Next(attempt, 0, remote, port, host);
        }

        private void Next(Attempt attempt, int index, IPAddress remote, int port, string host)
        {
            if (index >= _dialers.Count)
            {
                attempt.Finish(null, attempt.LastError.Length > 0 ? attempt.LastError : "tüm çıkışlar başarısız");
                return;
            }
            IDialer dialer = _dialers[index];
            try
            {
                dialer.Connect(remote, port, host, delegate(IEgress egress, string error)
                {
                    if (egress != null) { attempt.Finish(egress, null); return; }
                    attempt.LastError = (dialer.Name + ": " + (error ?? "hata"));
                    Next(attempt, index + 1, remote, port, host);
                });
            }
            catch (Exception ex)
            {
                attempt.LastError = dialer.Name + ": " + ex.Message;
                Next(attempt, index + 1, remote, port, host);
            }
        }
    }
}
