using System;
using System.Collections.Generic;
using System.Threading;

namespace Cable.Net
{
    /// <summary>
    /// Wraps an egress stream and rewrites the first TLS ClientHello into two records, a few
    /// milliseconds apart. The gap matters: when both records leave in one burst the ISP's
    /// filter still sees an unfragmented handshake and resets the connection, which is exactly
    /// what the old proxy did with its 3 ms delay.
    ///
    /// The app may hand the ClientHello over in several writes, so bytes are buffered until
    /// the record is complete; a size cap keeps a non-TLS stream from being held forever.
    /// </summary>
    internal sealed class SplittingEgress : IEgress
    {
        private const int MaxHold = 16 * 1024;

        private readonly IEgress _inner;
        private readonly object _gate = new object();
        private readonly List<byte[]> _held = new List<byte[]>();
        private readonly List<byte[]> _after = new List<byte[]>();
        private int _heldBytes;
        private bool _finished;
        private bool _secondPending;

        public static Action<string> Trace;
        public int GapMs = 3;
        public long Splits;
        public long Delayed;

        public SplittingEgress(IEgress inner)
        {
            _inner = inner;
        }

        public int Backlog { get { return _inner.Backlog; } }

        public void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError)
        {
            _inner.Bind(onData, onClosed, onError);
        }

        public void Send(byte[] data)
        {
            if (data == null || data.Length == 0) return;

            byte[] first = null;
            byte[] second = null;
            byte[] passthrough = null;

            lock (_gate)
            {
                if (_finished)
                {
                    passthrough = data;
                }
                else if (_secondPending)
                {
                    _after.Add(data);
                    return;
                }
                else
                {
                    _held.Add(data);
                    _heldBytes += data.Length;
                    byte[] joined = Join();
                    if (!TlsFrag.LooksLikeHandshake(joined, joined.Length))
                    {
                        _finished = true;
                        Delayed++;
                        passthrough = joined;
                        _held.Clear();
                        _heldBytes = 0;
                    }
                    else if (TlsFrag.TrySplit(joined, joined.Length, out first, out second))
                    {
                        _finished = true;
                        Splits++;
                        _held.Clear();
                        _heldBytes = 0;
                        _secondPending = true;
                        if (Trace != null) Trace("split " + joined.Length + "B -> " + first.Length + "+" + second.Length);
                    }
                    else if (_heldBytes >= MaxHold)
                    {
                        _finished = true;
                        Delayed++;
                        passthrough = joined;
                        _held.Clear();
                        _heldBytes = 0;
                        if (Trace != null) Trace("hold limit, raw flush " + joined.Length + "B");
                    }
                    else
                    {
                        return;
                    }
                }
            }

            if (passthrough != null)
            {
                _inner.Send(passthrough);
                return;
            }
            if (first == null) return;

            _inner.Send(first);
            ThreadPool.QueueUserWorkItem(delegate
            {
                if (GapMs > 0) Thread.Sleep(GapMs);
                _inner.Send(second);
                List<byte[]> pending = null;
                lock (_gate)
                {
                    _secondPending = false;
                    if (_after.Count > 0)
                    {
                        pending = new List<byte[]>(_after);
                        _after.Clear();
                    }
                }
                if (pending != null)
                {
                    foreach (byte[] part in pending) _inner.Send(part);
                }
            });
        }

        private byte[] Join()
        {
            if (_held.Count == 0) return new byte[0];
            if (_held.Count == 1) return _held[0];
            byte[] joined = new byte[_heldBytes];
            int offset = 0;
            foreach (byte[] part in _held)
            {
                Buffer.BlockCopy(part, 0, joined, offset, part.Length);
                offset += part.Length;
            }
            return joined;
        }

        public void ShutdownSend()
        {
            FlushHeld();
            _inner.ShutdownSend();
        }

        public void Close()
        {
            FlushHeld();
            _inner.Close();
        }

        private void FlushHeld()
        {
            byte[] pending = null;
            lock (_gate)
            {
                if (!_finished && !_secondPending && _heldBytes > 0)
                {
                    _finished = true;
                    pending = Join();
                    _held.Clear();
                    _heldBytes = 0;
                    Delayed++;
                }
            }
            if (pending != null && pending.Length > 0) _inner.Send(pending);
        }
    }
}
