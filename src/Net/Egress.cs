using System;
using System.Collections.Generic;
using System.Net.Sockets;

namespace Cable.Net
{
    /// <summary>One egress byte stream: what the tunnel dials after a scoped connection is accepted.</summary>
    internal interface IEgress
    {
        int Backlog { get; }
        void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError);
        void Send(byte[] data);
        void ShutdownSend();
        void Close();
    }

    /// <summary>
    /// A connected socket driven with asynchronous I/O, so a thousand connections do not
    /// need a thousand threads. Writes are queued; Backlog is what the TCP side uses to
    /// shrink its advertised window.
    /// </summary>
    internal sealed class SocketEgress : IEgress
    {
        private readonly object _gate = new object();
        private readonly Socket _socket;
        private readonly Queue<byte[]> _queue = new Queue<byte[]>();
        private readonly byte[] _buffer = new byte[65536];
        private Action<byte[], int> _onData;
        private Action _onClosed;
        private Action<string> _onError;
        private bool _sending;
        private bool _receiving;
        private bool _closed;
        private int _backlog;

        public SocketEgress(Socket socket)
        {
            _socket = socket;
            try { _socket.NoDelay = true; } catch { }
        }

        public int Backlog { get { lock (_gate) { return _backlog; } } }

        public void Bind(Action<byte[], int> onData, Action onClosed, Action<string> onError)
        {
            _onData = onData;
            _onClosed = onClosed;
            _onError = onError;
            StartReceive();
            lock (_gate) { StartSendLocked(); }
        }

        private void StartReceive()
        {
            lock (_gate)
            {
                if (_closed || _receiving) return;
                _receiving = true;
            }
            try
            {
                _socket.BeginReceive(_buffer, 0, _buffer.Length, SocketFlags.None, OnReceive, null);
            }
            catch (Exception ex)
            {
                Fail(ex.Message);
            }
        }

        private void OnReceive(IAsyncResult result)
        {
            int read;
            try
            {
                read = _socket.EndReceive(result);
            }
            catch (Exception ex)
            {
                lock (_gate) { _receiving = false; }
                if (!_closed) Fail(ex.Message);
                return;
            }
            lock (_gate) { _receiving = false; }
            if (read <= 0)
            {
                Action closed = _onClosed;
                _closed = true;
                if (closed != null) closed();
                return;
            }
            Action<byte[], int> handler = _onData;
            if (handler != null) handler(_buffer, read);
            StartReceive();
        }

        public void Send(byte[] data)
        {
            if (data == null || data.Length == 0) return;
            lock (_gate)
            {
                if (_closed) return;
                _queue.Enqueue(data);
                _backlog += data.Length;
                StartSendLocked();
            }
        }

        private void StartSendLocked()
        {
            if (_sending || _closed || _queue.Count == 0) return;
            byte[] next = _queue.Peek();
            _sending = true;
            try
            {
                _socket.BeginSend(next, 0, next.Length, SocketFlags.None, OnSend, null);
            }
            catch (Exception ex)
            {
                _sending = false;
                Fail(ex.Message);
            }
        }

        private void OnSend(IAsyncResult result)
        {
            int sent;
            try
            {
                sent = _socket.EndSend(result);
            }
            catch (Exception ex)
            {
                lock (_gate) { _sending = false; }
                if (!_closed) Fail(ex.Message);
                return;
            }
            lock (_gate)
            {
                _sending = false;
                if (_queue.Count > 0)
                {
                    byte[] head = _queue.Peek();
                    if (sent >= head.Length) _queue.Dequeue();
                    else
                    {
                        byte[] rest = new byte[head.Length - sent];
                        Buffer.BlockCopy(head, sent, rest, 0, rest.Length);
                        _queue.Dequeue();
                        _queue.Enqueue(rest);
                    }
                    _backlog -= sent;
                }
                StartSendLocked();
            }
        }

        public void ShutdownSend()
        {
            lock (_gate) { _shutdownSend = true; }
            FlushShutdown();
        }

        private bool _shutdownSend;

        private void FlushShutdown()
        {
            lock (_gate)
            {
                if (!_shutdownSend || _closed || _sending || _queue.Count > 0) return;
                _shutdownSend = false;
            }
            try { _socket.Shutdown(SocketShutdown.Send); } catch { }
        }

        private void Fail(string error)
        {
            Action<string> handler = _onError;
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
            }
            Close();
            if (handler != null) handler(error);
        }

        public static Action<string> CloseTrace;

        public void Close()
        {
            if (CloseTrace != null)
            {
                string stack = Environment.StackTrace.Replace("\r", " ").Replace("\n", " | ");
                CloseTrace(stack.Length > 400 ? stack.Substring(0, 400) : stack);
            }
            Socket socket = _socket;
            lock (_gate) { if (_closed) { } _closed = true; _queue.Clear(); _backlog = 0; }
            try { socket.Close(); } catch { }
        }
    }
}


