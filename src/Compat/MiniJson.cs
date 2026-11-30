using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Cable.Compat
{
    /// <summary>A tiny JSON reader: the compat layer only needs objects, arrays and scalars.</summary>
    internal sealed class MiniJson
    {
        private readonly string _text;
        private int _index;

        private MiniJson(string text) { _text = text; }

        public static object Parse(string text)
        {
            var parser = new MiniJson(text ?? "");
            object value = parser.Value();
            parser.Skip();
            return value;
        }

        public static Dictionary<string, object> ParseObject(string text)
        {
            return Parse(text) as Dictionary<string, object>;
        }

        private void Skip()
        {
            while (_index < _text.Length && (char.IsWhiteSpace(_text[_index]) || _text[_index] == '\uFEFF')) _index++;
        }

        private object Value()
        {
            Skip();
            if (_index >= _text.Length) return null;
            char c = _text[_index];
            if (c == '{') return Object();
            if (c == '[') return Array();
            if (c == '"') return String();
            if (c == 't') { _index += 4; return true; }
            if (c == 'f') { _index += 5; return false; }
            if (c == 'n') { _index += 4; return null; }
            return Number();
        }

        private Dictionary<string, object> Object()
        {
            var result = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            _index++;                       // {
            while (true)
            {
                Skip();
                if (_index >= _text.Length) return result;
                if (_text[_index] == '}') { _index++; return result; }
                if (_text[_index] == ',') { _index++; continue; }
                string key = String();
                Skip();
                if (_index < _text.Length && _text[_index] == ':') _index++;
                result[key] = Value();
            }
        }

        private List<object> Array()
        {
            var result = new List<object>();
            _index++;                       // [
            while (true)
            {
                Skip();
                if (_index >= _text.Length) return result;
                if (_text[_index] == ']') { _index++; return result; }
                if (_text[_index] == ',') { _index++; continue; }
                result.Add(Value());
            }
        }

        private string String()
        {
            var builder = new StringBuilder();
            _index++;                       // "
            while (_index < _text.Length)
            {
                char c = _text[_index++];
                if (c == '"') break;
                if (c != '\\') { builder.Append(c); continue; }
                if (_index >= _text.Length) break;
                char escape = _text[_index++];
                switch (escape)
                {
                    case 'n': builder.Append('\n'); break;
                    case 'r': builder.Append('\r'); break;
                    case 't': builder.Append('\t'); break;
                    case 'b': builder.Append('\b'); break;
                    case 'f': builder.Append('\f'); break;
                    case 'u':
                        if (_index + 4 <= _text.Length)
                        {
                            int code;
                            if (int.TryParse(_text.Substring(_index, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                                builder.Append((char)code);
                            _index += 4;
                        }
                        break;
                    default: builder.Append(escape); break;
                }
            }
            return builder.ToString();
        }

        private object Number()
        {
            int start = _index;
            while (_index < _text.Length && (char.IsDigit(_text[_index]) || _text[_index] == '-' ||
                   _text[_index] == '+' || _text[_index] == '.' || _text[_index] == 'e' || _text[_index] == 'E')) _index++;
            string token = _text.Substring(start, _index - start);
            long integer;
            if (long.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out integer)) return integer;
            double real;
            if (double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out real)) return real;
            return null;
        }

        // ------------------------------------------------------------ helpers ----
        public static Dictionary<string, object> ObjectAt(Dictionary<string, object> source, string key)
        {
            if (source == null) return null;
            object value;
            return source.TryGetValue(key, out value) ? value as Dictionary<string, object> : null;
        }

        public static List<object> ArrayAt(Dictionary<string, object> source, string key)
        {
            if (source == null) return null;
            object value;
            return source.TryGetValue(key, out value) ? value as List<object> : null;
        }

        public static string StringAt(Dictionary<string, object> source, string key, string fallback)
        {
            if (source == null) return fallback;
            object value;
            if (!source.TryGetValue(key, out value) || value == null) return fallback;
            return value as string ?? Convert.ToString(value, CultureInfo.InvariantCulture);
        }

        public static long LongAt(Dictionary<string, object> source, string key, long fallback)
        {
            if (source == null) return fallback;
            object value;
            if (!source.TryGetValue(key, out value) || value == null) return fallback;
            if (value is long) return (long)value;
            long parsed;
            return long.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out parsed) ? parsed : fallback;
        }

        public static List<string> StringsAt(Dictionary<string, object> source, string key)
        {
            var result = new List<string>();
            List<object> array = ArrayAt(source, key);
            if (array == null) return result;
            foreach (object item in array)
            {
                string text = item as string;
                if (!string.IsNullOrEmpty(text)) result.Add(text);
            }
            return result;
        }
    }
}
