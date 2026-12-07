using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core;

/// <summary>
/// Static decoding of obfuscated command lines and scripts, for display and for running the
/// detection rules on what a command really does. Nothing is ever executed: every step is a
/// text transformation of a literal that is in the command itself.
///
/// PowerShell: -EncodedCommand (base64 UTF-16LE), [Convert]::FromBase64String('…') with or
/// without gzip/deflate, [char]NN codes, [char[]](…) -join, 'a'+'b' joins, "{1}{0}" -f 'b','a',
/// backtick escapes (I`E`X). Python: b64decode('…'), zlib.decompress(…), codecs.decode(…,'rot13'),
/// bytes.fromhex / unhexlify. Shell: echo … | base64 -d, base64 -d &lt;&lt;&lt; ….
/// Decoded literals are put back into the text and the passes repeat, so layers unwrap.
/// </summary>
public static class ScriptDecoder
{
    public sealed record Result(string Text, IReadOnlyList<string> Steps)
    {
        public string StepText => string.Join(" → ", Steps.Distinct());
        /// <summary>A real decoding step (base64, compression, rot13, hex, [char] codes), not only joined strings.</summary>
        public bool Strong => Steps.Any(s => s is not ("string joins / backticks" or "-f format"));
    }

    private const int MaxInput = 200_000, MaxText = 400_000, MaxPasses = 6;
    private const RegexOptions O = RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(250);
    private const int BudgetMs = 1500;   // per Decode call, all passes together

    // Cheap test before decoding: an encoding or obfuscation idiom is in the text
    private static readonly Regex Hint = new(
        @"\s[-/]e(?:c|n\w*)?\s+['""]?[A-Za-z0-9+/]{16}|FromBase64String|b64decode|\bbase64\s+(?:-d|--decode|-D)\b|\[char\]\s*\(?\s*\d|\[char\[\]\]|" +
        @"zlib\.decompress|codecs\.decode|fromhex|unhexlify|['""]\s*\+\s*['""]|['""]\s*-f\s*['""]|\w`\w", O, Timeout);

    private static readonly Regex PsEnc = new(
        @"(?<pre>(?:^|\s)[-/]e(?:c|n\w*)?\s+['""]?)(?<b>[A-Za-z0-9+/]{16,}={0,2})", O, Timeout);
    private static readonly Regex FromB64 = new(
        @"FromBase64String\s*\(\s*(?:\(\s*)?(?<q>['""])(?<b>[A-Za-z0-9+/=\s]{12,}?)\k<q>", O, Timeout);
    private static readonly Regex PyB64 = new(
        @"(?:b64decode|decodebytes|decodestring|urlsafe_b64decode)\s*\(\s*b?(?<q>['""])(?<b>[A-Za-z0-9+/=_\-\s]{8,}?)\k<q>", O, Timeout);
    private static readonly Regex ShellB64 = new(
        @"(?:echo|printf)\s+(?:-n\s+|-e\s+)*(?<q>['""]?)(?<b>[A-Za-z0-9+/]{12,}={0,2})\k<q>\s*\|\s*base64\s+(?:-d|--decode|-D)|" +
        @"base64\s+(?:-d|--decode|-D)\s*<<<\s*(?<q2>['""]?)(?<b2>[A-Za-z0-9+/]{12,}={0,2})\k<q2>", O, Timeout);
    private static readonly Regex Rot13 = new(
        @"codecs\.decode\s*\(\s*(?<q>['""])(?<s>(?:\\.|(?!\k<q>)[^\\]){4,}?)\k<q>\s*,\s*['""]rot_?13['""]\s*\)", O, Timeout);
    private static readonly Regex Hex = new(
        @"(?:fromhex|unhexlify|a2b_hex)\s*\(\s*b?(?<q>['""])(?<h>(?:[0-9a-fA-F]{2}){4,})\k<q>\s*\)", O, Timeout);
    private static readonly Regex CharSeq = new(
        @"(?:\[char\]\s*(?:\(\s*(?:0x[0-9a-f]{1,2}|\d{1,3})\s*\)|(?:0x[0-9a-f]{1,2}|\d{1,3}))\s*\+?\s*){3,}", O, Timeout);
    private static readonly Regex CharOne = new(@"\[char\]\s*\(?\s*(?<n>0x[0-9a-f]{1,2}|\d{1,3})", O, Timeout);
    private static readonly Regex CharArray = new(
        @"(?:\[char\[\]\]\s*\(?\s*\(?\s*(?<n>(?:\d{1,3}\s*,\s*)+\d{1,3})\s*\)?\s*\)?\s*-join\s*(?:['""]{2}|\(\s*['""]{2}\s*\)))|" +
        @"(?:-join\s*\(?\s*\[char\[\]\]\s*\(\s*(?<n2>(?:\d{1,3}\s*,\s*)+\d{1,3})\s*\)\s*\)?)", O, Timeout);
    private static readonly Regex Concat = new(@"(?<q>['""])(?<a>[^'""\r\n]*)\k<q>\s*\+\s*(?<q2>['""])(?<b>[^'""\r\n]*)\k<q2>", O, Timeout);
    private static readonly Regex Format = new(
        @"(?<q>['""])(?<f>(?=[^'""\r\n]*\{\d+\})(?:\{\d+\}|[^'""{}\r\n])+)\k<q>\s*-f\s*(?<args>(?:['""][^'""\r\n]*['""]\s*,\s*)*['""][^'""\r\n]*['""])", O, Timeout);
    private static readonly Regex FormatArg = new(@"['""](?<v>[^'""\r\n]*)['""]", O, Timeout);
    private static readonly Regex Backtick = new(@"(?<=\w)`(?=\w)", O, Timeout);
    // & ('schtasks') /create, & 'iex' …: the call operator on a literal is just the command
    private static readonly Regex CallLiteral = new(@"(?<=^|[\s;|({])&\s*(?:\(\s*)?'(?<c>[\w.\\:/-]+)'(?:\s*\))?", O, Timeout);

    /// <summary>True when the text has an encoding or obfuscation idiom worth decoding.</summary>
    public static bool MightBeEncoded(string? text) =>
        !string.IsNullOrEmpty(text) && text.Length <= MaxInput && SafeIsMatch(Hint, text);

    [ThreadStatic] private static string? _lastIn;
    [ThreadStatic] private static Result? _lastOut;

    /// <summary>The decoded text and the steps taken, or null when nothing was decoded.</summary>
    public static Result? Decode(string? text)
    {
        if (!MightBeEncoded(text)) return null;
        if (ReferenceEquals(text, _lastIn) || text == _lastIn) return _lastOut;
        var r = DecodeCore(text!);
        _lastIn = text; _lastOut = r;
        return r;
    }

    private static Result? DecodeCore(string text)
    {
        var steps = new List<string>();
        var cur = text;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        for (int pass = 0; pass < MaxPasses && cur.Length <= MaxText && clock.ElapsedMilliseconds < BudgetMs; pass++)
        {
            var before = cur;
            try
            {
                cur = PsEnc.Replace(cur, m => Bytes(m.Groups["b"].Value, b64: true, steps, "base64 UTF-16LE (-EncodedCommand)", preferUtf16: true) is { } s
                    ? m.Groups["pre"].Value + s : m.Value);
                cur = FromB64.Replace(cur, m => Bytes(m.Groups["b"].Value, b64: true, steps, "FromBase64String", preferUtf16: false) is { } s
                    ? Quote(s) : m.Value);
                cur = PyB64.Replace(cur, m => Bytes(m.Groups["b"].Value, b64: true, steps, "base64 (Python)", preferUtf16: false) is { } s
                    ? Quote(s) : m.Value);
                cur = ShellB64.Replace(cur, m =>
                {
                    var b = m.Groups["b"].Success ? m.Groups["b"].Value : m.Groups["b2"].Value;
                    return Bytes(b, b64: true, steps, "base64 -d", preferUtf16: false) is { } s ? s : m.Value;
                });
                cur = Rot13.Replace(cur, m => { steps.Add("rot13"); return Quote(Rot(m.Groups["s"].Value.Replace("\\\"", "\"").Replace("\\'", "'"))); });
                cur = Hex.Replace(cur, m => Bytes(m.Groups["h"].Value, b64: false, steps, "hex", preferUtf16: false) is { } s ? Quote(s) : m.Value);
                cur = CharArray.Replace(cur, m =>
                {
                    var nums = (m.Groups["n"].Success ? m.Groups["n"].Value : m.Groups["n2"].Value).Split(',');
                    steps.Add("[char] codes");
                    return Quote(new string(nums.Select(n => (char)int.Parse(n.Trim())).ToArray()));
                });
                cur = CharSeq.Replace(cur, m =>
                {
                    var chars = CharOne.Matches(m.Value).Select(c => c.Groups["n"].Value)
                        .Select(n => (char)(n.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToInt32(n, 16) : int.Parse(n))).ToArray();
                    steps.Add("[char] codes");
                    return Quote(new string(chars));
                });
                cur = Format.Replace(cur, m =>
                {
                    var args = FormatArg.Matches(m.Groups["args"].Value).Select(a => a.Groups["v"].Value).ToArray();
                    var f = Regex.Replace(m.Groups["f"].Value, @"\{(\d+)\}", x => int.TryParse(x.Groups[1].Value, out var i) && i < args.Length ? args[i] : x.Value);
                    steps.Add("-f format");
                    return Quote(f);
                });
                string joined;
                while (clock.ElapsedMilliseconds < BudgetMs && (joined = Concat.Replace(cur, m => Quote(m.Groups["a"].Value + m.Groups["b"].Value))) != cur) cur = joined;
                cur = Backtick.Replace(cur, "");
                cur = CallLiteral.Replace(cur, m => m.Groups["c"].Value);
            }
            catch (RegexMatchTimeoutException) { break; }
            if (cur == before) break;
        }
        if (cur == text) return null;
        if (steps.Count == 0) steps.Add("string joins / backticks");
        return new Result(cur.Trim(), steps);
    }

    /// <summary>"  → decoded (steps): text" for a finding's detail, or "".</summary>
    public static string Suffix(string? text, int max = 1500)
    {
        var r = Decode(text);
        if (r == null) return "";
        var t = Regex.Replace(r.Text, @"\s+", " ");
        return $"  → decoded ({r.StepText}): {(t.Length > max ? t[..(max - 1)] + "…" : t)}";
    }

    // ── Helpers ──────────────────────────────────────────────────────
    private static string Quote(string s) => "'" + s.Replace("'", "''") + "'";

    private static string Rot(string s) => new(s.Select(c =>
        c is >= 'a' and <= 'z' ? (char)('a' + (c - 'a' + 13) % 26) :
        c is >= 'A' and <= 'Z' ? (char)('A' + (c - 'A' + 13) % 26) : c).ToArray());

    /// <summary>Base64 or hex literal → readable text (after gzip / zlib / deflate when the bytes are compressed), or null.</summary>
    private static string? Bytes(string literal, bool b64, List<string> steps, string step, bool preferUtf16)
    {
        byte[] bytes;
        try
        {
            if (b64)
            {
                var s = Regex.Replace(literal, @"\s+", "").Replace('-', '+').Replace('_', '/');
                s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
                bytes = Convert.FromBase64String(s);
            }
            else bytes = Convert.FromHexString(literal);
        }
        catch (FormatException) { return null; }
        if (bytes.Length < 4) return null;

        var extra = new List<string>();
        var unpacked = Decompress(bytes, extra);
        if (unpacked != null) bytes = unpacked;
        var text = ToText(bytes, preferUtf16);
        if (text == null) return null;
        steps.Add(step);
        steps.AddRange(extra);
        return text;
    }

    private static byte[]? Decompress(byte[] b, List<string> steps)
    {
        try
        {
            if (b.Length > 2 && b[0] == 0x1F && b[1] == 0x8B)
            { var r = Read(new GZipStream(new MemoryStream(b), CompressionMode.Decompress)); steps.Add("gzip"); return r; }
            if (b.Length > 2 && b[0] == 0x78 && (b[1] is 0x01 or 0x5E or 0x9C or 0xDA))
            { var r = Read(new ZLibStream(new MemoryStream(b), CompressionMode.Decompress)); steps.Add("zlib"); return r; }
            if (ToText(b, false) == null)
            {
                // Raw deflate (IO.Compression.DeflateStream) has no header: try it on unreadable bytes
                var r = Read(new DeflateStream(new MemoryStream(b), CompressionMode.Decompress));
                if (r.Length > 0 && ToText(r, false) != null) { steps.Add("deflate"); return r; }
            }
        }
        catch (InvalidDataException) { }
        catch (IOException) { }
        return null;
    }

    private static byte[] Read(Stream s)
    {
        using (s)
        {
            var ms = new MemoryStream();
            var buf = new byte[81920];
            int n;
            while ((n = s.Read(buf, 0, buf.Length)) > 0)
            {
                ms.Write(buf, 0, n);
                if (ms.Length > MaxText) break;
            }
            return ms.ToArray();
        }
    }

    /// <summary>The bytes as text when it is readable (UTF-16LE or UTF-8), else null.</summary>
    private static string? ToText(byte[] b, bool preferUtf16)
    {
        bool looksUtf16 = b.Length >= 4 && b.Length % 2 == 0 && Enumerable.Range(0, Math.Min(b.Length / 2, 64)).Count(i => b[i * 2 + 1] == 0) >= Math.Min(b.Length / 2, 64) * 0.7;
        foreach (var enc in (looksUtf16 || preferUtf16) ? new Encoding[] { Encoding.Unicode, Encoding.UTF8 } : new Encoding[] { Encoding.UTF8, Encoding.Unicode })
        {
            if (enc == Encoding.Unicode && !looksUtf16) continue;   // UTF-8 read as UTF-16 looks like CJK text
            string s;
            try { s = enc.GetString(b); } catch (ArgumentException) { continue; }
            s = s.TrimStart('﻿');
            if (s.Length == 0) continue;
            int ok = s.Count(c => c is '\t' or '\n' or '\r' || (c >= ' ' && c != '�' && !char.IsControl(c)));
            if (ok >= s.Length * 0.9) return s;
        }
        return null;
    }

    private static bool SafeIsMatch(Regex rx, string s)
    {
        try { return rx.IsMatch(s); } catch (RegexMatchTimeoutException) { return false; }
    }
}
