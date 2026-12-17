using System.Text;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Kape;

/// <summary>
/// Script files the collection holds in staging folders (Temp, ProgramData, Users\Public,
/// Downloads, Desktop, AppData, PerfLogs, the web root): .ps1/.psm1/.py/.bat/.cmd/.vbs/.js/.hta
/// and similar, plus web pages (.aspx/.php/.jsp) under inetpub. The content is checked against
/// the command-line rules after decoding (<see cref="ScriptDecoder"/>); nothing is executed.
/// KAPE only copies these when its target includes them, so this source is often empty.
/// </summary>
public sealed class ScriptFileAnalyser : IRawFileAnalyser
{
    public string Source => "SCRIPT";
    public string Module => "Script files in staging folders";
    public bool Enabled(AnalyserConfig c) => c.AnalyseScriptFiles;
    public bool Accepts(string fileName) => false;

    public const long MaxBytes = 2_000_000;

    private static readonly Regex ScriptExt = new(@"\.(ps1|psm1|psd1|py|pyw|sh|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex WebExt = new(@"\.(aspx?|ashx|asmx|php\d?|phtml|jspx?|cfm)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Staging = new(
        @"[\\/](?:Windows[\\/]Temp|AppData[\\/](?:Local|Roaming|LocalLow)|Users[\\/]Public|ProgramData|Downloads|Desktop|PerfLogs|\$Recycle\.Bin|Windows[\\/]Tasks|Temp|tmp)[\\/]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex WebRoot = new(@"[\\/](?:inetpub[\\/]wwwroot|wwwroot|htdocs|webapps|www)[\\/]", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    // Shipped with Windows, Office, Visual Studio, Python itself …: not interesting by being there
    private static readonly Regex Vendor = new(
        @"[\\/](?:Microsoft[\\/](?:Windows[\\/]Start Menu|Office|VisualStudio|Edge)|Programs[\\/]Python|Python\d+[\\/]Lib|site-packages|node_modules|WindowsPowerShell[\\/]Modules|PackageManagement|Package Cache|chocolatey[\\/]lib|Anaconda\d?|Miniconda\d?)[\\/]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex FromSystemFolder = new(@"(?:^|[\\/])(?<rest>(?:Users|ProgramData|Windows|inetpub|PerfLogs|\$Recycle\.Bin)[\\/].*)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex WebshellRx = new(
        @"\b(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*(?:base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))|" +
        @"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|Process\.Start\s*\(.*Request\s*[\[.]|cmd\.exe\s*/c.*Request\s*[\[.]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly FindingAggregator _agg = new();

    public bool AcceptsRaw(string path) =>
        (ScriptExt.IsMatch(path) && Staging.IsMatch(path) || WebExt.IsMatch(path) && WebRoot.IsMatch(path)) && !Vendor.IsMatch(path);

    public void Analyse(string path, AnalysisContext ctx)
    {
        var cov = ctx.CoverageFor(Source);
        var info = new FileInfo(path);
        if (!info.Exists || info.Length == 0 || info.Length > MaxBytes) return;
        cov.Files.Add(path);
        cov.Rows++;
        var written = info.LastWriteTimeUtc;
        cov.See(written);

        var text = ReadText(path);
        if (text == null) return;
        var shown = Display(path);
        var name = Path.GetFileName(path);
        bool web = WebExt.IsMatch(path);

        var hits = ctx.Rules.MatchCommandLine(text);
        if (web && WebshellRx.IsMatch(text))
            hits.Add(new DetectionRules.CmdHit("Webshell code (runs request input)", Severity.Critical));
        var dec = ScriptDecoder.Decode(text);
        var types = ScriptClassifier.Classify(text, dec);
        if (!web) types.Remove(ScriptClassifier.Webshell);
        if (types.Count == 0) types.Add(ScriptClassifier.Unclassified);
        var type = ScriptClassifier.Label(types);

        if (hits.Count > 0)
        {
            var sev = hits.Min(h => h.Severity);
            var labels = string.Join(", ", hits.Select(h => h.Label).Distinct());
            _agg.Add($"script|{shown}", sev, written, Source, type,
                $"{(web ? "Web page" : "Script")} {name} in {Folder(shown)}: {labels}",
                $"{shown}: {Excerpt(text, hits)}{ScriptDecoder.Suffix(text, 1200)}", shown);
        }
        else if (dec is { Strong: true })
            _agg.Add($"script|{shown}", Severity.Medium, written, Source, type,
                $"Script {name} in {Folder(shown)} holds encoded content ({dec.StepText})",
                $"{shown}{ScriptDecoder.Suffix(text, 1200)}", shown);
        else
            _agg.Add($"script|{shown}", Severity.Suspicious, written, Source, type,
                $"{(web ? "Web page" : "Script")} {name} in {Folder(shown)}", $"{shown}: {Flat(text, 300)}", shown);
    }

    public void Complete(AnalysisContext ctx) => ctx.AddRange(_agg.Flush());

    /// <summary>The file as text: UTF-8/UTF-16 with or without a byte order mark; null for binary content.</summary>
    internal static string? ReadText(string path)
    {
        byte[] b;
        try { b = File.ReadAllBytes(path); } catch (IOException) { return null; } catch (UnauthorizedAccessException) { return null; }
        string s;
        if (b.Length >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b.Length > 3 && b[1] == 0 && b[3] == 0)) s = Encoding.Unicode.GetString(b);
        else if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) s = Encoding.BigEndianUnicode.GetString(b);
        else s = Encoding.UTF8.GetString(b);
        s = s.TrimStart('﻿');
        int sample = Math.Min(s.Length, 4000);
        int bad = s.Take(sample).Count(c => c == '\0' || c == '�' || (char.IsControl(c) && c is not ('\r' or '\n' or '\t')));
        return bad > sample * 0.1 ? null : s;
    }

    private static string Display(string path)
    {
        var m = FromSystemFolder.Match(path);
        return m.Success ? m.Groups["rest"].Value : path;
    }

    private static string Folder(string shown) => Path.GetDirectoryName(shown) is { Length: > 0 } d ? d : shown;

    private static string Flat(string s, int max)
    {
        s = Regex.Replace(s, @"\s+", " ").Trim();
        return s.Length <= max ? s : s[..max] + "…";
    }

    /// <summary>The first lines that match a rule, so the analyst sees where in the file it is.</summary>
    private static string Excerpt(string text, List<DetectionRules.CmdHit> hits)
    {
        var lines = text.Split('\n').Select((l, i) => (No: i + 1, Line: l.Trim())).Where(x => x.Line.Length > 0).ToList();
        var picked = lines.Where(x => x.Line.Length < 2000 && ScriptDecoder.MightBeEncoded(x.Line) || x.Line.Length < 400 && Regex.IsMatch(x.Line,
                @"IEX|Invoke-|DownloadString|FromBase64|-enc|socket|exec|eval|system|curl|wget|http|bitsadmin|certutil|reg\s+add|schtasks|vssadmin|net\s+user|Add-MpPreference",
                RegexOptions.IgnoreCase))
            .Take(3).Select(x => $"#{x.No}: {Flat(x.Line, 300)}").ToList();
        return picked.Count > 0 ? string.Join(" | ", picked) : Flat(text, 300);
    }
}
