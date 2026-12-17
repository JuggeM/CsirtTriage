using System.Text;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Reporting;

/// <summary>
/// Per host: the script files found, grouped by what they are for (<see cref="ScriptClassifier"/>).
/// Built from the SCRIPT findings (KAPE) and the "Script …" live-response findings (UAC),
/// whose Category holds the type. A script with two types counts under both.
/// </summary>
public static class ScriptSummary
{
    public sealed record Row(string Host, string Kind, string Type, int Files, string Worst, IReadOnlyList<string> Examples)
    {
        /// <summary>"update.ps1, cleanup.bat (+2 more)".</summary>
        public string ExamplesText => string.Join(", ", Examples) + (Files > Examples.Count ? $" (+{Files - Examples.Count} more)" : "");
    }

    /// <summary>One script file: its path, types (most serious first) and the worst finding about it.</summary>
    public sealed record File(string Host, string Kind, string Collection, IReadOnlyList<string> HostIps, string Path,
                              IReadOnlyList<string> Types, string Severity, int Rank, DateTime? TimeUtc, string Source, string Text)
    {
        public string TypeText => ScriptClassifier.Label(Types);
    }

    private const int MaxExamples = 4;
    // UAC: "(modified 2026-11-01 09:20:00 UTC)"
    private static readonly Regex ModifiedRx = new(@"\(modified (?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC\)", RegexOptions.Compiled);

    // KAPE: "Script update.ps1 in ProgramData\Updater: …", "Web page help.aspx in …"; UAC: "Script /tmp/run.py [type: …]"
    private static readonly Regex NameRx = new(@"^(?:Script|Web page) (?<n>\S+)", RegexOptions.Compiled);

    public static bool IsScript(CaseSummary.CaseFinding f) =>
        f.Category.Length > 0 && ScriptClassifier.Parse(f.Category).Count > 0
        && (f.Source.Equals("SCRIPT", StringComparison.OrdinalIgnoreCase) || NameRx.IsMatch(f.Text) || NameRx.IsMatch(f.Detail));

    /// <summary>Every script file found, one entry per host and path, worst first.</summary>
    public static List<File> Files(IEnumerable<CaseSummary.HostData> hosts)
    {
        var files = new List<File>();
        foreach (var h in hosts)
            foreach (var g in h.Findings.Where(IsScript).GroupBy(FileName, StringComparer.OrdinalIgnoreCase))
            {
                var best = g.OrderBy(f => f.Rank).ThenBy(f => f.TimeUtc ?? DateTime.MaxValue).First();
                var types = g.SelectMany(f => ScriptClassifier.Parse(f.Category)).Distinct(StringComparer.OrdinalIgnoreCase)
                             .OrderBy(ScriptClassifier.Rank).ToList();
                if (types.Count > 1) types.Remove(ScriptClassifier.Unclassified);
                var time = best.TimeUtc ?? (ModifiedRx.Match(best.Text + " " + best.Detail) is { Success: true } m
                    ? CaseSummary.ParseTime(m.Groups["t"].Value) : null);
                files.Add(new File(h.Hostname, h.Kind, h.Collection, h.Ips, g.Key, types, best.Severity, best.Rank, time, best.Source, best.Text));
            }
        return files.OrderBy(f => f.Rank).ThenBy(f => f.Host, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<Row> Build(IEnumerable<CaseSummary.HostData> hosts) => Build(Files(hosts));

    /// <summary>Per host and type: number of files, worst severity, the files (worst first).</summary>
    public static List<Row> Build(IReadOnlyList<File> files)
    {
        var rows = new List<Row>();
        foreach (var h in files.GroupBy(f => f.Host, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
            foreach (var t in h.SelectMany(f => f.Types.Select(type => (Type: type, File: f)))
                               .GroupBy(x => x.Type, StringComparer.OrdinalIgnoreCase)
                               .OrderBy(g => ScriptClassifier.Rank(g.Key)))
            {
                var ordered = t.OrderBy(x => x.File.Rank).ToList();
                rows.Add(new Row(h.Key, ordered[0].File.Kind, t.Key, ordered.Count, ordered[0].File.Severity,
                    ordered.Select(x => x.File.Path).Take(MaxExamples).ToList()));
            }
        return rows;
    }

    /// <summary>The script type of a finding ("" when it is not about a script file).</summary>
    public static string TypeOf(CaseSummary.CaseFinding f) => IsScript(f) ? ScriptClassifier.Label(ScriptClassifier.Parse(f.Category)) : "";

    /// <summary>The file path from the finding (Artifact for KAPE, the text for UAC).</summary>
    private static string FileName(CaseSummary.CaseFinding f)
    {
        if (f.Source.Equals("SCRIPT", StringComparison.OrdinalIgnoreCase) && f.Artifact.Length > 0) return f.Artifact;
        foreach (var s in new[] { f.Detail, f.Text })
            if (NameRx.Match(s) is { Success: true } m) return m.Groups["n"].Value.TrimEnd(':');
        return f.Artifact.Length > 0 ? f.Artifact : f.Text;
    }

    /// <summary>"SCRIPTS BY TYPE" for CaseSummary.txt; empty when no scripts were found.</summary>
    public static string Text(IReadOnlyList<Row> rows)
    {
        if (rows.Count == 0) return "";
        var sb = new StringBuilder();
        sb.AppendLine("########## SCRIPTS BY TYPE (per host, what each script found is for) ##########");
        foreach (var g in rows.GroupBy(r => r.Host, StringComparer.OrdinalIgnoreCase))
        {
            sb.AppendLine($"  {g.Key} ({g.First().Kind})");
            foreach (var r in g)
                sb.AppendLine($"    {r.Type,-26} {r.Files,3} file(s)  {r.Worst,-10} {r.ExamplesText}");
        }
        sb.AppendLine();
        return sb.ToString();
    }
}
