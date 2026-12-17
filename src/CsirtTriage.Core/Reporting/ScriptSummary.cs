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

    private const int MaxExamples = 4;

    // KAPE: "Script update.ps1 in ProgramData\Updater: …", "Web page help.aspx in …"; UAC: "Script /tmp/run.py [type: …]"
    private static readonly Regex NameRx = new(@"^(?:Script|Web page) (?<n>\S+)", RegexOptions.Compiled);

    public static bool IsScript(CaseSummary.CaseFinding f) =>
        f.Category.Length > 0 && ScriptClassifier.Parse(f.Category).Count > 0
        && (f.Source.Equals("SCRIPT", StringComparison.OrdinalIgnoreCase) || NameRx.IsMatch(f.Text) || NameRx.IsMatch(f.Detail));

    public static List<Row> Build(IEnumerable<CaseSummary.HostData> hosts)
    {
        var rows = new List<Row>();
        foreach (var h in hosts)
        {
            var scripts = h.Findings.Where(IsScript)
                .Select(f => (Name: FileName(f), f.Rank, f.Severity, Types: ScriptClassifier.Parse(f.Category)))
                .GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => (Name: g.Key, Best: g.OrderBy(s => s.Rank).First(), Types: g.SelectMany(s => s.Types).Distinct(StringComparer.OrdinalIgnoreCase).ToList()))
                .ToList();
            foreach (var t in scripts.SelectMany(s => s.Types.Select(type => (Type: type, s.Name, s.Best)))
                                     .GroupBy(x => x.Type, StringComparer.OrdinalIgnoreCase)
                                     .OrderBy(g => ScriptClassifier.Rank(g.Key)))
            {
                var worst = t.OrderBy(x => x.Best.Rank).First().Best.Severity;
                rows.Add(new Row(h.Hostname, h.Kind, t.Key, t.Count(), worst,
                    t.OrderBy(x => x.Best.Rank).Select(x => x.Name).Take(MaxExamples).ToList()));
            }
        }
        return rows;
    }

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
