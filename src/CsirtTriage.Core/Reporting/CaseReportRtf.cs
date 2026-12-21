using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using static CsirtTriage.Core.Reporting.RtfKit;

namespace CsirtTriage.Core.Reporting
{
    /// <summary>
    /// Case report as RTF (opens in Word, WordPad, LibreOffice). Same content
    /// and order as the HTML export, from <see cref="CaseReport.Compose"/>.
    /// Layout helpers are shared with QuickWins.rtf (<see cref="RtfKit"/>);
    /// likelihood is shown as coloured bold text.
    /// </summary>
    public static class CaseReportRtf
    {
        /// <param name="lateralPng">The lateral movement drawing (rendered by the app), or null for none.</param>
        public static string Render(CaseReportData data, CaseReportNotes notes, byte[]? lateralPng = null)
        {
            var c = CaseReport.Compose(data, notes);
            var sb = new StringBuilder();
            Begin(sb);

            // Header
            Para(sb, $@"\fs17\cf{Muted} " + E(string.Join(" · ", c.Meta)), after: 60);
            Para(sb, @"\fs36\b " + E(c.Title), after: 80);
            Para(sb,
                $@"{{\b\cf{(c.Severity is "Critical" ? Red : c.Severity is "High" ? Amber : Gray)} Severity: {E(c.Severity.ToLowerInvariant())}}}" +
                $@"\tab {{\b\cf{(c.Status is "Closed" ? Gray : Amber)} Status: {E(c.Status.ToLowerInvariant())}}}", after: 200);

            // Metrics, one shaded row
            var metrics = new (string Label, string Value)[]
            {
                ("Hosts with findings", $"{c.AffectedHosts} of {data.Hosts.Count}"),
                ("Key findings", c.Findings.Count.ToString()),
                ("Case IOCs seen", data.CaseIocsSearched ? data.CaseIocHits.Count.ToString() : "–"),
                ("First activity (UTC)", c.First.HasValue ? $"{c.First:yyyy-MM-dd HH:mm}" : "–"),
                ("Activity span", c.ActivitySpan),
            };
            Table(sb, Even(metrics.Length), new[]
            {
                metrics.Select(m => $@"\fs17\cf{Muted} {E(m.Label)}\line\fs26\b\cf{Text} {E(m.Value)}").ToArray()
            }, header: false, shading: Surface, borders: false);

            // Hosts and collections: what the report covers, before what it concludes
            H2(sb, "Hosts and collections");
            var hostRows = new List<string[]> { new[] { "Host", "Type", "IP", "Crit", "High", "Med", "Activity (UTC)", "Collection" } };
            foreach (var h in data.Hosts)
                hostRows.Add(new[]
                {
                    $@"\f1 {E(h.Host)}",
                    E(h.KindText),
                    $@"\f1 {E(h.IpText)}",
                    h.HasFile ? (h.Critical > 0 ? $@"\b\cf{Red} {h.Critical}" : h.Critical.ToString()) : "?",
                    h.HasFile ? h.High.ToString() : "?",
                    h.HasFile ? h.Medium.ToString() : "?",
                    E(h.ActivityText),
                    $@"\cf{Muted} {E(h.Collection)}",
                });
            Table(sb, new[] { 1100, 1250, 1300, 520, 520, 520, 2350, 2078 }, hostRows.ToArray(), header: true);

            // BLUF: a summary sentence, then the points as a list
            H2(sb, "Bottom line up front");
            foreach (var p in c.Bluf)
            {
                var bullet = CaseReport.IsBullet(p, out var item);
                sb.Append(bullet
                        ? $@"\pard\plain\f0\cf{Text}\li560\fi-240\sa80\sl300\slmult1\brdrl\brdrs\brdrw30\brsp120\brdrcf{Red}\fs22 \bullet\tab "
                        : $@"\pard\plain\f0\cf{Text}\li200\sa120\sl300\slmult1\brdrl\brdrs\brdrw30\brsp120\brdrcf{Red}\fs22 ")
                  .Append(E(bullet ? item : p)).Append(@"\par").AppendLine();
            }
            var scale = string.Join("   ", Enum.GetValues<Likelihood>().Reverse()
                .Select(l => $@"{{\b\cf{Fg(l)} {E(LikelihoodScale.Label(l))}}} {E(LikelihoodScale.Range(l))}"));
            Para(sb, $@"\fs16\cf{Muted} Probability scale:  " + scale, before: 60, after: 120);

            // Key findings
            H2(sb, $"Key findings ({c.Findings.Count})");
            if (c.Findings.Count == 0) Para(sb, $@"\cf{Muted} No findings were selected for this report.");
            int n = 0;
            foreach (var f in c.Findings)
            {
                n++;
                var (head, detail) = CaseReport.SplitTitle(f.Text);
                Para(sb, $@"\keepn\b\fs21 F{n} \u183? {E(head)}\b0   {{\b\cf{Fg(f.Likelihood)} {E(LikelihoodScale.Label(f.Likelihood))}}}", before: 200, after: 40);
                if (detail.Length > 0) Para(sb, $@"\keepn\f1\fs16\cf{Muted} {E(detail)}", after: 60);
                var ips = c.HostIps(f.Host);
                var rows = new List<string[]>
                {
                    new[] { "Host", $@"\f1 {E(f.Host)}\f0" + (ips.Length > 0 ? $@"{{\cf{Muted}  ({E(ips)})}}" : "") },
                    new[] { "Time", f.TimeUtc.HasValue ? E(f.TimeText) + " UTC" : $@"{{\cf{Muted} no timestamp}}" },
                    new[] { "Sources", $@"{E(f.SourceText)} {{\cf{Muted}  \u183? {E(f.Collection)}\\QuickWins.rtf}}" },
                    new[] { "Basis", E(f.Basis) },
                };
                if (f.IsAnalystAssessed)
                    rows.Add(new[] { "Assessment", $"Set by analyst (automatic: {E(LikelihoodScale.Label(f.AutoLikelihood).ToLowerInvariant())})" });
                if (!string.IsNullOrWhiteSpace(f.Note)) rows.Add(new[] { "Note", E(f.Note) });
                Table(sb, new[] { 1300, PageWidth - 1300 },
                    rows.Select(r => new[] { $@"\cf{Muted} {r[0]}", r[1] }).ToArray(), header: false, fontSize: 18);
            }

            // Timeline
            if (c.Timeline.Count > 0)
            {
                H2(sb, "Timeline (UTC)");
                var rows = new List<string[]> { new[] { "Time", "Host", "Event", "Source", "Likelihood" } };
                string? lastDay = null;
                var dayRows = new HashSet<int>();
                foreach (var f in c.Timeline)
                {
                    var day = f.TimeUtc!.Value.ToString("yyyy-MM-dd");
                    if (day != lastDay) { dayRows.Add(rows.Count); rows.Add(new[] { $@"\b {day}", "", "", "", "" }); lastDay = day; }
                    rows.Add(new[]
                    {
                        $@"\f1 {f.TimeUtc:HH:mm:ss}",
                        $@"\f1 {E(f.Host)}",
                        E(CaseReport.SplitTitle(f.Text).Title) + (f.LateralTo != null ? $@" {{\b\cf{Red} {E(f.LateralText)}}}" : ""),
                        $@"\cf{Muted} {E(f.SourceText)}",
                        $@"\b\cf{Fg(f.Likelihood)} {E(LikelihoodScale.Label(f.Likelihood))}",
                    });
                }
                Table(sb, new[] { 1000, 1100, 4838, 1200, 1500 }, rows.ToArray(), header: true, shadedRows: dayRows);
            }

            // Lateral movement
            if (lateralPng != null)
            {
                H2(sb, "Lateral movement between case hosts");
                // \picw/\pich: size in pixels; \picwgoal/\pichgoal: size on the page in twips (15 per 96-dpi pixel), shrunk to the page width
                double fit = Math.Min(1, PageWidth / (data.Graph.Width * 15));
                int pw = (int)(data.Graph.Width * 15 * fit), ph = (int)(data.Graph.Height * 15 * fit);
                sb.Append($@"{{\pard\sa160 {{\pict\pngblip\picw{(int)data.Graph.Width}\pich{(int)data.Graph.Height}\picwgoal{pw}\pichgoal{ph} ");
                var hex = Convert.ToHexString(lateralPng);
                for (int i = 0; i < hex.Length; i += 128) sb.Append('\n').Append(hex, i, Math.Min(128, hex.Length - i));
                sb.Append("}\\par}\n");
            }
            if (data.Lateral.Count > 0)
            {
                if (lateralPng == null) H2(sb, "Lateral movement between case hosts");
                var rows = new List<string[]> { new[] { "From", "To", "Type", "Evidence", "Source" } };
                foreach (var l in data.Lateral)
                {
                    var ips = c.HostIps(l.To);
                    rows.Add(new[]
                    {
                        $@"\f1 {E(l.From)}",
                        $@"\f1 {E(l.To)}\f0" + (ips.Length > 0 ? $@"{{\cf{Muted}  ({E(ips)})}}" : ""),
                        E(l.Kind),
                        E(l.Evidence == null ? "" : CaseReport.SplitTitle(l.Evidence.Text).Title) +
                            (l.Evidence?.TimeUtc is DateTime t ? $@" {{\cf{Muted} {t:yyyy-MM-dd HH:mm:ss}}}" : ""),
                        $@"\cf{Muted} {E(l.Evidence?.Source)}",
                    });
                }
                Table(sb, new[] { 1200, 1900, 1500, 4038, 1000 }, rows.ToArray(), header: true);
            }

            // Scripts by type, per host
            if (data.Scripts.Count > 0)
            {
                H2(sb, "Scripts by type");
                var rows = new List<string[]> { new[] { "Host", "Type", "Scripts", "Worst", "Scripts (worst first)" } };
                foreach (var r in data.Scripts)
                    rows.Add(new[] { $@"\f1 {E(r.Host)}", E(r.Type), r.Files.ToString(), E(r.Worst), $@"\f1 {E(CaseReport.ScriptExamples(r))}" });
                Table(sb, new[] { 1500, 2000, 700, 1100, 4338 }, rows.ToArray(), header: true);
            }


            // Indicators
            if (data.CaseIocHits.Count > 0 || data.SharedIocs.Count > 0)
            {
                H2(sb, "Indicators");
                if (data.CaseIocHits.Count > 0)
                {
                    Para(sb, $@"\b\cf{Muted} From the case IOC list", before: 80, after: 60);
                    var rows = new List<string[]> { new[] { "Kind", "Indicator", "Hosts", "First seen (UTC)", "Detail" } };
                    foreach (var i in data.CaseIocHits)
                        rows.Add(new[]
                        {
                            $@"\cf{Muted} {E(i.Kind)}", $@"\f1 {E(i.Value)}", $@"\f1 {E(string.Join(", ", i.Hosts))}",
                            i.FirstSeen.HasValue ? $"{i.FirstSeen:yyyy-MM-dd HH:mm:ss}" : "–",
                            E(i.Detail) + (i.Comment.Length > 0 ? $@" {{\cf{Muted} # {E(i.Comment)}}}" : ""),
                        });
                    Table(sb, new[] { 900, 2400, 2000, 1600, 2738 }, rows.ToArray(), header: true);
                }
                if (data.SharedIocs.Count > 0)
                {
                    Para(sb, $@"\b\cf{Muted} Seen on more than one host", before: 160, after: 60);
                    var rows = new List<string[]> { new[] { "Kind", "Indicator", "Hosts", "Detail" } };
                    foreach (var i in data.SharedIocs)
                        rows.Add(new[] { $@"\cf{Muted} {E(i.Kind)}", $@"\f1 {E(i.Value)}", $@"\f1 {E(string.Join(", ", i.Hosts))}", $@"\cf{Muted} {E(i.Detail)}" });
                    Table(sb, new[] { 900, 2800, 2300, 3638 }, rows.ToArray(), header: true);
                }
            }

            // Gaps
            if (c.Gaps.Count > 0)
            {
                H2(sb, "Intelligence gaps");
                foreach (var (g, detected) in c.Gaps)
                    sb.Append($@"\pard\plain\f0\fs20\cf{Text}\li300\fi-300\sa80{{\b\cf{Amber} ?}}\tab ").Append(E(g))
                      .Append(detected ? $@" {{\cf{Muted} (detected)}}" : "").Append(@"\par").AppendLine();
            }

            // Next steps
            if (c.Steps.Count > 0)
            {
                H2(sb, "Next steps");
                foreach (var (text, done) in c.Steps)
                    sb.Append($@"\pard\plain\f0\fs20\cf{Text}\li360\fi-360\sa80{(done ? $@"{{\cf{Blue} {E("☑")}}}" : E("☐"))}\tab ")
                      .Append(done ? $@"{{\cf{Muted} {E(text)}}}" : E(text)).Append(@"\par").AppendLine();
            }

            // Method
            sb.Append($@"\pard\plain\f0\sb480\sa60\brdrt\brdrs\brdrw10\brsp100\brdrcf{Border}\fs17\cf{Muted}{{\b\cf{Text} How likelihood is assessed.}} ")
              .Append(E(CaseReport.MethodNote)).Append(@"\par").AppendLine();
            Para(sb, $@"\fs17\cf{Muted} Generated by CsirtTriage.");

            End(sb);
            return sb.ToString();
        }

        private static int Fg(Likelihood l) => l switch
        {
            Likelihood.AlmostCertain => Red,
            Likelihood.HighlyLikely => Amber,
            Likelihood.Likely => Blue,
            _ => Gray,
        };
    }
}
