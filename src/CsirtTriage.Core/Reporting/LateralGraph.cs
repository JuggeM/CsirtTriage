using System.Globalization;
using System.Text;

namespace CsirtTriage.Core.Reporting;

/// <summary>
/// A drawing of lateral movement: case hosts (and the external sources that logged on to
/// several of them) as boxes, links as arrows coloured by how the host was reached
/// (<see cref="LinkKinds"/>). Laid out left to right: external sources first, then each host
/// one column after the host it was reached from. The layout is computed here once and drawn
/// by <see cref="ToSvg"/> (HTML report, LateralMovement.svg) and by the WPF app (panel, Word
/// and RTF exports), so every copy looks the same.
/// </summary>
public sealed class LateralGraph
{
    public readonly record struct Pt(double X, double Y);

    /// <param name="Kind">KAPE, UAC, M365 or External.</param>
    public sealed record Node(string Id, string Label, string Sub, string Kind, double X, double Y, double W, double H);

    /// <param name="Path">Cubic Bézier path: the start point, then control 1, control 2 and end point per segment.</param>
    public sealed record Edge(string From, string To, string LinkKind, int Count, DateTime? First, string Tooltip,
                              Pt[] Path, Pt[] Arrow, Pt LabelAt, string Label);

    /// <summary>Width of an edge label box (10.5 px text, as drawn).</summary>
    public static double LabelWidth(string label) => label.Length * 6.1 + 8;

    /// <summary>An external source that logged on to a case host.</summary>
    public sealed record EntryLink(string Ip, string To, string Kind, DateTime? First, int Count, string User);

    public List<Node> Nodes { get; } = new();
    public List<Edge> Edges { get; } = new();
    public double Width { get; private set; }
    public double Height { get; private set; }
    /// <summary>Top of the legend row.</summary>
    public double LegendY { get; private set; }
    public List<string> KindsUsed { get; } = new();
    public List<string> NodeKindsUsed { get; } = new();
    /// <summary>Case hosts with no link, left out of the drawing.</summary>
    public int HostsWithoutLinks { get; private set; }
    public bool IsEmpty => Edges.Count == 0;

    private const double NodeW = 168, NodeH = 46, ColW = 280, RowH = 84, Margin = 24, TopRoom = 64, LegendH = 64;

    /// <summary>Node box colours: (fill, stroke) by host kind.</summary>
    public static (string Fill, string Stroke) NodeStyle(string kind) => kind switch
    {
        "UAC" => ("#FDF1E3", "#E69F00"),
        "M365" => ("#F5EAF2", "#CC79A7"),
        "External" => ("#FDECE6", "#D55E00"),
        _ => ("#E8F1FB", "#0072B2"),
    };

    public static string NodeKindLabel(string kind) => kind switch
    {
        "UAC" => "Linux (UAC)", "M365" => "Microsoft 365", "External" => "Source outside the case", _ => "Windows (KAPE)",
    };

    /// <summary>
    /// Source IPs outside the case (no collected host owns them) that logged on to case hosts:
    /// those seen on two or more hosts or on the case IOC list, the most widespread first.
    /// </summary>
    public static List<EntryLink> FindEntries(IEnumerable<CaseSummary.HostData> hosts, ISet<string> caseIocs, int max = 4)
    {
        var list = hosts.ToList();
        var owned = CaseSummary.IpOwners(list);
        var rows = list.SelectMany(h => h.Logons.Select(l => (Host: h.Hostname, User: l[1], Type: l[2], Ip: l[4], Via: l[5],
                                                             Count: int.TryParse(l[6], out var n) ? n : 1, First: CaseSummary.ParseTime(l[7]))))
            .Where(r => r.Ip.Length > 0 && !owned.ContainsKey(r.Ip) && AnalysisContext.IsHostIpCandidate(r.Ip))
            .ToList();
        var keep = rows.GroupBy(r => r.Ip, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Ip: g.Key, Hosts: g.Select(r => r.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count(), Earliest: g.Min(r => r.First)))
            .Where(g => g.Hosts >= 2 || caseIocs.Contains(g.Ip))
            .OrderByDescending(g => g.Hosts).ThenBy(g => g.Earliest ?? DateTime.MaxValue)
            .Take(max).Select(g => g.Ip).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return rows.Where(r => keep.Contains(r.Ip))
            .GroupBy(r => (r.Ip, r.Host, Kind: LinkKinds.FromLogon(r.Type, r.Via)))
            .Select(g => new EntryLink(g.Key.Ip, g.Key.Host, g.Key.Kind, g.Min(r => r.First), g.Sum(r => r.Count),
                string.Join(", ", g.Select(r => r.User).Where(u => u.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(3))))
            .ToList();
    }

    public static LateralGraph Build(IEnumerable<(string Host, string Kind, string Ips)> hosts,
                                     IEnumerable<CaseSummary.LateralLink> lateral, IEnumerable<EntryLink> entries)
    {
        var g = new LateralGraph();
        var hostList = hosts.ToList();
        var hostKind = hostList.GroupBy(h => h.Host, StringComparer.OrdinalIgnoreCase).ToDictionary(x => x.Key, x => x.First(), StringComparer.OrdinalIgnoreCase);

        // Edges merged by (from, to, kind)
        var raw = lateral.Select(l => (From: l.From, To: l.To, Kind: l.Kind, First: l.TimeUtc, Count: 1, User: l.User, Text: l.Evidence.Text))
            .Concat(entries.Select(e => (From: e.Ip, To: e.To, Kind: e.Kind, First: e.First, Count: e.Count, User: e.User, Text: $"{e.Count} logon(s)")))
            .Where(e => !e.From.Equals(e.To, StringComparison.OrdinalIgnoreCase))
            .GroupBy(e => (From: e.From.ToUpperInvariant(), To: e.To.ToUpperInvariant(), e.Kind))
            .Select(x => (From: x.First().From, To: x.First().To, x.Key.Kind, First: x.Min(e => e.First), Count: x.Sum(e => e.Count),
                          Users: string.Join(", ", x.Select(e => e.User).Where(u => u.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(3)),
                          Text: x.OrderBy(e => e.First ?? DateTime.MaxValue).First().Text))
            .OrderBy(e => e.First ?? DateTime.MaxValue)
            .ToList();
        if (raw.Count == 0) { g.HostsWithoutLinks = hostList.Count; return g; }

        var ids = raw.SelectMany(e => new[] { e.From, e.To }).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        bool IsExternal(string id) => !hostKind.ContainsKey(id);
        g.HostsWithoutLinks = hostList.Count(h => !ids.Contains(h.Host, StringComparer.OrdinalIgnoreCase));

        // Layers: external sources in column 0; a host one column after the hosts it was reached
        // from (longest path). Edges are added oldest first and an edge that would close a cycle is
        // left out of the layering (it is still drawn), so A → B → A keeps B to the right of A.
        var succ = ids.ToDictionary(i => i, _ => new List<string>(), StringComparer.OrdinalIgnoreCase);
        bool Reaches(string a, string b)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var stack = new Stack<string>(); stack.Push(a);
            while (stack.Count > 0)
            {
                var n = stack.Pop();
                if (n.Equals(b, StringComparison.OrdinalIgnoreCase)) return true;
                if (seen.Add(n)) foreach (var s in succ[n]) stack.Push(s);
            }
            return false;
        }
        foreach (var e in raw)
            if (!succ[e.From].Contains(e.To, StringComparer.OrdinalIgnoreCase) && !Reaches(e.To, e.From)) succ[e.From].Add(e.To);

        bool anyExternal = ids.Any(IsExternal);
        var layer = ids.ToDictionary(i => i, i => IsExternal(i) ? 0 : anyExternal ? 1 : 0, StringComparer.OrdinalIgnoreCase);
        for (int pass = 0; pass < ids.Count; pass++)
        {
            bool changed = false;
            foreach (var (from, tos) in succ)
                foreach (var to in tos)
                    if (layer[to] < layer[from] + 1) { layer[to] = layer[from] + 1; changed = true; }
            if (!changed) break;
        }

        // A link that skips columns gets a waypoint in each column it crosses, so it runs between
        // the boxes instead of through them. Links between the same two hosts share waypoints.
        var firstSeen = ids.ToDictionary(i => i, i => raw.Where(e => e.From.Equals(i, StringComparison.OrdinalIgnoreCase) || e.To.Equals(i, StringComparison.OrdinalIgnoreCase))
                                                        .Min(e => e.First) ?? DateTime.MaxValue, StringComparer.OrdinalIgnoreCase);
        var slotLayer = new Dictionary<string, int>(layer, StringComparer.OrdinalIgnoreCase);
        var chain = new Dictionary<(string, string), List<string>>();          // (FROM, TO) → waypoint ids
        var steps = new List<(string From, string To)>();                     // one-column steps, for ordering
        foreach (var e in raw.Where(e => layer[e.To] > layer[e.From]))
        {
            var key = (e.From.ToUpperInvariant(), e.To.ToUpperInvariant());
            if (chain.ContainsKey(key)) continue;
            var ways = new List<string>();
            for (int l = layer[e.From] + 1; l < layer[e.To]; l++)
            {
                var id = $"~{chain.Count}.{l}";
                ways.Add(id); slotLayer[id] = l; firstSeen[id] = e.First ?? DateTime.MaxValue;
            }
            chain[key] = ways;
            var path = new List<string> { e.From }; path.AddRange(ways); path.Add(e.To);
            for (int i = 1; i < path.Count; i++) steps.Add((path[i - 1], path[i]));
        }

        // Order within a column: oldest activity first, then two sweeps placing each slot next to
        // the average row of the slots it comes from
        var columns = slotLayer.Keys.GroupBy(i => slotLayer[i]).OrderBy(c => c.Key)
            .Select(c => c.OrderBy(i => firstSeen[i]).ThenBy(i => i, StringComparer.OrdinalIgnoreCase).ToList()).ToList();
        for (int sweep = 0; sweep < 2; sweep++)
            for (int c = 1; c < columns.Count; c++)
            {
                var prev = columns[c - 1];
                var cur = columns[c];
                double Bary(string n)
                {
                    var preds = steps.Where(s => s.To.Equals(n, StringComparison.OrdinalIgnoreCase))
                                     .Select(s => prev.FindIndex(p => p.Equals(s.From, StringComparison.OrdinalIgnoreCase)))
                                     .Where(i => i >= 0).ToList();
                    return preds.Count > 0 ? preds.Average() : cur.IndexOf(n);
                }
                columns[c] = cur.OrderBy(Bary).ThenBy(n => firstSeen[n]).ToList();
            }

        // Coordinates; a waypoint takes a narrower row than a box
        const double WayH = 30;
        double ColumnHeight(List<string> col) => col.Sum(i => i.StartsWith('~') ? WayH : RowH);
        double tallest = columns.Max(ColumnHeight);
        var pos = new Dictionary<string, Node>(StringComparer.OrdinalIgnoreCase);
        var way = new Dictionary<string, Pt>(StringComparer.OrdinalIgnoreCase);
        for (int c = 0; c < columns.Count; c++)
        {
            double y = TopRoom + (tallest - ColumnHeight(columns[c])) / 2;
            foreach (var id in columns[c])
            {
                double x = Margin + c * ColW;
                if (id.StartsWith('~')) { way[id] = new Pt(x + NodeW / 2, y + WayH / 2 - 8); y += WayH; continue; }
                string kind, sub;
                if (IsExternal(id)) { kind = "External"; sub = "not collected"; }
                else
                {
                    var h = hostKind[id];
                    kind = h.Kind;
                    var ip = h.Ips.Split(',', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                    sub = kind == "M365" ? "Microsoft 365 tenant" : $"{(kind == "UAC" ? "Linux" : "Windows")}{(ip.Length > 0 ? " · " + ip : "")}";
                }
                var node = new Node(id, Trunc(id, 22), Trunc(sub, 28), kind, x, y, NodeW, NodeH);
                pos[id] = node;
                g.Nodes.Add(node);
                y += RowH;
            }
        }
        g.Width = Margin * 2 + (columns.Count - 1) * ColW + NodeW + 70;   // room for arcs on the right of the last column
        double bottom = TopRoom + tallest;
        g.LegendY = bottom + 10;
        g.Height = g.LegendY + LegendH;

        // Edges; links between the same two hosts are spread apart
        var pairIndex = new Dictionary<(string, string), int>();
        var pairCount = raw.GroupBy(e => PairKey(e.From, e.To)).ToDictionary(x => x.Key, x => x.Count());
        var labelBoxes = g.Nodes.Select(n => (n.X - 4, n.Y - 4, n.X + n.W + 4, n.Y + n.H + 4)).ToList();
        foreach (var e in raw)
        {
            var key = PairKey(e.From, e.To);
            int idx = pairIndex.TryGetValue(key, out var i) ? i : 0;
            pairIndex[key] = idx + 1;
            double off = (idx - (pairCount[key] - 1) / 2.0) * 10;

            var a = pos[e.From]; var b = pos[e.To];
            var pts = new List<Pt>();       // start, then (c1, c2, end) per segment
            if (layer[e.To] > layer[e.From])
            {
                var through = new List<Pt> { new(a.X + a.W, a.Y + a.H / 2 + off) };
                foreach (var w in chain[(e.From.ToUpperInvariant(), e.To.ToUpperInvariant())])
                {
                    // Pass a waypoint as a short straight run across the column
                    var p = way[w];
                    through.Add(new Pt(p.X - NodeW / 2, p.Y + off));
                    through.Add(new Pt(p.X + NodeW / 2, p.Y + off));
                }
                through.Add(new Pt(b.X, b.Y + b.H / 2 + off));
                pts.Add(through[0]);
                for (int k = 1; k < through.Count; k++)
                {
                    var s0 = through[k - 1]; var t0 = through[k];
                    bool straight = k % 2 == 0 && k < through.Count - 1;   // across a waypoint's column
                    double dx = straight ? (t0.X - s0.X) / 3 : Math.Max(30, (t0.X - s0.X) * 0.5);
                    pts.Add(new Pt(s0.X + dx, s0.Y)); pts.Add(new Pt(t0.X - dx, t0.Y)); pts.Add(t0);
                }
            }
            else if (layer[e.To] == layer[e.From])
            {
                // Same column: an arc out to the right
                var s = new Pt(a.X + a.W, a.Y + a.H / 2 + off);
                var t = new Pt(b.X + b.W, b.Y + b.H / 2 + off);
                double bulge = 46 + Math.Abs(t.Y - s.Y) * 0.15;
                pts.AddRange(new[] { s, new Pt(s.X + bulge, s.Y), new Pt(t.X + bulge, t.Y), t });
            }
            else
            {
                // Back to an earlier column: an arc over the top
                var s = new Pt(a.X + a.W / 2 + off, a.Y);
                var t = new Pt(b.X + b.W / 2 + off, b.Y);
                double top = Math.Max(8, Math.Min(s.Y, t.Y) - 52);
                pts.AddRange(new[] { s, new Pt(s.X, top), new Pt(t.X, top), t });
            }
            var arrow = ArrowHead(pts[^2], pts[^1]);

            // Label on the last curve (next to the host reached), moved along it and then up or
            // down until it covers no box and no other label
            var label = e.First.HasValue ? e.First.Value.ToString("MM-dd HH:mm", CultureInfo.InvariantCulture) : "";
            int segs = (pts.Count - 1) / 3;
            Pt P(int seg, double t) => Bezier(pts[seg * 3], pts[seg * 3 + 1], pts[seg * 3 + 2], pts[seg * 3 + 3], t);
            double lw = LabelWidth(label);
            Pt at = P(segs - 1, 0.5);
            bool Free(Pt c) => !labelBoxes.Any(r => c.X + lw / 2 > r.Item1 && c.X - lw / 2 < r.Item3 && c.Y + 8 > r.Item2 && c.Y - 8 < r.Item4);
            if (label.Length > 0)
            {
                var along = new[] { 0.5, 0.38, 0.62, 0.28, 0.72 };
                var tries = Enumerable.Range(0, segs).Reverse().SelectMany(sg => along.Select(t => P(sg, t)))
                    .Concat(new[] { 14.0, -14, 28, -28 }.Select(d => new Pt(at.X, at.Y + d)));
                at = tries.FirstOrDefault(Free, at);
                labelBoxes.Add((at.X - lw / 2, at.Y - 8, at.X + lw / 2, at.Y + 8));
            }
            var tip = $"{e.From} → {e.To}: {e.Kind}" + (e.Count > 1 ? $" ×{e.Count}" : "") +
                      (e.First.HasValue ? $", first {e.First:yyyy-MM-dd HH:mm} UTC" : "") +
                      (e.Users.Length > 0 ? $", as {e.Users}" : "") + $". {e.Text}";
            g.Edges.Add(new Edge(e.From, e.To, e.Kind, e.Count, e.First, tip, pts.ToArray(), arrow, at, label));
        }
        g.KindsUsed.AddRange(LinkKinds.All.Where(k => g.Edges.Any(e => e.LinkKind == k)));
        g.NodeKindsUsed.AddRange(new[] { "External", "KAPE", "UAC", "M365" }.Where(k => g.Nodes.Any(n => n.Kind == k)));
        return g;
    }

    private static (string, string) PairKey(string a, string b) =>
        string.Compare(a, b, StringComparison.OrdinalIgnoreCase) <= 0 ? (a.ToUpperInvariant(), b.ToUpperInvariant()) : (b.ToUpperInvariant(), a.ToUpperInvariant());

    public static Pt Bezier(Pt p0, Pt p1, Pt p2, Pt p3, double t)
    {
        double u = 1 - t;
        return new Pt(u * u * u * p0.X + 3 * u * u * t * p1.X + 3 * u * t * t * p2.X + t * t * t * p3.X,
                      u * u * u * p0.Y + 3 * u * u * t * p1.Y + 3 * u * t * t * p2.Y + t * t * t * p3.Y);
    }

    private static Pt[] ArrowHead(Pt from, Pt tip)
    {
        double dx = tip.X - from.X, dy = tip.Y - from.Y, len = Math.Sqrt(dx * dx + dy * dy);
        if (len < 0.001) { dx = 1; dy = 0; len = 1; }
        dx /= len; dy /= len;
        const double size = 10, half = 4.5;
        var back = new Pt(tip.X - dx * size, tip.Y - dy * size);
        return new[] { tip, new Pt(back.X - dy * half, back.Y + dx * half), new Pt(back.X + dy * half, back.Y - dx * half) };
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    // ── SVG ──────────────────────────────────────────────────────────
    public string ToSvg()
    {
        static string F(double v) => v.ToString("0.#", CultureInfo.InvariantCulture);
        static string E(string s) => System.Net.WebUtility.HtmlEncode(s);
        var sb = new StringBuilder();
        sb.Append($"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {F(Width)} {F(Height)}\" width=\"{F(Width)}\" height=\"{F(Height)}\" ")
          .Append("font-family=\"Segoe UI, Helvetica, Arial, sans-serif\" role=\"img\" aria-label=\"Lateral movement between case hosts\">");
        sb.Append($"<rect width=\"{F(Width)}\" height=\"{F(Height)}\" fill=\"#FFFFFF\"/>");
        if (IsEmpty)
        {
            sb.Append("<text x=\"24\" y=\"40\" font-size=\"13\" fill=\"#555\">No links between case hosts.</text></svg>");
            return sb.ToString();
        }

        foreach (var e in Edges)
        {
            var (color, dashed) = LinkKinds.Style(e.LinkKind);
            double w = Math.Min(4, 1.8 + Math.Log10(Math.Max(1, e.Count)));
            sb.Append("<g><title>").Append(E(e.Tooltip)).Append("</title>");
            sb.Append($"<path d=\"M{F(e.Path[0].X)},{F(e.Path[0].Y)} C{string.Join(" ", e.Path.Skip(1).Select(p => $"{F(p.X)},{F(p.Y)}"))}\" ")
              .Append($"fill=\"none\" stroke=\"{color}\" stroke-width=\"{F(w)}\"{(dashed ? " stroke-dasharray=\"6 4\"" : "")}/>");
            sb.Append($"<polygon points=\"{string.Join(" ", e.Arrow.Select(p => $"{F(p.X)},{F(p.Y)}"))}\" fill=\"{color}\"/>");
            sb.Append("</g>");
        }
        // Labels after all lines, so no line crosses a label
        foreach (var e in Edges.Where(e => e.Label.Length > 0))
        {
            double lw = LabelWidth(e.Label);
            sb.Append("<g><title>").Append(E(e.Tooltip)).Append("</title>");
            sb.Append($"<rect x=\"{F(e.LabelAt.X - lw / 2)}\" y=\"{F(e.LabelAt.Y - 8)}\" width=\"{F(lw)}\" height=\"16\" rx=\"3\" fill=\"#FFFFFF\" fill-opacity=\"0.92\" stroke=\"{LinkKinds.Style(e.LinkKind).Color}\" stroke-width=\"0.8\"/>");
            sb.Append($"<text x=\"{F(e.LabelAt.X)}\" y=\"{F(e.LabelAt.Y + 4)}\" font-size=\"10.5\" text-anchor=\"middle\" fill=\"#333\">{E(e.Label)}</text></g>");
        }
        foreach (var n in Nodes)
        {
            var (fill, stroke) = NodeStyle(n.Kind);
            sb.Append("<g><title>").Append(E($"{n.Id} — {NodeKindLabel(n.Kind)}")).Append("</title>");
            sb.Append($"<rect x=\"{F(n.X)}\" y=\"{F(n.Y)}\" width=\"{F(n.W)}\" height=\"{F(n.H)}\" rx=\"7\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1.6\"{(n.Kind == "External" ? " stroke-dasharray=\"5 3\"" : "")}/>");
            sb.Append($"<text x=\"{F(n.X + 10)}\" y=\"{F(n.Y + 19)}\" font-size=\"13\" font-weight=\"600\" fill=\"#1F1F1F\">{E(n.Label)}</text>");
            sb.Append($"<text x=\"{F(n.X + 10)}\" y=\"{F(n.Y + 35)}\" font-size=\"10.5\" fill=\"#555\">{E(n.Sub)}</text></g>");
        }

        // Legend: link types, then host types
        double x = Margin, y = LegendY + 14;
        foreach (var k in KindsUsed)
        {
            var (color, dashed) = LinkKinds.Style(k);
            double tw = k.Length * 6.4;
            if (x + 34 + tw > Width - Margin) { x = Margin; y += 20; }
            sb.Append($"<line x1=\"{F(x)}\" y1=\"{F(y)}\" x2=\"{F(x + 26)}\" y2=\"{F(y)}\" stroke=\"{color}\" stroke-width=\"2.6\"{(dashed ? " stroke-dasharray=\"6 4\"" : "")}/>");
            sb.Append($"<text x=\"{F(x + 32)}\" y=\"{F(y + 4)}\" font-size=\"11\" fill=\"#333\">{E(k)}</text>");
            x += 32 + tw + 18;
        }
        x = Margin; y += 22;
        foreach (var k in NodeKindsUsed)
        {
            var (fill, stroke) = NodeStyle(k);
            var label = NodeKindLabel(k);
            sb.Append($"<rect x=\"{F(x)}\" y=\"{F(y - 7)}\" width=\"22\" height=\"14\" rx=\"3\" fill=\"{fill}\" stroke=\"{stroke}\"{(k == "External" ? " stroke-dasharray=\"4 2\"" : "")}/>");
            sb.Append($"<text x=\"{F(x + 28)}\" y=\"{F(y + 4)}\" font-size=\"11\" fill=\"#333\">{E(label)}</text>");
            x += 28 + label.Length * 6.4 + 18;
        }
        if (HostsWithoutLinks > 0)
            sb.Append($"<text x=\"{F(x)}\" y=\"{F(y + 4)}\" font-size=\"11\" fill=\"#777\">{HostsWithoutLinks} host(s) without links not shown</text>");
        sb.Append("</svg>");
        return sb.ToString();
    }
}
