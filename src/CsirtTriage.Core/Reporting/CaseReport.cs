using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Reporting
{
    // ── Likelihood (PHIA probability yardstick) ─────────────────────────
    /// <summary>Estimative probability language, lowest to highest.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public enum Likelihood
    {
        RemoteChance,
        HighlyUnlikely,
        Unlikely,
        RealisticPossibility,
        Likely,
        HighlyLikely,
        AlmostCertain,
    }

    public sealed record LikelihoodOption(Likelihood Value, string Label);

    public static class LikelihoodScale
    {
        public static string Label(Likelihood l) => l switch
        {
            Likelihood.AlmostCertain => "Almost certain",
            Likelihood.HighlyLikely => "Highly likely",
            Likelihood.Likely => "Likely",
            Likelihood.RealisticPossibility => "Realistic possibility",
            Likelihood.Unlikely => "Unlikely",
            Likelihood.HighlyUnlikely => "Highly unlikely",
            _ => "Remote chance",
        };

        public static string Range(Likelihood l) => l switch
        {
            Likelihood.AlmostCertain => "≥95%",
            Likelihood.HighlyLikely => "80–90%",
            Likelihood.Likely => "55–75%",
            Likelihood.RealisticPossibility => "40–50%",
            Likelihood.Unlikely => "25–35%",
            Likelihood.HighlyUnlikely => "10–20%",
            _ => "≤5%",
        };

        /// <summary>Highest first, for pick lists.</summary>
        public static IReadOnlyList<LikelihoodOption> Options { get; } =
            Enum.GetValues<Likelihood>().Reverse().Select(l => new LikelihoodOption(l, Label(l))).ToList();
    }

    // ── Report model ───────────────────────────────────────────────────
    /// <summary>
    /// One key finding in the case report: a de-duplicated finding on one host,
    /// with an automatic likelihood the analyst can override.
    /// </summary>
    public sealed class ReportFinding : INotifyPropertyChanged
    {
        public string Id { get; init; } = "";
        public string Host { get; init; } = "";
        public string Collection { get; init; } = "";
        /// <summary>UAC, KAPE or M365: the type of collection the finding comes from.</summary>
        public string Kind { get; init; } = "KAPE";
        public IReadOnlyList<string> HostIps { get; init; } = Array.Empty<string>();
        public string Severity { get; init; } = "";
        public int Rank { get; init; }
        public DateTime? TimeUtc { get; init; }
        public string Text { get; init; } = "";
        /// <summary>Parsers that reported this same event.</summary>
        public IReadOnlyList<string> Sources { get; init; } = Array.Empty<string>();
        /// <summary>For a finding about a script file: its type ("Persistence, Downloader"); otherwise "".</summary>
        public string ScriptType { get; init; } = "";
        /// <summary>Other parsers on the same host that saw an indicator from this finding.</summary>
        public IReadOnlyList<string> CorroboratedBy { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> SharedIndicators { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> CaseIocMatches { get; init; } = Array.Empty<string>();
        /// <summary>Case host whose own IP appears in this finding (lateral movement).</summary>
        public string? LateralTo { get; init; }
        /// <summary>True when the other case host is the source (a logon or share access from it), not the target.</summary>
        public bool LateralInbound { get; init; }
        public string? LateralText => LateralTo == null ? null : LateralInbound ? $"Lateral from {LateralTo}" : $"Lateral to {LateralTo}";
        public Likelihood AutoLikelihood { get; init; }
        public bool AutoInclude { get; set; }
        public string Basis { get; init; } = "";

        public string SourceText => string.Join(", ", Sources);
        public string TimeText => TimeUtc?.ToString("yyyy-MM-dd HH:mm:ss") ?? "";
        public string Title => CaseReport.SplitTitle(Text).Title;
        public string Detail => CaseReport.SplitTitle(Text).Detail;

        private bool _include;
        public bool Include { get => _include; set => Set(ref _include, value); }

        private Likelihood _likelihood;
        public Likelihood Likelihood
        {
            get => _likelihood;
            set { if (Set(ref _likelihood, value)) OnChanged(nameof(IsAnalystAssessed)); }
        }

        private string _note = "";
        public string Note { get => _note; set => Set(ref _note, value ?? ""); }

        public bool IsAnalystAssessed => Likelihood != AutoLikelihood;

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
        {
            if (EqualityComparer<T>.Default.Equals(field, value)) return false;
            field = value;
            OnChanged(name!);
            return true;
        }
    }

    public sealed record ReportHost(string Host, string Collection, IReadOnlyList<string> Ips, bool HasFile,
                                    int Critical, int High, int Medium, DateTime? First, DateTime? Last, string Kind = "KAPE")
    {
        /// <summary>Linux (UAC), Windows (KAPE) or Microsoft 365.</summary>
        public string KindText => Kind switch { "UAC" => "Linux (UAC)", "M365" => "Microsoft 365", _ => "Windows (KAPE)" };
        /// <summary>The host's IPs; a tenant has none.</summary>
        public string IpText => Kind == "M365" ? "tenant" : Ips.Count == 0 ? "unknown" : string.Join(", ", Ips);
        public string ActivityText => First.HasValue ? $"{First:yyyy-MM-dd HH:mm} → {Last:yyyy-MM-dd HH:mm}" : "–";
    }

    public sealed record ReportIoc(string Kind, string Value, IReadOnlyList<string> Hosts, string Detail,
                                   DateTime? FirstSeen, string Comment);

    public sealed class CaseReportData
    {
        public string CaseName { get; init; } = "";
        public string Analyst { get; init; } = "";
        public DateTime GeneratedUtc { get; init; } = DateTime.UtcNow;
        public List<ReportHost> Hosts { get; init; } = new();
        public List<ReportFinding> Findings { get; init; } = new();
        public List<CaseSummary.LateralLink> Lateral { get; init; } = new();
        /// <summary>Sources outside the case that logged on to several case hosts (or are case IOCs).</summary>
        public List<LateralGraph.EntryLink> Entries { get; init; } = new();
        /// <summary>The lateral movement drawing, laid out once for every export.</summary>
        public LateralGraph Graph => _graph ??= LateralGraph.Build(Hosts.Select(h => (h.Host, h.Kind, string.Join(",", h.Ips))), Lateral, Entries);
        private LateralGraph? _graph;
        /// <summary>Hits from the analyst's case IOC list (iocs.txt).</summary>
        public List<ReportIoc> CaseIocHits { get; init; } = new();
        public bool CaseIocsSearched { get; init; }
        /// <summary>Indicators extracted from findings on more than one host.</summary>
        public List<ReportIoc> SharedIocs { get; init; } = new();
        public List<string> AutoGaps { get; init; } = new();
        /// <summary>Script files found, per host and type.</summary>
        public List<ScriptSummary.Row> Scripts { get; init; } = new();
        /// <summary>Every script file found, one per host and path (CaseTracker's Scripts sheet).</summary>
        public List<ScriptSummary.File> ScriptFiles { get; init; } = new();
        /// <summary>Hosts without SRUM output, where data sent out could not be measured.</summary>
        public List<string> NoSrumHosts { get; init; } = new();
    }

    // ── Analyst input, saved next to the processed output ──────────────
    public sealed class CaseReportNotes
    {
        public string Title { get; set; } = "";
        public string Severity { get; set; } = "";
        public string Status { get; set; } = "";
        public string Bluf { get; set; } = "";
        public string Gaps { get; set; } = "";
        public string NextSteps { get; set; } = "";
        public Dictionary<string, FindingOverride> Findings { get; set; } = new();
    }

    public sealed class FindingOverride
    {
        public bool? Include { get; set; }
        public Likelihood? Likelihood { get; set; }
        public string? Note { get; set; }
    }

    /// <summary>
    /// Builds the analyst-facing case report from every collection's
    /// Findings.csv (and IocHits.csv), assigns each key finding an
    /// estimative likelihood, and renders it as a self-contained HTML page.
    ///
    /// Automatic likelihood = detection severity + independent corroboration
    /// on the same host + case IOC list match:
    ///   score = (CRITICAL 3 | HIGH 2 | MEDIUM 1) + (another source corroborates ? 1 : 0) + (IOC list hit ? 1 : 0)
    ///   1 → realistic possibility, 2 → likely, 3 → highly likely, ≥4 → almost certain.
    /// </summary>
    public static class CaseReport
    {
        public const string NotesFileName = "CaseReport.json";
        public const string HtmlFileName = "CaseReport.html";
        private const int MaxSharedIocs = 30;
        /// <summary>HIGH findings per host ticked by default (every CRITICAL is); the rest stay in the list for the analyst to add.</summary>
        private const int DefaultPerHost = 4;

        public static readonly string[] SeverityLevels = { "Critical", "High", "Medium", "Low" };
        public static readonly string[] StatusLevels = { "Active", "Contained", "Eradicated", "Recovering", "Closed" };

        /// <summary>"update.ps1, cleanup.bat (+2 more)" for the scripts table.</summary>
        public static string ScriptExamples(ScriptSummary.Row r) => r.ExamplesText;

        // ── Build ────────────────────────────────────────────────────────
        public static CaseReportData Build(string processedRoot, string caseName, string analyst)
        {
            var hosts = CaseSummary.LoadHosts(processedRoot);
            var ipOwner = CaseSummary.IpOwners(hosts);
            var iocHosts = CaseSummary.IocsAcrossHosts(hosts);
            var lateral = CaseSummary.FindLateral(hosts);
            bool searched = hosts.Any(h => h.IocSearched);
            var scriptFiles = ScriptSummary.Files(hosts);

            var findings = new List<ReportFinding>();
            var reportHosts = new List<ReportHost>();
            foreach (var h in hosts)
            {
                var timed = h.Findings.Where(f => f.Rank <= 2 && f.TimeUtc.HasValue).Select(f => f.TimeUtc!.Value).ToList();
                reportHosts.Add(new ReportHost(h.Hostname, h.Collection, h.Ips, true,
                    h.Findings.Count(f => f.Rank == 0), h.Findings.Count(f => f.Rank == 1), h.Findings.Count(f => f.Rank == 2),
                    timed.Count > 0 ? timed.Min() : null, timed.Count > 0 ? timed.Max() : null, h.Kind));

                // Indicator (or executable name) → sources on this host that mention it
                var hostIndex = Index(h.Findings, h.Ips);

                foreach (var g in h.Findings.Where(f => f.Rank <= 2).GroupBy(f => NormalizeForDedup(f.Text)))
                {
                    var best = g.OrderBy(f => f.Rank).ThenBy(f => f.TimeUtc ?? DateTime.MaxValue).First();
                    var sources = g.Select(f => f.Source).Distinct().OrderBy(s => s).ToList();
                    var raws = g.Select(f => f.Text + " " + f.Detail).ToList();

                    var own = Index(g, h.Ips).Keys.Where(k => hostIndex.ContainsKey(k)).ToList();
                    var corroborating = own.SelectMany(k => hostIndex[k]).Distinct()
                        .Where(s => !sources.Contains(s)).OrderBy(s => s).ToList();
                    var shared = own.Where(k => hostIndex[k].Any(s => !sources.Contains(s)))
                        .Select(k => k.Value).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList();
                    var iocMatches = h.IocHits   // Host,Type,Ioc,Comment,Hits,First,Last,Sources,Sample
                        .Where(r => r[2].Length > 0 && raws.Any(raw => raw.Contains(r[2], StringComparison.OrdinalIgnoreCase)))
                        .Select(r => r[2]).Distinct().ToList();
                    var lateralIp = ipOwner
                        .Where(kv => !kv.Value.Equals(h.Hostname, StringComparison.OrdinalIgnoreCase)
                                     && raws.Any(raw => CaseSummary.ContainsIp(raw, kv.Key)))
                        .Select(kv => kv.Key).FirstOrDefault();
                    var lateralTo = lateralIp == null ? null : ipOwner[lateralIp];
                    bool inbound = lateralIp != null && raws.Any(raw => CaseSummary.IsInboundFrom(raw, lateralIp));
                    // Another case host by name: \\FS01\C$, "RDP from this host to FS01" (outbound)
                    lateralTo ??= hosts.Where(o => !ReferenceEquals(o, h) && o.Hostname.Length > 1)
                        .Select(o => o.Hostname)
                        .FirstOrDefault(n => raws.Any(raw => Regex.IsMatch(raw,
                            $@"\\\\{Regex.Escape(n)}(?:\.[\w.-]+)?\\|\bto {Regex.Escape(n)}(?:\.[\w.-]+)?\b", RegexOptions.IgnoreCase)));

                    int score = (3 - best.Rank) + (corroborating.Count > 0 ? 1 : 0) + (iocMatches.Count > 0 ? 1 : 0);
                    var auto = score switch
                    {
                        >= 4 => Likelihood.AlmostCertain,
                        3 => Likelihood.HighlyLikely,
                        2 => Likelihood.Likely,
                        _ => Likelihood.RealisticPossibility,
                    };

                    var basis = new List<string> { $"{best.Severity} detection in {string.Join(", ", sources)}" };
                    basis.Add(corroborating.Count > 0
                        ? $"corroborated by {string.Join(", ", corroborating)} on the same host (shared {string.Join(", ", shared)})"
                        : "no independent source on this host");
                    if (iocMatches.Count > 0) basis.Add($"matches case IOC list ({string.Join(", ", iocMatches.Take(3))})");
                    if (lateralTo != null) basis.Add(inbound ? $"activity from case host {lateralTo}" : $"reaches case host {lateralTo}");

                    var text = best.Text + (best.Count > 1 ? $" (x{best.Count})" : "") + (best.Detail.Length > 0 ? " | " + Flat(best.Detail) : "");
                    findings.Add(new ReportFinding
                    {
                        Id = StableId(h.Collection, NormalizeForDedup(best.Text)),
                        Host = h.Hostname,
                        Collection = h.Collection,
                        Kind = h.Kind,
                        HostIps = h.Ips,
                        Severity = best.Severity,
                        Rank = best.Rank,
                        TimeUtc = best.TimeUtc,
                        Text = text,
                        Sources = sources,
                        ScriptType = g.Select(ScriptSummary.TypeOf).FirstOrDefault(t => t.Length > 0) ?? "",
                        CorroboratedBy = corroborating,
                        SharedIndicators = shared,
                        CaseIocMatches = iocMatches,
                        LateralTo = lateralTo,
                        LateralInbound = inbound,
                        AutoLikelihood = auto,
                        Basis = string.Join("; ", basis),
                        Likelihood = auto,
                    });
                }
            }

            // Default selection: every CRITICAL, the strongest few HIGH per host,
            // plus anything linking case hosts
            var picked = findings
                .Where(f => f.Rank == 0)
                .Concat(findings
                .Where(f => f.Rank == 1)
                .GroupBy(f => f.Collection)
                .SelectMany(g => g.OrderByDescending(f => f.AutoLikelihood).ThenBy(f => f.Rank)
                                  .ThenBy(f => f.TimeUtc ?? DateTime.MaxValue).Take(DefaultPerHost)))
                .Concat(findings.Where(f => f.LateralTo != null && f.Rank <= 2))
                .Select(f => f.Id).ToHashSet();
            foreach (var f in findings) { f.AutoInclude = picked.Contains(f.Id); f.Include = f.AutoInclude; }
            findings = findings
                .OrderByDescending(f => f.AutoLikelihood)
                .ThenBy(f => f.Rank)
                .ThenBy(f => f.TimeUtc ?? DateTime.MaxValue)
                .ToList();

            // Case IOC list hits, IOC × host
            var caseIocs = hosts
                .SelectMany(h => h.IocHits.Select(r => (Host: h.Hostname, Kind: r[1], Value: r[2], Comment: r[3],
                    Hits: int.TryParse(r[4], out var n) ? n : 0, First: CaseSummary.ParseTime(r[5]), Sources: r[7])))
                .GroupBy(x => (x.Kind, x.Value))
                .Select(g => new ReportIoc(g.Key.Kind, g.Key.Value,
                    g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
                    $"{g.Sum(x => x.Hits)} hit(s) in " + string.Join(", ", g.SelectMany(x => x.Sources.Split(new[] { ' ', ',', ';' },
                        StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).Distinct().OrderBy(s => s)),
                    g.Where(x => x.First.HasValue).Select(x => x.First).Min(),
                    g.Select(x => x.Comment).FirstOrDefault(c => !string.IsNullOrWhiteSpace(c)) ?? ""))
                .OrderByDescending(i => i.Hosts.Count).ThenBy(i => i.FirstSeen ?? DateTime.MaxValue)
                .ToList();

            var sharedIocs = iocHosts
                .Where(k => k.Value.Hosts.Count > 1)
                .OrderByDescending(k => k.Value.Hosts.Count)
                .ThenBy(k => CsirtTriage.Core.FindingIndicators.KindOrder(k.Key.Kind))
                .ThenBy(k => k.Key.Value, StringComparer.OrdinalIgnoreCase)
                .Take(MaxSharedIocs)
                .Select(k => new ReportIoc(k.Key.Kind, k.Key.Value, k.Value.Hosts.OrderBy(x => x).ToList(),
                    (k.Key.Kind == "IP" && ipOwner.TryGetValue(k.Key.Value, out var owner) ? $"Case host {owner}. " : "") +
                    "Seen in " + string.Join(", ", k.Value.Sources.OrderBy(s => s)), null, ""))
                .ToList();

            // Gaps the data itself shows
            var gaps = new List<string>();
            var noSrum = new List<string>();
            foreach (var h in hosts)
            {
                // Missing KAPE module output only means something for KAPE collections
                var missing = h.Kind == "KAPE" ? MissingSources(h.Dir) : new List<string>();
                if (missing.Contains("SRUM")) noSrum.Add(h.Hostname);
                if (missing.Contains("EVTX"))
                    gaps.Add($"No event log output (EvtxECmd) for {h.Hostname}: logons, services, scheduled tasks and process creation could not be checked.");
                else if (missing.Count >= 3)
                    gaps.Add($"{h.Hostname} is missing module output for {string.Join(", ", missing)}. Run those KAPE modules to fill the gap.");
            }
            foreach (var h in reportHosts.Where(h => h.Ips.Count == 0))
                gaps.Add($"IP address of {h.Host} is unknown (not found in the registry), so lateral movement to it is only matched by host name.");
            int untimed = findings.Count(f => f.Include && !f.TimeUtc.HasValue);
            if (untimed > 0)
                gaps.Add($"{untimed} key finding(s) have no timestamp and are missing from the timeline. When did they happen?");
            if (!searched)
                gaps.Add("No case IOC list has been searched. Add known indicators in the IOC panel to raise or lower confidence.");

            return new CaseReportData
            {
                CaseName = caseName,
                Analyst = analyst,
                GeneratedUtc = DateTime.UtcNow,
                Hosts = reportHosts
                    .OrderByDescending(h => h.Critical).ThenByDescending(h => h.High).ThenBy(h => h.Host).ToList(),
                Findings = findings,
                Lateral = lateral,
                Entries = LateralGraph.FindEntries(hosts,
                    caseIocs.Select(i => i.Value).ToHashSet(StringComparer.OrdinalIgnoreCase)),
                CaseIocHits = caseIocs,
                CaseIocsSearched = searched,
                SharedIocs = sharedIocs,
                AutoGaps = gaps,
                NoSrumHosts = noSrum,
                Scripts = ScriptSummary.Build(scriptFiles),
                ScriptFiles = scriptFiles,
            };
        }

        /// <summary>
        /// Indicators plus executable names per source, for corroboration: the same
        /// tool in Prefetch, the USN journal and a 4688 event backs each other up.
        /// </summary>
        private static Dictionary<(string Kind, string Value), HashSet<string>> Index(IEnumerable<CaseSummary.CaseFinding> fs, IEnumerable<string> ownIps)
        {
            var list = fs.ToList();
            var idx = CsirtTriage.Core.FindingIndicators.Extract(list.Select(f => (f.Source, f.Text, f.Detail)), ownIps);
            foreach (var f in list)
                foreach (Match m in ExeName.Matches(f.Text + " " + f.Detail))
                {
                    var name = m.Value.ToLowerInvariant();
                    if (CommonExes.Contains(name)) continue;
                    if (!idx.TryGetValue(("Exe", name), out var set)) idx[("Exe", name)] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    set.Add(f.Source);
                }
            return idx;
        }

        private static readonly Regex ExeName = new(@"(?<![\w.-])[\w.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|hta|scr|msi)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly HashSet<string> CommonExes = new(StringComparer.OrdinalIgnoreCase)
            { "svchost.exe", "explorer.exe", "conhost.exe", "services.exe", "dllhost.exe", "taskhostw.exe" };

        /// <summary>Sources the host's QuickWins coverage table lists as not found.</summary>
        private static List<string> MissingSources(string hostDir)
        {
            var qw = Path.Combine(hostDir, HostReport.QuickWinsFile);
            if (!File.Exists(qw)) return new();
            return File.ReadLines(qw)
                .Select(l => Regex.Match(l, @"^\s+(\S+)\s+-\s+.*not found"))
                .Where(m => m.Success).Select(m => m.Groups[1].Value).ToList();
        }

        private static string Flat(string s)
        {
            s = s.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
            return s.Length > 300 ? s[..297] + "…" : s;
        }

        /// <summary>Same event under two sources reads the same once counts and case are ignored.</summary>
        public static string NormalizeForDedup(string text)
        {
            var t = text.ToLowerInvariant();
            t = Regex.Replace(t, @"\s*\(x\d+(, last [^)]*)?\)\s*$", "");
            return Regex.Replace(t, @"\s+", " ").Trim();
        }

        private static string StableId(string collection, string text)
        {
            var bytes = SHA1.HashData(Encoding.UTF8.GetBytes(collection.ToLowerInvariant() + "|" + text));
            return Convert.ToHexString(bytes, 0, 6).ToLowerInvariant();
        }

        /// <summary>Splits "Webshell POST from x: 1 request(s) | e.g. ..." into a headline and the rest.</summary>
        public static (string Title, string Detail) SplitTitle(string text)
        {
            var cut = text.IndexOf(" | ", StringComparison.Ordinal);
            var title = cut > 0 ? text.Substring(0, cut) : text;
            var detail = cut > 0 ? text.Substring(cut + 3) : "";
            if (title.Length > 160)
            {
                detail = title.Substring(157) + (detail.Length > 0 ? " | " + detail : "");
                title = title.Substring(0, 157) + "…";
            }
            return (title, detail);
        }

        // ── Notes ────────────────────────────────────────────────────────
        private static readonly JsonSerializerOptions JsonOpts = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            Converters = { new JsonStringEnumConverter() },
        };

        public static CaseReportNotes LoadNotes(string processedRoot)
        {
            var p = Path.Combine(processedRoot, NotesFileName);
            try
            {
                if (File.Exists(p))
                    return JsonSerializer.Deserialize<CaseReportNotes>(File.ReadAllText(p), JsonOpts) ?? new CaseReportNotes();
            }
            catch { /* unreadable notes: start fresh rather than fail the view */ }
            return new CaseReportNotes();
        }

        public static void SaveNotes(string processedRoot, CaseReportNotes notes)
        {
            Directory.CreateDirectory(processedRoot);
            File.WriteAllText(Path.Combine(processedRoot, NotesFileName),
                JsonSerializer.Serialize(notes, JsonOpts), new UTF8Encoding(false));
        }

        public static void ApplyNotes(CaseReportData data, CaseReportNotes notes)
        {
            foreach (var f in data.Findings)
            {
                if (!notes.Findings.TryGetValue(f.Id, out var o)) continue;
                if (o.Include.HasValue) f.Include = o.Include.Value;
                if (o.Likelihood.HasValue) f.Likelihood = o.Likelihood.Value;
                if (!string.IsNullOrEmpty(o.Note)) f.Note = o.Note;
            }
        }

        /// <summary>Stores only what the analyst changed, so a re-run can still move the automatic values.</summary>
        public static void CaptureOverrides(CaseReportData data, CaseReportNotes notes)
        {
            foreach (var f in data.Findings)
            {
                var o = new FindingOverride
                {
                    Include = f.Include != f.AutoInclude ? f.Include : null,
                    Likelihood = f.Likelihood != f.AutoLikelihood ? f.Likelihood : null,
                    Note = string.IsNullOrWhiteSpace(f.Note) ? null : f.Note.Trim(),
                };
                if (o.Include == null && o.Likelihood == null && o.Note == null) notes.Findings.Remove(f.Id);
                else notes.Findings[f.Id] = o;
            }
        }

        public static string SuggestSeverity(CaseReportData data)
        {
            var inc = data.Findings.Where(f => f.Include).ToList();
            if (inc.Any(f => f.Rank == 0 && f.Likelihood >= Likelihood.HighlyLikely) || data.Lateral.Count > 0) return "Critical";
            if (inc.Any(f => f.Rank <= 1 && f.Likelihood >= Likelihood.Likely)) return "High";
            if (inc.Count > 0) return "Medium";
            return "Low";
        }

        /// <summary>The report title: the case name (the analyst can still change it in the panel).</summary>
        public static string SuggestTitle(CaseReportData data) =>
            string.IsNullOrWhiteSpace(data.CaseName) ? "Case report" : data.CaseName.Trim();

        /// <summary>A first draft of the bottom line, in estimative language, for the analyst to edit.</summary>
        /// <summary>
        /// A first draft of the bottom line, in estimative language, for the analyst
        /// to edit: one summary sentence, then one line per point starting with
        /// "• " (findings by host, lateral movement, case IOCs, exfiltration). The
        /// exports show those lines as a list.
        /// </summary>
        private const int MaxBlufLines = 6;

        public static string DraftBluf(CaseReportData data)
        {
            var inc = data.Findings.Where(f => f.Include).ToList();
            if (inc.Count == 0)
                return "No key findings are included. Based on the collected evidence, malicious activity is unlikely, but the intelligence gaps below may hide it.";

            var lines = new List<string>();
            var byHost = inc.GroupBy(f => f.Host)
                .OrderByDescending(g => g.Max(f => f.Likelihood)).ThenBy(g => g.Min(f => f.TimeUtc ?? DateTime.MaxValue)).ToList();
            var first = inc.Where(f => f.TimeUtc.HasValue).Select(f => f.TimeUtc!.Value).DefaultIfEmpty().Min();
            var kinds = data.Hosts.GroupBy(h => h.Kind).ToDictionary(g => g.Key, g => g.Count());
            var scope = new List<string>();
            if (kinds.GetValueOrDefault("UAC") is int u and > 0) scope.Add($"{u} Linux");
            if (kinds.GetValueOrDefault("KAPE") is int k and > 0) scope.Add($"{k} Windows");
            if (kinds.GetValueOrDefault("M365") is int m and > 0) scope.Add(m == 1 ? "the Microsoft 365 tenant" : $"{m} Microsoft 365 tenants");
            lines.Add($"Malicious activity was found on {byHost.Count} of {data.Hosts.Count} host(s)" +
                      (scope.Count > 1 ? $" ({JoinAnd(scope)})" : "") +
                      (first != default ? $", starting {first:yyyy-MM-dd HH:mm} UTC." : "."));

            // The strongest finding per host; hosts whose strongest finding reads the same are one line
            var groups = byHost
                .Select(g =>
                {
                    var top = g.OrderByDescending(f => f.Likelihood).ThenBy(f => f.Rank).ThenBy(f => f.TimeUtc ?? DateTime.MaxValue).First();
                    var firstOnHost = g.Where(f => f.TimeUtc.HasValue).Select(f => (DateTime?)f.TimeUtc!.Value).Min();
                    return (Host: g.Key, Top: top, First: firstOnHost);
                })
                .GroupBy(x => (x.Top.Likelihood, Head: Headline(x.Top.Text, 110)))
                .ToList();
            // Every platform with findings gets its strongest line (Linux findings rarely have a
            // second source on the host and would otherwise sink below Windows and M365), then
            // the strongest of the rest, in the original order
            var shown = groups.GroupBy(g => g.First().Top.Kind).Select(k => k.First())
                .Concat(groups).Distinct().Take(MaxBlufLines).ToHashSet();
            foreach (var g in groups.Where(shown.Contains))
            {
                var what = Readable(g.Count() == 1 ? Shorten(SplitTitle(g.First().Top.Text).Title, 140) : g.Key.Head);
                var since = g.Where(x => x.First.HasValue).Select(x => x.First!.Value).DefaultIfEmpty().Min();
                lines.Add($"• {JoinAnd(g.Select(x => x.Host).ToList())}, {LikelihoodScale.Label(g.Key.Likelihood).ToLowerInvariant()}: {LowerFirst(what)}." +
                          (since != default ? $" First seen {since:yyyy-MM-dd HH:mm} UTC." : ""));
            }
            if (groups.Count > shown.Count)
                lines.Add($"• {JoinAnd(groups.Where(g => !shown.Contains(g)).SelectMany(g => g.Select(x => x.Host)).ToList())} also have findings; see Key findings.");

            if (data.Lateral.Count > 0)
            {
                var links = data.Lateral.Select(l => $"{l.From} → {l.To}").Distinct().ToList();
                lines.Add($"• Lateral movement between case hosts is likely: {string.Join(", ", links.Take(5))}{(links.Count > 5 ? ", …" : "")}.");
            }
            if (data.CaseIocHits.Count > 0)
            {
                var multi = data.CaseIocHits.Count(i => i.Hosts.Count > 1);
                lines.Add($"• {data.CaseIocHits.Count} indicator(s) from the case IOC list were seen" +
                          (multi > 0 ? $", {multi} of them on more than one host: highly likely the same actor." : "."));
            }
            else if (data.SharedIocs.Count > 0)
                lines.Add($"• {data.SharedIocs.Count} indicator(s) appear on more than one host: a single actor or campaign is likely.");

            // Exfiltration: what SRUM shows (Windows), or that it could not be checked
            var sent = inc.Where(f => f.Sources.Contains("SRUM") && f.Text.Contains(" sent ")).ToList();
            bool anyWindows = kinds.GetValueOrDefault("KAPE") > 0;
            if (sent.Count > 0)
                lines.Add($"• Data exfiltration is likely: SRUM shows {JoinAnd(sent.Select(f => $"{Regex.Match(f.Text, @"^\S+ sent [\d.]+ [KMG]B").Value} on {f.Host}").Distinct().Take(3).ToList())}" +
                          (data.NoSrumHosts.Count > 0 ? $"; not checked on {JoinAnd(data.NoSrumHosts)} (no SRUM output)." : "."));
            else if (anyWindows && data.NoSrumHosts.Count == 0)
                lines.Add("• SRUM shows no upload by a known tool or staged binary.");
            else if (anyWindows)
                lines.Add($"• Data sent out could not be checked on {JoinAnd(data.NoSrumHosts)} (no SRUM output).");
            return string.Join(Environment.NewLine, lines);
        }

        /// <summary>A finding title for readers outside the team: no repeat counts "(x12)" or event IDs "(4688)".</summary>
        private static string Readable(string title) =>
            Regex.Replace(Regex.Replace(title, @"\s*\((?:x\d+|\d{3,5})(?:,[^)]*)?\)", ""), @"\s{2,}", " ").Trim().TrimEnd('.', ':');

        /// <summary>Bottom-line lines that start with "• " are list items in the exports.</summary>
        public static bool IsBullet(string line, out string text)
        {
            var t = line.TrimStart();
            bool bullet = t.StartsWith('•') || t.StartsWith("- ") || t.StartsWith("* ");
            text = bullet ? t[1..].TrimStart() : line;
            return bullet;
        }

        private static string Shorten(string s, int max)
        {
            if (s.Length <= max) return s;
            var cut = s.LastIndexOf(' ', max - 1);
            return (cut > max / 2 ? s.Substring(0, cut) : s.Substring(0, max - 1)).TrimEnd(' ', ',', ';', ':') + "…";
        }

        /// <summary>The part before the first ": " ("Web login brute force succeeded") when that reads as a headline.</summary>
        private static string Headline(string text, int max)
        {
            var t = SplitTitle(text).Title;
            var colon = t.IndexOf(": ", StringComparison.Ordinal);
            if (colon >= 12 && colon <= max && !t.StartsWith("[")) return t.Substring(0, colon);
            return Shorten(t, max);
        }

        // "Webshell POST" → "webshell POST", but keep "SQL injection" / "[sudo]" as they are
        private static string LowerFirst(string s) =>
            s.Length > 1 && char.IsUpper(s[0]) && char.IsLower(s[1]) ? char.ToLowerInvariant(s[0]) + s.Substring(1) : s;

        private static string JoinAnd(IReadOnlyList<string> items) =>
            items.Count <= 1 ? string.Join("", items)
            : string.Join(", ", items.Take(items.Count - 1)) + " and " + items[^1];

        // ── HTML ─────────────────────────────────────────────────────────
        private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

        private static string Cls(Likelihood l) => l switch
        {
            Likelihood.AlmostCertain => "l-ac",
            Likelihood.HighlyLikely => "l-hl",
            Likelihood.Likely => "l-lk",
            _ => "l-lo",
        };

        private static string Pill(Likelihood l) => $"<span class=\"pill {Cls(l)}\">{E(LikelihoodScale.Label(l))}</span>";

        private static IEnumerable<string> Lines(string? s) =>
            (s ?? "").Replace("\r", "").Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0);

        /// <summary>
        /// Everything the exporters print, resolved once (analyst text over
        /// automatic suggestions, included findings in report order), so HTML,
        /// RTF and Word always say the same thing.
        /// </summary>
        public sealed record Content(
            CaseReportData Data, string Title, string Severity, string Status,
            IReadOnlyList<string> Meta, IReadOnlyList<string> Bluf,
            IReadOnlyList<ReportFinding> Findings, IReadOnlyList<ReportFinding> Timeline,
            int AffectedHosts, DateTime? First, DateTime? Last,
            IReadOnlyList<(string Text, bool Detected)> Gaps, IReadOnlyList<(string Text, bool Done)> Steps)
        {
            public string HostIps(string host) =>
                Data.Hosts.FirstOrDefault(h => h.Host.Equals(host, StringComparison.OrdinalIgnoreCase)) is { Ips.Count: > 0 } h
                    ? string.Join(", ", h.Ips) : "";
            public string ActivitySpan => First.HasValue ? Span(Last!.Value - First.Value) : "–";
        }

        public const string MethodNote =
            "Terms follow the PHIA probability yardstick. The automatic value combines detection severity (critical, high, medium), " +
            "independent corroboration (another KAPE module on the same host saw an indicator, tool or file from the finding) and matches against the " +
            "case IOC list. Findings marked \"set by analyst\" were reviewed and changed manually. Each finding names the module " +
            "sources and collection it came from; full detail is in that collection's QuickWins.rtf.";

        public static Content Compose(CaseReportData data, CaseReportNotes notes)
        {
            var inc = data.Findings.Where(f => f.Include)
                .OrderByDescending(f => f.Likelihood).ThenBy(f => f.Rank).ThenBy(f => f.TimeUtc ?? DateTime.MaxValue)
                .ToList();
            var times = inc.Where(f => f.TimeUtc.HasValue).Select(f => f.TimeUtc!.Value).ToList();
            var title = string.IsNullOrWhiteSpace(notes.Title) ? SuggestTitle(data) : notes.Title.Trim();
            var meta = new List<string>();
            // The case name is the title by default; repeat it under the title only when the analyst changed the title
            if (!string.IsNullOrWhiteSpace(data.CaseName) && !title.Equals(data.CaseName.Trim(), StringComparison.OrdinalIgnoreCase)) meta.Add(data.CaseName);
            if (!string.IsNullOrWhiteSpace(data.Analyst)) meta.Add("Analyst: " + data.Analyst);
            meta.Add($"Generated {data.GeneratedUtc:yyyy-MM-dd HH:mm} UTC");
            var steps = Lines(notes.NextSteps).Select(s =>
            {
                bool done = s.StartsWith("[x]", StringComparison.OrdinalIgnoreCase);
                return (done || s.StartsWith("[ ]") ? s.Substring(3).Trim() : s, done);
            }).ToList();

            return new Content(
                data,
                title,
                string.IsNullOrWhiteSpace(notes.Severity) ? SuggestSeverity(data) : notes.Severity,
                string.IsNullOrWhiteSpace(notes.Status) ? "Active" : notes.Status,
                meta,
                Lines(string.IsNullOrWhiteSpace(notes.Bluf) ? DraftBluf(data) : notes.Bluf).ToList(),
                inc,
                inc.Where(f => f.TimeUtc.HasValue).OrderBy(f => f.TimeUtc).ToList(),
                inc.Select(f => f.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                times.Count > 0 ? times.Min() : null,
                times.Count > 0 ? times.Max() : null,
                Lines(notes.Gaps).Select(g => (g, false)).Concat(data.AutoGaps.Select(g => (g, true))).ToList(),
                steps);
        }

        public static string RenderHtml(CaseReportData data, CaseReportNotes notes)
        {
            var c = Compose(data, notes);
            var inc = c.Findings;
            var title = c.Title;
            var severity = c.Severity;
            var status = c.Status;
            var affected = c.AffectedHosts;
            DateTime? first = c.First, last = c.Last;
            var ipsByHost = data.Hosts.ToDictionary(h => h.Host, h => h.Ips, StringComparer.OrdinalIgnoreCase);
            string HostCell(string host) =>
                $"<span class=\"mono\">{E(host)}</span>" +
                (ipsByHost.TryGetValue(host, out var ips) && ips.Count > 0 ? $" <span class=\"muted mono\">({E(string.Join(", ", ips))})</span>" : "");

            var sb = new StringBuilder();
            sb.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
            sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            sb.Append($"<title>{E(string.IsNullOrWhiteSpace(data.CaseName) ? "Case report" : data.CaseName + " – case report")}</title>");
            sb.Append("<style>").Append(Css).Append("</style></head><body><main>");

            // Header
            sb.Append("<header><div>");
            sb.Append($"<p class=\"meta\">{E(string.Join(" · ", c.Meta))}</p>");
            sb.Append($"<h1>{E(title)}</h1></div><div class=\"tags\">");
            sb.Append($"<span class=\"pill {(severity is "Critical" ? "s-crit" : severity is "High" ? "s-high" : "s-other")}\">Severity: {E(severity.ToLowerInvariant())}</span>");
            sb.Append($"<span class=\"pill {(status is "Closed" ? "s-other" : "s-high")}\">Status: {E(status.ToLowerInvariant())}</span>");
            sb.Append("</div></header>");

            // Metrics
            sb.Append("<section class=\"metrics\">");
            Metric(sb, "Hosts with findings", $"{affected} <small>of {data.Hosts.Count}</small>");
            Metric(sb, "Key findings", inc.Count.ToString());
            Metric(sb, "Case IOCs seen", data.CaseIocsSearched ? data.CaseIocHits.Count.ToString() : "–");
            Metric(sb, "First activity (UTC)", first.HasValue ? $"{first:HH:mm} <small>{first:yyyy-MM-dd}</small>" : "–");
            Metric(sb, "Activity span", c.ActivitySpan);
            sb.Append("</section>");

            // Hosts and collections: what the report covers, before what it concludes
            sb.Append("<h2>Hosts and collections</h2><table><thead><tr><th>Host</th><th>Type</th><th>IP</th><th class=\"num\">Crit</th><th class=\"num\">High</th><th class=\"num\">Med</th><th>Activity (UTC)</th><th>Collection</th></tr></thead><tbody>");
            foreach (var h in data.Hosts)
                sb.Append($"<tr><td class=\"mono\">{E(h.Host)}</td><td class=\"nowrap\">{E(h.KindText)}</td><td class=\"mono\">{E(h.IpText)}</td>" +
                          (h.HasFile
                              ? $"<td class=\"num{(h.Critical > 0 ? " crit" : "")}\">{h.Critical}</td><td class=\"num\">{h.High}</td><td class=\"num\">{h.Medium}</td>"
                              : "<td class=\"num\">?</td><td class=\"num\">?</td><td class=\"num\">?</td>") +
                          $"<td class=\"nowrap\">{h.ActivityText}</td><td class=\"muted\">{E(h.Collection)}</td></tr>");
            sb.Append("</tbody></table>");

            // BLUF: a summary sentence, then the points as a list
            sb.Append("<h2>Bottom line up front</h2>");
            sb.Append("<div class=\"bluf\">");
            bool inList = false;
            foreach (var p in c.Bluf)
            {
                if (IsBullet(p, out var item))
                {
                    if (!inList) { sb.Append("<ul>"); inList = true; }
                    sb.Append($"<li>{E(item)}</li>");
                }
                else
                {
                    if (inList) { sb.Append("</ul>"); inList = false; }
                    sb.Append($"<p>{E(p)}</p>");
                }
            }
            if (inList) sb.Append("</ul>");
            sb.Append("</div>");
            sb.Append("<div class=\"scale\"><span>Probability scale:</span>");
            foreach (var l in Enum.GetValues<Likelihood>().Reverse())
                sb.Append($"<span class=\"pill {Cls(l)}\">{E(LikelihoodScale.Label(l))} {E(LikelihoodScale.Range(l))}</span>");
            sb.Append("</div>");

            // Key findings
            sb.Append($"<h2>Key findings <span class=\"count\">{inc.Count}</span></h2>");
            if (inc.Count == 0) sb.Append("<p class=\"muted\">No findings were selected for this report.</p>");
            int n = 0;
            foreach (var f in inc)
            {
                n++;
                var (head, detail) = SplitTitle(f.Text);
                sb.Append("<article class=\"finding\"><div class=\"fhead\">");
                sb.Append($"<span class=\"ftitle\">F{n} · {E(head)}</span>{Pill(f.Likelihood)}</div>");
                if (detail.Length > 0) sb.Append($"<p class=\"fdetail mono\">{E(detail)}</p>");
                sb.Append("<dl>");
                sb.Append($"<dt>Host</dt><dd>{HostCell(f.Host)}</dd>");
                sb.Append($"<dt>Time</dt><dd>{(f.TimeUtc.HasValue ? E(f.TimeText) + " UTC" : "<span class=\"muted\">no timestamp</span>")}</dd>");
                sb.Append($"<dt>Sources</dt><dd>{E(f.SourceText)} <span class=\"muted\">· {E(f.Collection)}\\QuickWins.rtf</span></dd>");
                sb.Append($"<dt>Basis</dt><dd>{E(f.Basis)}</dd>");
                if (f.IsAnalystAssessed)
                    sb.Append($"<dt>Assessment</dt><dd>Set by analyst (automatic: {E(LikelihoodScale.Label(f.AutoLikelihood).ToLowerInvariant())})</dd>");
                if (!string.IsNullOrWhiteSpace(f.Note)) sb.Append($"<dt>Note</dt><dd>{E(f.Note)}</dd>");
                sb.Append("</dl></article>");
            }

            // Timeline
            var timeline = c.Timeline;
            if (timeline.Count > 0)
            {
                sb.Append("<h2>Timeline <span class=\"count\">UTC</span></h2><table class=\"tl\"><thead><tr><th>Time</th><th>Host</th><th>Event</th><th>Source</th><th>Likelihood</th></tr></thead><tbody>");
                string? lastDay = null;
                foreach (var f in timeline)
                {
                    var day = f.TimeUtc!.Value.ToString("yyyy-MM-dd");
                    if (day != lastDay) { sb.Append($"<tr class=\"day\"><td colspan=\"5\">{day}</td></tr>"); lastDay = day; }
                    sb.Append($"<tr><td class=\"mono nowrap\">{f.TimeUtc:HH:mm:ss}</td><td class=\"mono\">{E(f.Host)}</td><td>{E(SplitTitle(f.Text).Title)}");
                    if (f.LateralTo != null) sb.Append($" <span class=\"pill l-ac\">{E(f.LateralText)}</span>");
                    sb.Append($"</td><td class=\"muted\">{E(f.SourceText)}</td><td>{Pill(f.Likelihood)}</td></tr>");
                }
                sb.Append("</tbody></table>");
            }

            // Lateral movement
            if (data.Lateral.Count > 0 || data.Entries.Count > 0)
            {
                sb.Append("<h2>Lateral movement between case hosts</h2>");
                // The drawing: colour per link type, hover a line for its evidence
                sb.Append("<div class=\"graph\">").Append(data.Graph.ToSvg()).Append("</div>");
            }
            if (data.Lateral.Count > 0)
            {
                sb.Append("<table><thead><tr><th>From</th><th>To</th><th>Type</th><th>Evidence</th><th>Source</th></tr></thead><tbody>");
                foreach (var l in data.Lateral)
                    sb.Append($"<tr><td class=\"mono\">{E(l.From)}</td><td>{HostCell(l.To)}</td>" +
                              $"<td class=\"nowrap\"><span class=\"swatch\" style=\"background:{LinkKinds.Style(l.Kind).Color}\"></span>{E(l.Kind)}</td>" +
                              $"<td>{E(l.Evidence == null ? "" : SplitTitle(l.Evidence.Text).Title)}" +
                              $"{(l.Evidence?.TimeUtc is DateTime t ? $" <span class=\"muted\">{t:yyyy-MM-dd HH:mm:ss}</span>" : "")}</td><td class=\"muted\">{E(l.Evidence?.Source)}</td></tr>");
                sb.Append("</tbody></table>");
            }

            // Scripts by type, per host
            if (data.Scripts.Count > 0)
            {
                sb.Append($"<h2>Scripts by type <span class=\"count\">{data.Scripts.Select(r => r.Host).Distinct().Count()} host(s)</span></h2>");
                sb.Append("<table><thead><tr><th>Host</th><th>Type</th><th class=\"num\">Scripts</th><th>Worst</th><th>Scripts (worst first)</th></tr></thead><tbody>");
                foreach (var r in data.Scripts)
                    sb.Append($"<tr><td>{HostCell(r.Host)}</td><td class=\"nowrap\">{E(r.Type)}</td><td class=\"num\">{r.Files}</td>" +
                              $"<td class=\"nowrap\">{E(r.Worst)}</td><td class=\"mono\">{E(ScriptExamples(r))}</td></tr>");
                sb.Append("</tbody></table>");
            }

            // Indicators
            if (data.CaseIocHits.Count > 0 || data.SharedIocs.Count > 0)
            {
                sb.Append("<h2>Indicators</h2>");
                if (data.CaseIocHits.Count > 0)
                {
                    sb.Append("<h3>From the case IOC list</h3><table><thead><tr><th>Kind</th><th>Indicator</th><th>Hosts</th><th>First seen (UTC)</th><th>Detail</th></tr></thead><tbody>");
                    foreach (var i in data.CaseIocHits)
                        sb.Append($"<tr><td class=\"muted nowrap\">{E(i.Kind)}</td><td class=\"mono\">{E(i.Value)}</td><td class=\"mono\">{E(string.Join(", ", i.Hosts))}</td>" +
                                  $"<td class=\"nowrap\">{(i.FirstSeen.HasValue ? $"{i.FirstSeen:yyyy-MM-dd HH:mm:ss}" : "–")}</td><td>{E(i.Detail)}{(i.Comment.Length > 0 ? $" <span class=\"muted\"># {E(i.Comment)}</span>" : "")}</td></tr>");
                    sb.Append("</tbody></table>");
                }
                if (data.SharedIocs.Count > 0)
                {
                    sb.Append("<h3>Seen on more than one host</h3><table><thead><tr><th>Kind</th><th>Indicator</th><th>Hosts</th><th>Detail</th></tr></thead><tbody>");
                    foreach (var i in data.SharedIocs)
                        sb.Append($"<tr><td class=\"muted nowrap\">{E(i.Kind)}</td><td class=\"mono\">{E(i.Value)}</td><td class=\"mono\">{E(string.Join(", ", i.Hosts))}</td><td class=\"muted\">{E(i.Detail)}</td></tr>");
                    sb.Append("</tbody></table>");
                }
            }

            // Gaps
            if (c.Gaps.Count > 0)
            {
                sb.Append("<h2>Intelligence gaps</h2><ul class=\"gaps\">");
                foreach (var (g, detected) in c.Gaps)
                    sb.Append($"<li>{E(g)}{(detected ? " <span class=\"muted\">(detected)</span>" : "")}</li>");
                sb.Append("</ul>");
            }

            // Next steps
            if (c.Steps.Count > 0)
            {
                sb.Append("<h2>Next steps</h2><ul class=\"steps\">");
                foreach (var (text, done) in c.Steps)
                {
                    sb.Append($"<li class=\"{(done ? "done" : "")}\"><span class=\"box\">{(done ? "✓" : "")}</span>{E(text)}</li>");
                }
                sb.Append("</ul>");
            }

            // Method
            sb.Append($"<footer><p><b>How likelihood is assessed.</b> {E(MethodNote)}</p>" +
                      "<p>Generated by CsirtTriage.</p></footer>");
            sb.Append("</main></body></html>");
            return sb.ToString();
        }

        private static void Metric(StringBuilder sb, string label, string valueHtml) =>
            sb.Append($"<div class=\"metric\"><p class=\"ml\">{E(label)}</p><p class=\"mv\">{valueHtml}</p></div>");

        internal static string Span(TimeSpan t) =>
            t.TotalDays >= 2 ? FormattableString.Invariant($"{t.TotalDays:0} days") :
            t.TotalHours >= 1 ? FormattableString.Invariant($"{t.TotalHours:0.#} h") :
            FormattableString.Invariant($"{Math.Max(1, t.TotalMinutes):0} min");

        private const string Css = @"
:root{--text:#1a1a1a;--muted:#6b6b6b;--faint:#9a9a9a;--border:#e2e2e2;--surface:#f6f6f4;--bg:#fff;
--red-bg:#fcebeb;--red:#a32d2d;--amber-bg:#faeeda;--amber:#854f0b;--blue-bg:#e6f1fb;--blue:#185fa5;--gray-bg:#f1efe8;--gray:#5f5e5a;
--mono:Consolas,'Cascadia Mono',Menlo,monospace}
@media (prefers-color-scheme:dark){:root{--text:#ececec;--muted:#a8a8a8;--faint:#7a7a7a;--border:#3a3a3a;--surface:#262626;--bg:#1b1b1b;
--red-bg:#4a1b1b;--red:#f7c1c1;--amber-bg:#412402;--amber:#fac775;--blue-bg:#042c53;--blue:#b5d4f4;--gray-bg:#2c2c2a;--gray:#d3d1c7}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 'Segoe UI',system-ui,-apple-system,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 48px}
h1{font-size:24px;font-weight:600;margin:4px 0 0;line-height:1.3}
h2{font-size:17px;font-weight:600;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--border)}
h3{font-size:14px;font-weight:600;margin:18px 0 8px;color:var(--muted)}
.count{font-weight:400;color:var(--faint);font-size:14px;margin-left:6px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.meta{margin:0;font-size:13px;color:var(--faint)}
.tags{display:flex;gap:6px;flex-wrap:wrap}
.pill{display:inline-block;font-size:12px;padding:2px 9px;border-radius:6px;white-space:nowrap;line-height:1.6}
.graph{overflow-x:auto;margin:8px 0 14px;border:1px solid #e3e3e3;border-radius:8px;background:#fff}
.graph svg{display:block;max-width:none}
@media print{.graph svg{max-width:100%;height:auto}}
.swatch{display:inline-block;width:14px;height:4px;border-radius:2px;margin-right:6px;vertical-align:middle;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.s-crit,.l-ac{background:var(--red-bg);color:var(--red)}
.s-high,.l-hl{background:var(--amber-bg);color:var(--amber)}
.l-lk{background:var(--blue-bg);color:var(--blue)}
.s-other,.l-lo{background:var(--gray-bg);color:var(--gray)}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:22px}
.metric{background:var(--surface);border-radius:8px;padding:12px 14px}
.metric p{margin:0}.ml{font-size:13px;color:var(--muted)}.mv{font-size:22px;font-weight:600}
.mv small{font-size:13px;font-weight:400;color:var(--faint)}
.bluf{border-left:3px solid var(--red);padding:2px 0 2px 16px;font-size:16px;line-height:1.7}
.bluf p{margin:0 0 8px}
.bluf ul{margin:0 0 8px;padding-left:20px}
.bluf li{margin:0 0 6px}
.scale{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:12px;font-size:12px;color:var(--muted)}
.finding{border:1px solid var(--border);border-radius:10px;padding:14px 16px;margin-bottom:12px;break-inside:avoid}
.fhead{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}
.ftitle{font-weight:600;font-size:15px}
.fdetail{margin:8px 0 0;color:var(--muted);font-size:12.5px;word-break:break-word}
dl{display:grid;grid-template-columns:90px minmax(0,1fr);gap:4px 12px;margin:12px 0 0;padding-top:10px;border-top:1px solid var(--border);font-size:13.5px}
dt{color:var(--muted)}dd{margin:0;word-break:break-word}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:12.5px;padding:6px 8px;border-bottom:1px solid var(--border)}
td{padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
tr.day td{background:var(--surface);font-weight:600;font-size:12.5px;color:var(--muted);padding:4px 8px}
.num{text-align:right;font-variant-numeric:tabular-nums}.crit{color:var(--red);font-weight:600}
.mono{font-family:var(--mono);font-size:12.5px}
td.mono{overflow-wrap:anywhere;word-break:normal;min-width:110px}.muted{color:var(--muted)}.nowrap{white-space:nowrap}
ul.gaps,ul.steps{padding:0;margin:0;list-style:none}
ul.gaps li{padding:7px 0 7px 22px;border-bottom:1px solid var(--border);position:relative}
ul.gaps li:before{content:'?';position:absolute;left:2px;color:var(--amber);font-weight:600}
ul.steps li{padding:6px 0;display:flex;gap:10px;align-items:flex-start}
.box{flex:none;width:16px;height:16px;margin-top:4px;border:1.5px solid var(--faint);border-radius:4px;font-size:11px;line-height:13px;text-align:center}
li.done{color:var(--muted)}li.done .box{border-color:var(--blue);color:var(--blue)}
footer{margin-top:40px;padding-top:12px;border-top:1px solid var(--border);font-size:12.5px;color:var(--muted)}
footer b{color:var(--text);font-weight:600}
@media (max-width:640px){dl{grid-template-columns:1fr}.tl th:nth-child(4),.tl td:nth-child(4){display:none}}
@media print{body{font-size:12px}main{max-width:none;padding:0}h2{break-after:avoid}
.pill,.metric,tr.day td{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@page{margin:16mm 14mm}";
    }
}
