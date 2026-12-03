using System.Globalization;
using System.Text;
using CsirtTriage.Core.Reporting;

namespace CsirtTriage.Core.Case;

/// <summary>
/// Host IPs learned across the case. Every KAPE host writes MachineIps.csv: the IPs machine
/// accounts (NAME$) were seen using in its logs (Kerberos 4768/4769 on a domain controller,
/// network logons on any host). A host whose own collection has no IP, or not that one, gets
/// the IPs other hosts saw its machine account use; host.txt records where each came from.
/// RDP logons to that host from a learned IP of its own are then reported as likely tunnelled,
/// as the per-host analysis does for IPs it knew itself.
/// </summary>
public static class CaseHostIps
{
    public const string MachineIpsFile = "MachineIps.csv";
    private const string Category = "RDP logon from this host itself";

    public static void WriteMachineIps(string outDir, Dictionary<string, Dictionary<string, IpSighting>> machineIps)
    {
        var path = Path.Combine(outDir, MachineIpsFile);
        if (machineIps.Count == 0) { if (File.Exists(path)) File.Delete(path); return; }
        var sb = new StringBuilder("Account,Ip,Count,First,Last,Via\n");
        foreach (var (name, byIp) in machineIps.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            foreach (var (ip, s) in byIp.OrderByDescending(k => k.Value.Count))
                sb.Append(Csv.Row(name, ip, s.Count.ToString(CultureInfo.InvariantCulture), HostReport.Iso(s.First), HostReport.Iso(s.Last),
                    string.Join(" / ", s.Via))).Append('\n');
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    private sealed record Sighting(string Observer, string Account, string Ip, int Count, DateTime? First, DateTime? Last, string Via);

    /// <summary>Adds learned IPs to host.txt of the collections that lack them. Returns how many IPs were added.</summary>
    public static int Learn(string resultsRoot, Action<string> log)
    {
        var cols = CaseFinisher.Collections(resultsRoot);
        var sightings = new List<Sighting>();
        foreach (var (dir, info) in cols)
        {
            var path = Path.Combine(dir, MachineIpsFile);
            if (!File.Exists(path)) continue;
            using var csv = new CsvReader(path);
            while (csv.Read())
                sightings.Add(new Sighting(info.Hostname, csv[0], csv[1], int.TryParse(csv[2], out var n) ? n : 1,
                    CaseSummary.ParseTime(csv[3]), CaseSummary.ParseTime(csv[4]), csv[5]));
        }
        if (sightings.Count == 0) return 0;

        // An IP a case host already owns isn't given to another one
        var owner = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, info) in cols)
            foreach (var ip in info.Ips) owner.TryAdd(ip, info.Hostname);

        int added = 0;
        foreach (var (dir, info) in cols)
        {
            if (info.Kind == CollectionKind.M365) continue;
            var name = ShortName(info.Hostname);
            var found = sightings
                .Where(s => s.Account.Equals(name, StringComparison.OrdinalIgnoreCase)
                            && !info.Ips.Contains(s.Ip, StringComparer.OrdinalIgnoreCase)
                            && !(owner.TryGetValue(s.Ip, out var o) && !o.Equals(info.Hostname, StringComparison.OrdinalIgnoreCase)))
                .GroupBy(s => s.Ip, StringComparer.OrdinalIgnoreCase)
                .Select(g => (Ip: g.Key, Source: string.Join(", ", g.GroupBy(s => s.Observer, StringComparer.OrdinalIgnoreCase)
                    .Select(o => $"{string.Join(" / ", o.Select(s => s.Via).Distinct())} for {name}$ on {o.Key} ({o.Sum(s => s.Count)}×)"))))
                .ToList();
            if (found.Count == 0) continue;
            if (found.Count > Kape.EventLogAnalyser.MaxLearnedIps)
            {
                // A host has one or two addresses: this many means the sightings aren't this host
                log($"[WARN] {info.Collection}: {name}$ seen from {found.Count} IPs on other hosts: not used as its IP");
                continue;
            }

            var ips = info.Ips.Concat(found.Select(f => f.Ip)).ToList();
            var source = string.Join("; ", new[] { info.IpSource }.Concat(found.Select(f => $"{f.Ip}={f.Source}")).Where(s => s.Length > 0));
            (info with { Ips = ips, IpSource = source }).Write(dir);
            foreach (var f in found)
            {
                owner.TryAdd(f.Ip, info.Hostname);
                log($"{info.Collection}: IP {f.Ip} learned from {f.Source}");
            }
            added += found.Count;
            int rdp = AddRdpFromSelf(dir, info.Hostname, found.ToDictionary(f => f.Ip, f => f.Source, StringComparer.OrdinalIgnoreCase));
            if (rdp > 0) log($"[WARN] {info.Collection}: {rdp} RDP logon(s) from its own address {string.Join(", ", found.Select(f => f.Ip))}: likely tunnelled");
        }
        return added;
    }

    /// <summary>RDP logons in Logons.csv from one of the learned IPs, appended to Findings.csv.</summary>
    private static int AddRdpFromSelf(string dir, string hostname, Dictionary<string, string> learned)
    {
        var logons = Path.Combine(dir, HostReport.LogonsFile);
        var findings = Path.Combine(dir, HostReport.FindingsFile);
        if (!File.Exists(logons) || !File.Exists(findings)) return 0;

        // Host,User,LogonType,SourceHost,SourceIp,Via,Count,First,Last
        var rows = new List<(string User, string Ip, int Count, DateTime? First, DateTime? Last, string Via)>();
        using (var csv = new CsvReader(logons))
            while (csv.Read())
            {
                if (!learned.ContainsKey(csv[4])) continue;
                if (!(csv[2] == "RemoteInteractive" || csv[5].StartsWith("RDP", StringComparison.OrdinalIgnoreCase))) continue;
                rows.Add((csv[1], csv[4], int.TryParse(csv[6], out var n) ? n : 1, CaseSummary.ParseTime(csv[7]), CaseSummary.ParseTime(csv[8]), csv[5]));
            }
        if (rows.Count == 0) return 0;

        var sb = new StringBuilder();
        foreach (var g in rows.GroupBy(r => (User: r.User.ToLowerInvariant(), r.Ip)))
        {
            var user = g.First().User;
            sb.Append(Csv.Row(HostReport.Iso(g.Min(r => r.First)), HostReport.Iso(g.Max(r => r.Last)), hostname, "HIGH", "EVTX", Category,
                g.Sum(r => r.Count).ToString(CultureInfo.InvariantCulture),
                $"RDP logon for {(user.Length > 0 ? user : "unknown user")} from this host's own address {g.Key.Ip} (IP learned from other hosts): " +
                "likely tunnelled (plink/ssh -R, ngrok, chisel, netsh portproxy), the real source is hidden",
                $"{string.Join(", ", g.Select(r => r.Via).Distinct())}. The IP is this host's: {learned[g.Key.Ip]}. " +
                "Look for a tunnel tool or port proxy running at this time and its outgoing connection.",
                "case: host IP from other hosts")).Append('\n');
        }
        // Findings.csv ends with a newline (WriteLine), so rows can be appended
        File.AppendAllText(findings, sb.ToString(), new UTF8Encoding(false));
        return rows.GroupBy(r => (r.User.ToLowerInvariant(), r.Ip)).Count();
    }

    private static string ShortName(string n)
    {
        n = (n ?? "").Trim();
        var dot = n.IndexOf('.');
        return (dot > 0 ? n[..dot] : n).ToUpperInvariant();
    }
}
