using System.Text.RegularExpressions;
using CsirtTriage.Core.Kape;

namespace CsirtTriage.Core;

/// <summary>One host's KAPE module output folder.</summary>
public sealed record KapeHost(string Name, string RootPath, int CsvCount);

/// <summary>
/// Finds KAPE module output in a case folder. A "host" is a folder whose
/// files include EZ Tools CSVs, either directly or inside KAPE's category
/// folders (EventLogs, ProgramExecution, FileSystem, …).
///
/// The case layout is Uploads\ (ORC archives) → Decompressed\ → KAPE output
/// in Processed\, so Processed\ is searched first:
///   Case\Processed\WS01\EventLogs\…_EvtxECmd_Output.csv              (one folder per host)
///   Case\Processed\ORC_WorkStation_WS01_…\2026-11-01T…\EventLogs     (nested, any depth up to 4)
/// When Processed\ holds no EZ Tools output, the whole case folder is searched
/// (older layouts such as Case\Kape\WS01\…), skipping Uploads\ and Decompressed\.
/// The results folder (Level2\) is always skipped.
/// </summary>
public static class KapeDiscovery
{
    /// <summary>Raw collection folders that never hold KAPE output (and can be huge).</summary>
    private static readonly string[] RawFolders = { "Uploads", "Decompressed" };

    /// <summary>KAPE output hosts for a case: Processed\ first, else the whole case folder.</summary>
    public static List<KapeHost> FindInCase(string caseFolder, string outputBase)
    {
        var kapeOut = Path.Combine(caseFolder, Kape.AnalyserConfig.KapeOutputFolder);
        if (Directory.Exists(kapeOut))
        {
            var hosts = Find(kapeOut, outputBase, rootCanBeHost: true);
            if (hosts.Count > 0) return hosts;
        }
        return Find(caseFolder, outputBase, RawFolders.Select(f => Path.Combine(caseFolder, f)).Append(kapeOut));
    }

    public static readonly HashSet<string> CategoryFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "EventLogs", "ProgramExecution", "FileSystem", "Registry", "FileFolderAccess", "FileDeletion",
        "FileKnowledge", "BrowserHistory", "SRUMDatabase", "SystemActivity", "Timelines", "LateralMovement",
        "Persistence", "AccountUsage", "NetworkActivity", "SQLDatabases", "ApplicationCompatibility",
        "LiveResponse", "Antivirus", "CloudStorage", "Communication", "Documents", "Executables", "Misc",
    };

    private static readonly IArtifactAnalyser[] Probe = AnalyserRegistry.CreateAll();

    public static bool IsKnownCsv(string fileName) => Probe.Any(a => a.Accepts(fileName));

    /// <param name="rootCanBeHost">True when the folder itself may be one host's KAPE output (KAPE run with --mdest Processed for a single host).</param>
    public static List<KapeHost> Find(string caseFolder, string outputBase, IEnumerable<string>? alsoSkip = null, bool rootCanBeHost = false)
    {
        var hosts = new List<KapeHost>();
        if (!Directory.Exists(caseFolder)) return hosts;
        var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Path.GetFullPath(outputBase).TrimEnd('\\') };
        foreach (var s in alsoSkip ?? Enumerable.Empty<string>()) skip.Add(Path.GetFullPath(s).TrimEnd('\\'));

        void Visit(string dir, int depth)
        {
            if (skip.Contains(Path.GetFullPath(dir).TrimEnd('\\'))) return;
            var name = Path.GetFileName(dir);
            if (name.StartsWith('_') || name.StartsWith('.')) return;

            string[] subdirs;
            try { subdirs = Directory.GetDirectories(dir); } catch { return; }

            bool hasCategory = subdirs.Any(s => CategoryFolders.Contains(Path.GetFileName(s)));
            bool hasCsvHere = SafeFiles(dir, SearchOption.TopDirectoryOnly).Any(f => IsKnownCsv(Path.GetFileName(f)));

            if ((hasCategory || hasCsvHere) && (depth > 0 || rootCanBeHost))
            {
                int n = SafeFiles(dir, SearchOption.AllDirectories).Count(f => IsKnownCsv(Path.GetFileName(f)));
                if (n > 0) { hosts.Add(new KapeHost(name, dir, n)); return; }
            }
            if (depth >= 5) return;
            foreach (var s in subdirs.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
                Visit(s, depth + 1);
        }

        Visit(caseFolder, 0);

        // A host folder nested in a timestamp folder ("WS01\2026-11-01T101010") is
        // better named after its parent.
        var result = new List<KapeHost>();
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in hosts)
        {
            var name = h.Name;
            if (Regex.IsMatch(name, @"^\d{4}-?\d{2}-?\d{2}") || name.Equals("Kape", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Modules", StringComparison.OrdinalIgnoreCase) || name.Equals("Output", StringComparison.OrdinalIgnoreCase))
            {
                var parent = Path.GetFileName(Path.GetDirectoryName(h.RootPath) ?? "");
                if (!string.IsNullOrEmpty(parent) && !PathEquals(Path.GetDirectoryName(h.RootPath), caseFolder)) name = parent;
            }
            name = Sanitize(name);
            var unique = name;
            for (int i = 2; !used.Add(unique); i++) unique = $"{name}_{i}";
            result.Add(h with { Name = unique });
        }
        return result;
    }

    /// <summary>
    /// Where a host's raw files (PowerShell history, web logs) are: its KAPE output folder,
    /// plus its folder(s) in &lt;case&gt;\Decompressed\ whose name is one of <paramref name="names"/>
    /// or an ORC folder for one of them.
    /// </summary>
    public static IEnumerable<string> RawRoots(string kapeRoot, string caseFolder, IEnumerable<string> names)
    {
        yield return kapeRoot;
        var decompressed = Path.Combine(caseFolder, "Decompressed");
        if (string.IsNullOrEmpty(caseFolder) || !Directory.Exists(decompressed)) yield break;

        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in names.Where(n => !string.IsNullOrWhiteSpace(n)))
        {
            wanted.Add(n);
            if (HostFromFolderName(n) is { } orc) wanted.Add(orc);
        }

        string[] dirs;
        try { dirs = Directory.GetDirectories(decompressed); } catch { yield break; }
        var hostRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(kapeRoot)) + Path.DirectorySeparatorChar;
        foreach (var d in dirs.OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
        {
            var n = Path.GetFileName(d);
            if (!wanted.Contains(n) && !(HostFromFolderName(n) is { } h && wanted.Contains(h))) continue;
            if (hostRoot.StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(d)) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;   // already listed
            yield return d;
        }
    }

    /// <summary>Name, size and a hash of the first 4 KB: the same file copied to two places counts once.</summary>
    public static string FileIdentity(string path)
    {
        var fi = new FileInfo(path);
        var head = new byte[4096];
        int n = 0;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            n = fs.Read(head, 0, head.Length);
        }
        catch (IOException) { return path; }
        catch (UnauthorizedAccessException) { return path; }
        return $"{fi.Name}|{fi.Length}|{Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(head.AsSpan(0, n)))}";
    }

    /// <summary>Host name from a DFIR-ORC style folder name ("ORC_WorkStation_WS01_20261101_…").</summary>
    public static string? HostFromFolderName(string folder)
    {
        var m = Regex.Match(folder, @"^ORC_(?:WorkStation|Server|DomainController|[A-Za-z]+)_(?<h>[^_]+)_", RegexOptions.IgnoreCase);
        return m.Success ? m.Groups["h"].Value.ToUpperInvariant() : null;
    }

    private static IEnumerable<string> SafeFiles(string dir, SearchOption opt)
    {
        try { return Directory.EnumerateFiles(dir, "*.csv", new EnumerationOptions { RecurseSubdirectories = opt == SearchOption.AllDirectories, IgnoreInaccessible = true }); }
        catch { return Array.Empty<string>(); }
    }

    private static string Sanitize(string n)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) n = n.Replace(c, '_');
        return n.Trim();
    }

    private static bool PathEquals(string? a, string? b) =>
        a != null && b != null && string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
}
