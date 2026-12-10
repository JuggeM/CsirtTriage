using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Uac
{
    /// <summary>
    /// Detects SSH/login brute-force attempts from a list of failed login lines.
    /// Preserves all patterns from both the original and new-project versions.
    /// The threshold parameter replaces the old ParserConfiguration.Instance dependency
    /// so the analyst's UI setting is honoured — defaults to 5 if not supplied.
    /// </summary>
    public static class BruteForceDetector
    {
        // All patterns from the original project, preserved verbatim
        private static readonly Dictionary<string, string> DefaultPatterns = new()
        {
            ["vsftpd"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*rhost=(?<ip>[\d.:a-fA-F]+)",
            ["sshd"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*Failed password.*from (?<ip>[\d.:a-fA-F]+)",
            ["smbd"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*smbd.*(authentication failed|failed session setup).*from (?<ip>[\d.:a-fA-F]+)",
            ["telnetd"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*telnetd.*(login incorrect|failed login).*from (?<ip>[\d.:a-fA-F]+)",
            ["imapd"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*imap.*authentication failure.*rhost=(?<ip>[\d.:a-fA-F]+)",
            ["pop3d"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*pop3.*authentication failure.*rhost=(?<ip>[\d.:a-fA-F]+)",
            ["openvpn"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*AUTH_FAILED.*from (?<ip>[\d.:a-fA-F]+)",
            ["ftp"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*530 Login incorrect.*from (?<ip>[\d.:a-fA-F]+)",
            ["dovecot"] = @"(?<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]+).*dovecot.*authentication failure.*rip=(?<ip>[\d.:a-fA-F]+)",
        };

        /// <summary>
        /// Brute force findings from parsed failed logons: an IP counts when it has at least
        /// <paramref name="threshold"/> failures within <paramref name="windowMinutes"/>
        /// (0 = no window). Thresholds come from the Settings page (Linux / UAC section).
        /// </summary>
        public static List<string> AnalyzeFailedLogins(
            IEnumerable<(string Ip, DateTime Time)> failures, int threshold = 5, int windowMinutes = BruteWindow.DefaultMinutes)
        {
            var findings = new List<string>();
            if (threshold < 1) threshold = 5;
            foreach (var g in failures.Where(f => !string.IsNullOrEmpty(f.Ip)).GroupBy(f => f.Ip))
            {
                var all = g.Select(f => f.Time).ToList();
                if (all.Count < threshold) continue;
                var bursts = BruteWindow.Find(all, threshold, windowMinutes);
                if (bursts.Count == 0) continue;
                int inBursts = bursts.Sum(b => b.Count);
                var peak = bursts.MaxBy(b => b.Count)!;
                findings.Add(
                    $"Possible Brute-force Detected from IP {g.Key} - {inBursts} failures in {bursts.Count} burst(s), " +
                    $"peak {peak.Count} in {peak.Span} ({bursts[0].Start:yyyy-MM-dd HH:mm:ss} → {bursts[^1].End:yyyy-MM-dd HH:mm:ss} UTC)" +
                    (inBursts < all.Count ? $", {all.Count} failures in total" : ""));
            }
            return findings;
        }
    }
}