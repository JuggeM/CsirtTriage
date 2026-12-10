using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Uac
{
    /// <summary>
    /// Web login brute force, accumulated across all web log files of a collection.
    ///
    /// Counted as a failed attempt:
    ///   • a POST to a login endpoint that is NOT a redirect — most web apps
    ///     (WordPress included) answer a wrong password with 200 and the form again;
    ///   • any 401/403 on a login or admin endpoint (HTTP basic auth, WAF denials).
    /// Counted as a success:
    ///   • a 302/303 answer to a login POST (the app redirects after a good login),
    ///     or a 2xx on an endpoint that previously only returned 401/403.
    /// xmlrpc.php POSTs are counted as attempts (system.multicall brute force)
    /// but never as success, since they always return 200.
    /// </summary>
    public class WebBruteForceDetector
    {
        private readonly int _threshold;
        private readonly int _window;
        private readonly Dictionary<string, IpState> _states = new();

        // Form login endpoints: POST = one password attempt
        private static readonly Regex LoginPost = new(
            @"/(?:wp-login\.php|xmlrpc\.php|login(?:\.php)?|signin|sign-in|logon|auth(?:/login|/session|/token)?|" +
            @"user/login|account/login|admin/login|administrator/index\.php|session|oauth/token|api/(?:v\d+/)?(?:auth|login|token))(?:$|[/?#])",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        // Endpoints where 401/403 means a denied login (basic auth, admin panels)
        private static readonly Regex ProtectedEndpoint = new(
            @"/(?:wp-admin|admin|administrator|manager/html|phpmyadmin|adminer|webmin|cpanel|webmail|roundcube|zabbix|nagios|login|signin|api/)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        /// <param name="threshold">Failed attempts from one IP before it is reported (default 10).</param>
        /// <param name="windowMinutes">The failures must fall within this many minutes (0 = no window).</param>
        public WebBruteForceDetector(int threshold = 10, int windowMinutes = BruteWindow.DefaultMinutes)
        {
            _threshold = threshold < 1 ? 10 : threshold;
            _window = Math.Max(0, windowMinutes);
        }

        public void Track(string ip, string uri, string method,
                          string status, string agent, DateTime timestamp)
        {
            if (!int.TryParse(status, out int code)) return;
            var path = (uri ?? string.Empty).Split('?')[0];
            bool isPost = string.Equals(method, "POST", StringComparison.OrdinalIgnoreCase);
            bool loginPost = isPost && LoginPost.IsMatch(path);
            bool isXmlRpc = path.EndsWith("xmlrpc.php", StringComparison.OrdinalIgnoreCase);
            bool protectedHit = ProtectedEndpoint.IsMatch(path);
            if (!loginPost && !protectedHit) return;

            if (!_states.TryGetValue(ip, out var s))
                _states[ip] = s = new IpState();

            bool failed =
                (loginPost && !(code is 301 or 302 or 303) && !(isXmlRpc && code >= 500))
                || ((code is 401 or 403) && protectedHit);

            if (failed)
            {
                s.Failures++;
                s.Times.Add(timestamp);
                s.Endpoints.Add(path);
                if (s.FirstFailure == default || timestamp < s.FirstFailure) s.FirstFailure = timestamp;
                if (timestamp > s.LastFailure) s.LastFailure = timestamp;
                if (!string.IsNullOrWhiteSpace(agent)) s.Agents.Add(agent);
                return;
            }

            // Candidate successes; GetFindings keeps the first that follows a burst of failures
            bool success = !isXmlRpc && s.Failures > 0 && s.Successes.Count < 500 && (
                (loginPost && code is 302 or 303) ||
                (code is >= 200 and < 300 && protectedHit && s.Endpoints.Contains(path)));
            if (success) s.Successes.Add((timestamp, path, code));
        }

        /// <summary>Finished QuickWins finding lines ("[WEB] [SEVERITY] [time] …").</summary>
        public List<string> GetFindings()
        {
            var findings = new List<(int Rank, string Line)>();

            foreach (var (ip, s) in _states.Where(kv => kv.Value.Failures >= _threshold))
            {
                var endpoints = string.Join(", ", s.Endpoints.Take(5)) +
                                (s.Endpoints.Count > 5 ? $" (+{s.Endpoints.Count - 5} more)" : "");
                var agent = s.Agents.Count == 0 ? "" : $" | user agent: {s.Agents.First()}" +
                            (s.Agents.Count > 1 ? $" (+{s.Agents.Count - 1} more)" : "");

                var bursts = BruteWindow.Find(s.Times, _threshold, _window);
                if (bursts.Count == 0) continue;
                int inBursts = bursts.Sum(x => x.Count);
                var peak = bursts.MaxBy(x => x.Count)!;
                var ok = s.Successes.OrderBy(x => x.Time).Select(x => (x, Burst: BruteWindow.Before(bursts, x.Time, _window)))
                                    .FirstOrDefault(x => x.Burst != null);
                if (ok.Burst != null)
                {
                    int before = BruteWindow.CountUntil(s.Times, ok.Burst, ok.x.Time);
                    findings.Add((0,
                        $"[WEB] [CRITICAL] [{ok.x.Time:yyyy-MM-dd HH:mm:ss} UTC] Web login brute force succeeded: " +
                        $"{ip} got {ok.x.Code} on {ok.x.Path} after {before} failed attempt(s) " +
                        $"in {new Burst(ok.Burst.Start, ok.x.Time, before).Span} | endpoints: {endpoints}{agent}"));
                }
                else
                {
                    findings.Add((1,
                        $"[WEB] [HIGH] [{bursts[0].Start:yyyy-MM-dd HH:mm:ss} → {bursts[^1].End:yyyy-MM-dd HH:mm:ss} UTC] " +
                        $"Web login brute force: {ip} made {inBursts} failed attempt(s), peak {peak.Count} in {peak.Span}, no success seen after a burst " +
                        $"| endpoints: {endpoints}{agent}" + (inBursts < s.Failures ? $" | {s.Failures} failures in total" : "")));
                }
            }

            return findings.OrderBy(f => f.Rank).ThenBy(f => f.Line, StringComparer.Ordinal).Select(f => f.Line).ToList();
        }

        private sealed class IpState
        {
            public int Failures;
            public DateTime FirstFailure, LastFailure;
            public HashSet<string> Endpoints { get; } = new(StringComparer.OrdinalIgnoreCase);
            public HashSet<string> Agents { get; } = new(StringComparer.Ordinal);
            public List<DateTime> Times { get; } = new();
            public List<(DateTime Time, string Path, int Code)> Successes { get; } = new();
        }
    }
}
