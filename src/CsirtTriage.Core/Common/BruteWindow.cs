namespace CsirtTriage.Core;

/// <summary>A run of failed logons: at least the threshold within the time window.</summary>
public sealed record Burst(DateTime Start, DateTime End, int Count)
{
    public string Span => (End - Start) switch
    {
        var d when d.TotalMinutes < 1 => $"{Math.Max(1, (int)Math.Round(d.TotalSeconds))} s",
        var d when d.TotalHours < 2 => $"{(int)Math.Round(d.TotalMinutes)} min",
        var d => FormattableString.Invariant($"{d.TotalHours:0.#} h"),
    };
}

/// <summary>
/// Brute force time window shared by the Windows, Linux, web and M365 analysers.
/// A source counts as brute force when it has at least <c>threshold</c> failures
/// within <c>windowMinutes</c>; failures spread thinly over days do not. A success
/// counts as "brute force succeeded" only when it comes during a burst or within
/// one window after it ends. A window of 0 turns the window off (all failures count).
/// </summary>
public static class BruteWindow
{
    public const int DefaultMinutes = 10;

    /// <summary>
    /// The bursts in <paramref name="times"/>: every stretch where a sliding window
    /// holds at least <paramref name="threshold"/> failures, overlapping stretches merged.
    /// </summary>
    public static List<Burst> Find(IEnumerable<DateTime> times, int threshold, int windowMinutes)
    {
        var t = times.ToList();
        t.Sort();
        threshold = Math.Max(1, threshold);
        var result = new List<Burst>();
        if (t.Count < threshold) return result;
        if (windowMinutes <= 0)
        {
            result.Add(new Burst(t[0], t[^1], t.Count));
            return result;
        }

        var window = TimeSpan.FromMinutes(windowMinutes);
        int start = -1, end = -1, i = 0;
        for (int j = 0; j < t.Count; j++)
        {
            while (t[j] - t[i] > window) i++;
            if (j - i + 1 < threshold) continue;
            if (start >= 0 && i <= end) end = j;      // overlaps the current burst
            else
            {
                if (start >= 0) result.Add(new Burst(t[start], t[end], end - start + 1));
                start = i; end = j;
            }
        }
        if (start >= 0) result.Add(new Burst(t[start], t[end], end - start + 1));
        return result;
    }

    /// <summary>Same as <see cref="Find(IEnumerable{DateTime}, int, int)"/>; untimed failures only count when none has a time.</summary>
    public static List<Burst> Find(IReadOnlyCollection<DateTime?> times, int threshold, int windowMinutes)
    {
        var timed = times.Where(x => x.HasValue).Select(x => x!.Value).ToList();
        if (timed.Count == 0 && times.Count >= Math.Max(1, threshold))
            return new List<Burst> { new(DateTime.MinValue, DateTime.MinValue, times.Count) };
        return Find(timed, threshold, windowMinutes);
    }

    /// <summary>
    /// The burst a success at <paramref name="success"/> belongs to: it started before the
    /// success and ended no more than one window before it. Null when there is none.
    /// </summary>
    public static Burst? Before(IEnumerable<Burst> bursts, DateTime? success, int windowMinutes)
    {
        if (success == null) return null;
        var s = success.Value;
        var grace = windowMinutes <= 0 ? TimeSpan.MaxValue : TimeSpan.FromMinutes(windowMinutes);
        return bursts.Where(b => b.Start <= s && (b.End == DateTime.MinValue || s - b.End <= grace || b.End >= s))
                     .OrderByDescending(b => b.Start).FirstOrDefault();
    }

    /// <summary>Failures in the burst up to and including <paramref name="at"/>.</summary>
    public static int CountUntil(IEnumerable<DateTime> times, Burst b, DateTime at)
        => times.Count(x => x >= b.Start && x <= b.End && x <= at);

    /// <summary>"within 10 min" text for finding lines; empty when the window is off.</summary>
    public static string WindowText(int windowMinutes) => windowMinutes > 0 ? $" within {windowMinutes} min" : "";
}
