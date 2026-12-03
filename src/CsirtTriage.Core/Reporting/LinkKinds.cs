using System.Text.RegularExpressions;

namespace CsirtTriage.Core.Reporting;

/// <summary>How one host reached another: the type of a lateral movement link, for its colour in the drawing.</summary>
public static class LinkKinds
{
    public const string Rdp = "RDP (interactive)";
    public const string Ssh = "SSH";
    public const string Network = "Network logon";
    public const string AdminShare = "Admin share";
    public const string Exec = "Remote execution";
    public const string Copy = "File copy / share";
    public const string Creds = "Explicit credentials";
    public const string Cloud = "Cloud sign-in";
    public const string Other = "Other evidence";

    /// <summary>In legend order.</summary>
    public static readonly string[] All = { Rdp, Ssh, Network, AdminShare, Exec, Copy, Creds, Cloud, Other };

    /// <summary>From a Logons.csv row: LogonType and Via.</summary>
    public static string FromLogon(string logonType, string via) => logonType switch
    {
        "RemoteInteractive" => Rdp,
        "SSH" => Ssh,
        "AdminShare" => AdminShare,
        "Network" or "NetworkCleartext" => Network,
        "NewCredentials" => Creds,
        "M365" => Cloud,
        _ when via.StartsWith("RDP", StringComparison.OrdinalIgnoreCase) => Rdp,
        _ when via.Contains("sshd", StringComparison.OrdinalIgnoreCase) => Ssh,
        _ => Other,
    };

    private static readonly Regex ExecRx = new(
        @"\bpsexe(?:c|svc)|\bpaexec\b|\bwmic\b.*?/node|\bwmiexec|\bsmbexec|\batexec|\bdcomexec|\bwinrm\b|\bwinrs\b|Invoke-Command|Enter-PSSession|\bschtasks\b.*?\s/s\s|\bsc(?:\.exe)?\s+\\\\",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex RdpRx = new(@"\bRDP\b|\bmstsc\b|Terminal Server Client|\b1149\b|RemoteInteractive", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SshRx = new(@"\bssh\b|SSH→|\bsshd\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex AdminShareRx = new(@"\\\\[^\\\s]+\\(?:ADMIN|IPC|[A-Z])\$|admin share", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex CopyRx = new(@"\bscp\b|\brsync\b|\bCopied to\b|\bshare\b|\\\\[^\\\s]+\\", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>From a finding's text: remote execution, RDP, SSH, admin share, file copy or share, else other.</summary>
    public static string FromText(string text) =>
        ExecRx.IsMatch(text) ? Exec
        : RdpRx.IsMatch(text) ? Rdp
        : AdminShareRx.IsMatch(text) ? AdminShare
        : CopyRx.IsMatch(text) ? Copy
        : SshRx.IsMatch(text) ? Ssh
        : Other;

    /// <summary>Line colour (Okabe-Ito palette, readable for colour-blind readers) and whether it is dashed.</summary>
    public static (string Color, bool Dashed) Style(string kind) => kind switch
    {
        Rdp => ("#D55E00", false),
        Ssh => ("#E69F00", false),
        Network => ("#0072B2", false),
        AdminShare => ("#CC79A7", false),
        Exec => ("#222222", false),
        Copy => ("#009E73", false),
        Creds => ("#56B4E9", true),
        Cloud => ("#56B4E9", false),
        _ => ("#8C8C8C", true),
    };
}
