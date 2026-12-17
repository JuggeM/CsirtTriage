using System.Text.RegularExpressions;

namespace CsirtTriage.Core;

/// <summary>
/// What a script is for, from its content (and its decoded content): reverse shell,
/// downloader, persistence, credential theft and so on. Used for the Type column of
/// SCRIPT findings and the per-host "Scripts by type" summary. A script can have several
/// types; they are listed most serious first. Nothing is executed.
/// </summary>
public static class ScriptClassifier
{
    public const string Webshell = "Webshell";
    public const string ReverseShell = "Reverse shell";
    public const string CredentialTheft = "Credential theft";
    public const string Ransomware = "Ransomware / destruction";
    public const string Miner = "Cryptominer";
    public const string Persistence = "Persistence";
    public const string DefenseEvasion = "Defense evasion";
    public const string LateralMovement = "Lateral movement";
    public const string Exfiltration = "Exfiltration";
    public const string Downloader = "Downloader";
    public const string Recon = "Reconnaissance";
    public const string Loader = "Obfuscated loader";
    public const string Unclassified = "Unclassified";

    /// <summary>The types in report order (most serious first).</summary>
    public static readonly string[] Order =
    {
        Webshell, ReverseShell, CredentialTheft, Ransomware, Miner, Persistence, DefenseEvasion,
        LateralMovement, Exfiltration, Downloader, Recon, Loader, Unclassified,
    };

    private const RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.Compiled;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(250);

    private static Regex Rx(string p) => new(p, Opt, Timeout);

    private static readonly (string Type, Regex Rx)[] Rules =
    {
        (Webshell, Rx(@"\b(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*(?:base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))|" +
                      @"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|Process\.Start\s*\(.*Request\s*[\[.]|cmd\.exe\s*/c.*Request\s*[\[.]")),
        (ReverseShell, Rx(@"/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^\n|;]*\s-[a-z]*[ec]\s|\bsocat\b[^\n]*exec:|\bbash\s+-i\s*>&|" +
                          @"socket\.socket\([^\n]*\)[\s\S]{0,400}?\.connect\(|Net\.Sockets\.TCPClient[\s\S]{0,400}?GetStream|" +
                          @"pty\.spawn|\bmkfifo\b[^\n]*\bnc\b|Invoke-PowerShellTcp|powercat")),
        (CredentialTheft, Rx(@"mimikatz|sekurlsa|lsadump|Invoke-Mimikatz|\blsass(?:\.exe|\.dmp)?\b|comsvcs(?:\.dll)?[^\n]*MiniDump|procdump[^\n]*lsass|" +
                             @"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|ntds\.dit|/etc/shadow|LaZagne|Rubeus|Invoke-Kerberoast|" +
                             @"kerberoast|DCSync|Get-GPPPassword|\bpypykatz\b|\.ssh/id_(?:rsa|ed25519|ecdsa)\b[^\n]*(?:cat|cp|curl|base64)")),
        (Ransomware, Rx(@"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete|bcdedit[^\n]*recoveryenabled\s+no|" +
                        @"cipher(?:\.exe)?\s+/w|Win32_ShadowCopy[^\n]*Delete|\bshred\s+-[a-z]*u|rm\s+-rf\s+/(?:\s|$|\*)|your files (?:have been|are) encrypted")),
        (Miner, Rx(@"stratum\+(?:tcp|ssl)://|\bxmrig\b|--donate-level|\bcpuminer\b|minexmr|nanopool|supportxmr|\bmoneroocean\b")),
        (Persistence, Rx(@"schtasks(?:\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask|\bsc(?:\.exe)?\s+create\b|New-Service\b|" +
                         @"CurrentVersion\\Run(?:Once)?\b|Start Menu\\Programs\\Startup|__EventFilter|CommandLineEventConsumer|" +
                         @"\bcrontab\b|/etc/cron|systemctl\s+enable|/etc/systemd/system/|/etc/rc\.local|authorized_keys|" +
                         @">>\s*~?/?\S*\.(?:bashrc|bash_profile|profile|zshrc)|/etc/ld\.so\.preload|useradd\b|net\s+user\s+\S+\s+\S+\s+/add")),
        (DefenseEvasion, Rx(@"Set-MpPreference[^\n]*-Disable|Add-MpPreference[^\n]*-Exclusion|AmsiUtils|amsiInitFailed|AmsiScanBuffer|" +
                            @"wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog|Remove-EventLog|netsh\s+advfirewall\s+set\s+\S+\s+state\s+off|" +
                            @"setenforce\s+0|iptables\s+-F|ufw\s+disable|history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|" +
                            @"rm\s+-[a-z]*f[a-z]*\s+/var/log/|>\s*/var/log/(?:auth|secure|syslog|messages|wtmp)|\btouch\s+-[a-z]*r\b|chattr\s+\+i")),
        (LateralMovement, Rx(@"\bpsexec(?:64)?(?:\.exe)?\b|Invoke-Command\s[^\n]*-ComputerName|Enter-PSSession|New-PSSession|wmic(?:\.exe)?\s[^\n]*/node:|" +
                             @"Invoke-WmiMethod[^\n]*-ComputerName|\bsshpass\b|Invoke-SMBExec|wmiexec|smbexec|crackmapexec|\bnetexec\b|evil-winrm")),
        (Exfiltration, Rx(@"\brclone\b[^\n]*(?:copy|sync|move)|curl\s[^\n]*(?:-T\s|--upload-file|-F\s*\S*=@|--data-binary\s+@)|" +
                          @"Invoke-RestMethod[^\n]*-InFile|UploadFile\(|megacmd|mega-put|transfer\.sh|\bftp\b[^\n]*\bput\b|" +
                          @"scp\s[^\n]*\s\S+@\S+:|Compress-Archive[\s\S]{0,300}?(?:UploadFile|Invoke-RestMethod|curl)")),
        (Downloader, Rx(@"DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b\s|Start-BitsTransfer|bitsadmin(?:\.exe)?\s[^\n]*/transfer|" +
                        @"certutil(?:\.exe)?\s[^\n]*-urlcache|\bcurl\s[^\n]*https?://|\bwget\s[^\n]*https?://|urllib\.request|urlopen\(|requests\.get\(|" +
                        @"Net\.WebClient|XMLHTTP|WinHttpRequest|msxml2\.serverxmlhttp")),
        (Recon, Rx(@"\bwhoami\b|\bnet(?:\.exe)?\s+(?:user|group|localgroup|view|share|accounts)\b|\bnltest\b|\bsysteminfo\b|ipconfig\s+/all|" +
                   @"Get-AD(?:User|Computer|Group|Domain)|\bAdFind\b|SharpHound|BloodHound|\bquser\b|\btasklist\b|\barp\s+-a\b|" +
                   @"\buname\s+-a\b|cat\s+/etc/passwd|\bifconfig\b|\bip\s+a(?:ddr)?\b|\bnetstat\s+-|\bid\s*(?:;|$)|\bnmap\b|\bmasscan\b")),
    };

    /// <summary>Recon commands are common in admin scripts; one alone is not enough.</summary>
    private const int ReconMinHits = 2;

    /// <summary>
    /// The types of a script, most serious first. <paramref name="decoded"/> is the
    /// <see cref="ScriptDecoder"/> output, when the script holds encoded content.
    /// Never empty: <see cref="Unclassified"/> when nothing matches.
    /// </summary>
    public static List<string> Classify(string text, ScriptDecoder.Result? decoded = null)
    {
        var body = decoded != null && decoded.Text.Length > 0 && decoded.Text != text ? text + "\n" + decoded.Text : text;
        if (body.Length > 400_000) body = body[..400_000];
        var types = new List<string>();
        foreach (var (type, rx) in Rules)
        {
            try
            {
                if (type == Recon)
                {
                    if (rx.Matches(body).Select(m => m.Value.ToLowerInvariant()).Distinct().Count() >= ReconMinHits) types.Add(type);
                }
                else if (rx.IsMatch(body)) types.Add(type);
            }
            catch (RegexMatchTimeoutException) { }
        }
        if (types.Count == 0 && decoded is { Strong: true }) types.Add(Loader);
        if (types.Count == 0) types.Add(Unclassified);
        return types;
    }

    /// <summary>The Type column text: "Reverse shell, Persistence".</summary>
    public static string Label(IEnumerable<string> types) => string.Join(", ", types);

    /// <summary>The types back from a Type column text (unknown parts are dropped).</summary>
    public static List<string> Parse(string label) =>
        label.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
             .Where(t => Order.Contains(t, StringComparer.OrdinalIgnoreCase)).ToList();

    public static int Rank(string type)
    {
        int i = Array.FindIndex(Order, t => t.Equals(type, StringComparison.OrdinalIgnoreCase));
        return i < 0 ? Order.Length : i;
    }
}
