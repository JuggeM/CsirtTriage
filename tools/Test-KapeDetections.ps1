<#
.SYNOPSIS
  Regression test: builds the synthetic case, runs KapeAnalyser headless and
  checks that the expected findings (and only those for the noise) appear.

.DESCRIPTION
  Uses tools\New-TestCase.ps1, so every detection the test case is built to
  trigger is checked here. Run it after changing a rule. Exit code 1 when a
  check fails.

.EXAMPLE
  dotnet build; .\tools\Test-Detections.ps1
#>
param(
    [string] $Exe = (Join-Path $PSScriptRoot '..\bin\Debug\net8.0-windows\KapeAnalyser.WPF.exe'),
    [string] $WorkFolder = (Join-Path ([IO.Path]::GetTempPath()) 'KapeAnalyserRegression')
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Exe)) { throw "Build first: $Exe not found." }

# Only ever delete a folder this script created
$marker = Join-Path $WorkFolder '.kape-regression'
if (Test-Path $WorkFolder) {
    if (-not (Test-Path $marker)) { throw "$WorkFolder exists and was not created by this script; choose another -WorkFolder." }
    Remove-Item $WorkFolder -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $WorkFolder | Out-Null
Set-Content -Path $marker -Value 'created by Test-Detections.ps1'

& (Join-Path $PSScriptRoot 'New-KapeTestCase.ps1') -CaseFolder $WorkFolder | Out-Null
# A .dll (the cross-platform CLI) runs through dotnet; an .exe runs directly
$runArgs = @('--case', $WorkFolder, '--name', 'Regression')
if ($Exe -like '*.dll') { $file = 'dotnet'; $runArgs = @($Exe) + $runArgs } else { $file = $Exe }
$p = Start-Process -FilePath $file -ArgumentList $runArgs -Wait -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $WorkFolder 'run.log')
if ($p.ExitCode -ne 0) { throw "KapeAnalyser exited with $($p.ExitCode); see $WorkFolder\run.log" }

$processed = Join-Path $WorkFolder 'Level2'   # results; KAPE output is in Processed\
$findings = Get-ChildItem $processed -Recurse -Filter Findings.csv | ForEach-Object { Import-Csv $_.FullName -Encoding UTF8 }
$summary = Get-Content (Join-Path $processed 'CaseSummary.txt') -Raw -Encoding UTF8
$arrow = [string][char]0x2192

$failed = 0
function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  PASS  $what" -ForegroundColor Green }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed++ }
}
function Expect($hostName, $severity, $source, $pattern) {
    $hit = $findings | Where-Object { $_.Host -eq $hostName -and $_.Severity -match "^($severity)$" -and $_.Source -eq $source -and $_.Text -match $pattern }
    Check ([bool]$hit) "$hostName $severity [$source] $pattern"
}
function ExpectNone($hostName, $source, $pattern) {
    $hit = $findings | Where-Object { $_.Host -eq $hostName -and $_.Source -eq $source -and $_.Text -match $pattern }
    Check (-not $hit) "no $hostName [$source] $pattern"
}

Write-Host "Findings: $($findings.Count) across $(@($findings | Select-Object -ExpandProperty Host -Unique).Count) host(s)"

Write-Host 'WS01 (RDP brute force, tools, exfiltration)'
Expect WS01 CRITICAL EVTX 'Brute force succeeded: CORP\\jdoe'
Expect WS01 HIGH EVTX 'Brute force: 30 failed logon\(s\) from external 203\.0\.113\.45.*peak 30 in 3 min'
ExpectNone WS01 EVTX 'Brute force.*10\.10\.5\.77'
Expect WS01 HIGH EVTX 'RDP logon for CORP\\svc_backup from this host''s own address 10\.10\.1\.21: likely tunnelled'
Expect WS01 HIGH EVTX 'RDP logon for CORP\\helpdesk from loopback 127\.0\.0\.1'
Expect WS01 HIGH EVTX 'RDP logon for CORP\\scanner from the default gateway 10\.10\.1\.1: RDP is port-forwarded'
ExpectNone WS01 EVTX 'RDP logon .*LOCAL'
ExpectNone WS01 EVTX 'RDP logon for CORP\\jdoe from (loopback|this host)'
Expect WS01 'HIGH|CRITICAL' EVTX 'SSH port forwarding / tunnel'
Expect FS01 HIGH EVTX 'RDP logon for CORP\\svc_sql from this host''s own address 10\.10\.1\.30 \(IP learned from other hosts\)'
$fsInfo = Get-Content (Join-Path $processed 'ORC_Server_FS01_20261101_120000\host.txt') -Raw
Check ($fsInfo -match 'IPs=10\.10\.1\.30' -and $fsInfo -match 'IpSource=10\.10\.1\.30=Kerberos 4768 / Kerberos 4769 for FS01\$ on DC01') "FS01 IP learned from DC01's Kerberos events ($(($fsInfo -split "`n" | Where-Object { $_ -like 'IpSource=*' })))"
$dcInfo = Get-Content (Join-Path $processed 'DC01\host.txt') -Raw
Check ($dcInfo -match '(?m)^IPs=10\.10\.1\.10\s*$' -and $dcInfo -match 'own machine account DC01\$') "DC01 IP only from its own machine account ($(($dcInfo -split "`n" | Where-Object { $_ -like 'IP*' }) -join ' | '))"
Check ($dcInfo -notmatch '10\.10\.9\.') 'DC01: RDP clients with WorkstationName DC01 are not its IPs'
ExpectNone DC01 EVTX 'RDP logon for CORP\\adm_ops from this host'
$wsInfo = Get-Content (Join-Path $processed 'WS01\host.txt') -Raw
Check ($wsInfo -match 'IPs=10\.10\.1\.21\s' -and $wsInfo -match '10\.10\.1\.21=registry') 'WS01 IP from the registry, nothing added'
Expect WS01 HIGH REGISTRY 'Port proxy rule: connections to 0\.0\.0\.0/3390 are forwarded to 10\.10\.1\.21/3389'
Expect WS01 CRITICAL PREFETCH 'MIMIKATZ'
Expect WS01 CRITICAL USNJRNL 'File deleted: mimikatz'
Expect WS01 CRITICAL AMCACHE 'rclone'
Expect WS01 CRITICAL EVTX 'Security event log cleared'
Expect WS01 HIGH EVTX 'Account created: WS01\\support'
Expect WS01 HIGH EVTX "added to group 'Administrators'"
Expect WS01 HIGH REGISTRY 'Defender exclusion'
Expect WS01 HIGH LNK 'Invoice\.lnk'
Expect WS01 'CRITICAL|HIGH' SRUM 'rclone\.exe sent 2\.1 GB'
Expect WS01 'CRITICAL|HIGH' SRUM 'Ran: rclone\.exe'
ExpectNone WS01 SRUM 'onedrive|chrome|svchost'
Expect WS01 HIGH EVTX 'RDP session from external IP 203\.0\.113\.45 as CORP\\jdoe lasted 42 min'
Expect WS01 HIGH EVTX 'WMI filter bound to consumer'
Expect WS01 HIGH EVTX 'WMI Command Line consumer created: SysUpdate'
Expect WS01 MEDIUM EVTX 'WMI event filter created: SysUpdate'
Expect WS01 HIGH EVTX 'Remote process via WMIC'
Expect WS01 HIGH SIGMA 'Sigma \(Hayabusa\): Windows Defender Exclusion Added'
ExpectNone WS01 SIGMA 'Logon \(Network\)'
Expect WS01 MEDIUM REGISTRY 'Outbound RDP from this host to 10\.10\.1\.30 as CORP\\jdoe'
Expect WS01 MEDIUM REGISTRY 'Network share mapped from this host: \\\\10\.10\.1\.30\\Finance'
Expect WS01 HIGH REGISTRY 'Admin share opened from this host: \\\\FS01\\C\$'
Expect WS01 MEDIUM REGISTRY 'USB storage device: SanDisk Ultra USB Device \(serial 4C530001234567\)'
Expect WS01 MEDIUM EVTX 'Removable disk connected: SanDisk Ultra \(serial 4C530001234567, 59\.6 GB\)'
Expect WS01 SUSPICIOUS EVTX 'unusual hour for this host: CORP\\support \(Interactive\) at 02:40'
ExpectNone WS01 EVTX 'unusual hour for this host: CORP\\jdoe'
Expect WS01 CRITICAL PSHISTORY 'PowerShell history \(jdoe\): PowerShell download-and-execute'
Expect WS01 HIGH PSHISTORY 'PowerShell history \(jdoe\): PowerShell history cleared or disabled'
Expect WS01 CRITICAL PSHISTORY 'PowerShell history \(jdoe\): rclone transfer'
ExpectNone WS01 PSHISTORY 'Get-ChildItem|Get-Process'
$iex = @($findings | Where-Object { $_.Host -eq 'WS01' -and $_.Text -match 'download-and-execute' -and $_.Source -eq 'PSHISTORY' })
Check ($iex.Count -eq 1 -and $iex[0].Count -eq '1') "history file in Processed\ and Decompressed\ read once (got $($iex.Count) finding(s), count $($iex[0].Count))"
Expect WS01 MEDIUM BROWSER 'Chrome \(jdoe\): File sharing \(exfiltration\): mega\.nz'
Expect WS01 HIGH BROWSER 'Chrome \(jdoe\): Raw IP address: 198\.51\.100\.7'
Expect WS01 HIGH BROWSER 'downloaded scan\.exe from 198\.51\.100\.7 \(Raw IP address\)'
Expect WS01 'CRITICAL|HIGH' BROWSER 'downloaded rclone-v1\.65-windows-amd64\.exe'
ExpectNone WS01 BROWSER 'example\.com|10\.10\.1\.30|invoice'
$hb = $findings | Where-Object { $_.Host -eq 'WS01' -and $_.Text -match 'Windows Defender Exclusion Added' } | Select-Object -First 1
Check ($hb -and $hb.TimeUtc -eq '2026-11-01 09:11:00') "Hayabusa +01:00 time converted to UTC (got $($hb.TimeUtc))"
$sessions = Import-Csv (Join-Path $processed 'WS01\Sessions.csv') -Encoding UTF8
$rdp = @($sessions | Where-Object { $_.LogonType -eq 'RemoteInteractive' -and $_.SourceIp -eq '203.0.113.45' })
Check ($rdp.Count -eq 2 -and ($rdp | Where-Object { $_.DurationMinutes -eq '42' -and $_.EndedBy -eq '4634' }) -and ($rdp | Where-Object { $_.EndedBy -eq 'RDP 23 logoff' })) "Sessions.csv: RDP session from 4624/4634 (42 min) and from LocalSessionManager (ended by 23)"
Check (@($sessions | Where-Object { $_.Id -eq '0x1A2B' -and $_.LogonType -eq 'Interactive' -and $_.EndedBy -eq '4634' }).Count -eq 1) 'Sessions.csv: local console session with logoff'
Check (@($sessions | Where-Object { $_.LogonType -eq 'Interactive' -and $_.DurationMinutes -eq '45' }).Count -eq 27) 'Sessions.csv: 27 baseline desk sessions of 45 min'

Write-Host 'FS01 (webshell, PsExec, ransomware prep)'
Expect FS01 CRITICAL EVTX 'Web server started a shell: w3wp\.exe started cmd\.exe'
Expect FS01 CRITICAL EVTX 'Shadow copies deleted'
Expect FS01 HIGH EVTX 'PSEXESVC'
Expect FS01 CRITICAL MFT 'ransom note'
Expect FS01 MEDIUM SIGMA 'Sigma \(Chainsaw\): Shadow Copy Deletion Using OS Utilities on FS01'
Expect FS01 CRITICAL USNJRNL "Mass rename to '\.lockfs': 150 file\(s\) in 5 folder\(s\)"
Expect FS01 HIGH USNJRNL 'Mass file changes: 1\d{3} files overwritten or renamed between 09:36 and 09:37 UTC'
ExpectNone FS01 USNJRNL "Mass rename to '\.tmp'"

Write-Host 'FS01 web server logs (IIS in Decompressed\, Tomcat in Processed\)'
Expect FS01 CRITICAL WEBLOG 'Webshell command from 203\.0\.113\.45: 2 request\(s\), served'
Expect FS01 CRITICAL WEBLOG 'Webshell POST from 203\.0\.113\.45'
Expect FS01 MEDIUM WEBLOG 'SQL injection from 198\.51\.100\.23 via sqlmap: 6 request\(s\), failed/blocked'
Expect FS01 MEDIUM WEBLOG 'Scanner sqlmap from 198\.51\.100\.23'
Expect FS01 MEDIUM WEBLOG 'Exchange ProxyShell'
Expect FS01 CRITICAL WEBLOG 'Web login brute force succeeded: 198\.51\.100\.99 got 200 on /manager/html after 15 failed'
Expect FS01 HIGH WEBLOG 'Tomcat manager deploy from 198\.51\.100\.99'
Expect FS01 CRITICAL WEBLOG 'Webshell command from 198\.51\.100\.99'
ExpectNone FS01 WEBLOG '10\.10\.1\.21'

Write-Host 'DC01 (domain attacks)'
Expect DC01 CRITICAL EVTX 'DCSync: CORP\\jdoe'
Expect DC01 MEDIUM EVTX 'Computer account EVILPC\$ created by jdoe'
Expect DC01 HIGH EVTX 'Kerberoasting'
Expect DC01 HIGH EVTX "support added to group 'Domain Admins'"
Expect DC01 HIGH EVTX 'Password spray: 12 account\(s\) tried from 10\.10\.1\.21 \(WS01\), 2 attempt\(s\) each'
Expect DC01 HIGH EVTX '6 accounts locked out'
Expect DC01 MEDIUM EVTX 'Account locked out: user01 \(caller WS01\)'
Expect FS01 MEDIUM EVTX 'Possible pass-the-hash: NTLM network logon with key length 0 for CORP\\jdoe from 10\.10\.1\.21 \(WS01\)'

Write-Host 'Case'
Check ($summary -match "WS01\s+$arrow FS01") 'lateral WS01 -> FS01'
Check ($summary -match "WS01\s+$arrow DC01") 'lateral WS01 -> DC01'
Check ($summary -notmatch "FS01\s+$arrow WS01") 'no reversed link FS01 -> WS01'
$hits = @(Import-Csv (Join-Path $processed 'WS01\IocHits.csv') -Encoding UTF8)
Check ($hits.Count -eq 6) "WS01 case IOC hits = 6 (got $($hits.Count))"
$c2 = @($hits | Where-Object { $_.Ioc -eq 'evil-c2.example' })
Check ($c2.Count -eq 1 -and $c2[0].Sources -match 'EVTX' -and $c2[0].Sources -match 'SCRIPT' -and $c2[0].Sample -match 'decoded') "case IOC found only inside an -EncodedCommand (sources: $($c2.Sources); sample: $($c2.Sample))"
$psUrl = @($hits | Where-Object { $_.Ioc -eq 'http://198.51.100.7/a.ps1' })
Check ($psUrl.Count -eq 1 -and $psUrl[0].Sources -match 'PSHISTORY') "case IOC found in PowerShell history (sources: $($psUrl.Sources))"
Check (Test-Path (Join-Path $processed 'WS01\QuickWins.rtf')) 'WS01 QuickWins.rtf written'

Write-Host 'Decoding'
function Row($hostName, $source, $pattern) { @($findings | Where-Object { $_.Host -eq $hostName -and $_.Source -eq $source -and ($_.Text + ' ' + $_.Detail) -match $pattern }) }
$r = Row WS01 EVTX 'download-and-execute \(decoded\)'
Check ($r.Count -gt 0 -and $r[0].Severity -eq 'CRITICAL' -and $r[0].Detail -match 'decoded \(base64 UTF-16LE \(-EncodedCommand\)\): .*DownloadString\(.http://evil-c2\.example/s\.ps1') "-EncodedCommand decoded: download cradle CRITICAL with the URL in the detail"
$r = Row WS01 EVTX 'Python reverse shell \(decoded\)'
Check ($r.Count -gt 0 -and $r[0].Severity -eq 'CRITICAL' -and $r[0].Detail -match 'base64 \(Python\) → zlib.*203\.0\.113\.45",4446') "python -c exec(zlib(b64)) decoded: reverse shell CRITICAL"
$r = Row WS01 PSHISTORY 'Compressed PowerShell payload'
Check ($r.Count -gt 0 -and $r[0].Detail -match 'FromBase64String → gzip.*dl\.badcdn\.example/p2\.ps1') "PowerShell history: base64 + gzip decoded"
$r = Row WS01 SCRIPT 'update\.ps1'
Check ($r.Count -gt 0 -and $r[0].Severity -match 'HIGH|CRITICAL' -and $r[0].Detail -match 'decoded.*schtasks /create' -and $r[0].Detail -match 'Invoke-WebRequest') "script file: [char] codes and -f format decoded ($($r.Severity))"
$r = Row WS01 SCRIPT 'help\.aspx'
Check ($r.Count -gt 0 -and $r[0].Severity -eq 'CRITICAL' -and $r[0].Text -match 'Webshell') 'web page with webshell code in inetpub\wwwroot'
$r = Row WS01 SCRIPT 'cleanup\.bat'
Check ($r.Count -gt 0 -and $r[0].Severity -eq 'SUSPICIOUS') 'harmless script in Temp listed as SUSPICIOUS only'
Write-Host 'Script types'
foreach ($t in @(@('update\.ps1', 'Persistence, Downloader'), @('help\.aspx', 'Webshell'), @('cleanup\.bat', 'Unclassified'))) {
    $r = Row WS01 SCRIPT $t[0]
    Check ($r.Count -gt 0 -and $r[0].Category -eq $t[1]) "script type of $($t[0]): $($t[1]) (got '$($r.Category)')"
}
Write-Host 'Script types from EVTX'
$r = Row WS01 EVTX 'cmd\.exe by CORP\\svc_sql \(Sysmon 1\)'
Check ($r.Count -eq 1 -and $r[0].Category -eq 'Credential theft' -and $r[0].Text -match 'web server started a shell: sqlservr\.exe') "Sysmon 1: sqlservr.exe -> cmd /c powershell -enc (reg save hklm\sam) = Credential theft (got '$($r.Category)')"
$r = Row WS01 EVTX '^PowerShell script block: .*\(zzsys\.ps1\) \[2 parts\]'
Check ($r.Count -eq 1 -and $r[0].Category -eq 'Reverse shell') "4104 in two parts joined: zzsys.ps1 = Reverse shell (got '$($r.Category)')"
$r = @($findings | Where-Object { $_.Host -eq 'WS01' -and $_.Source -eq 'EVTX' -and $_.Detail -match '^python\.exe -c' })
Check ($r.Count -eq 1 -and $r[0].Category -eq 'Reverse shell') "4688: python -c exec(zlib(b64)) = Reverse shell (got '$($r.Category)')"
$scripts = [regex]::Match($summary, '(?s)SCRIPTS BY TYPE.*?\n\s*\n').Value
Check ($scripts -match 'WS01 \(KAPE\)' -and $scripts -match 'Webshell\s+1 script\(s\)\s+CRITICAL\s+inetpub.wwwroot.help\.aspx' -and $scripts -match 'Persistence\s+1 script' -and $scripts -match 'Unclassified\s+1 script\(s\)\s+SUSPICIOUS') 'case summary: scripts by type for WS01'
Check ($scripts -match 'Credential theft\s+1 script\(s\)\s+CRITICAL\s+"C:\\WINDOWS\\system32\\cmd\.exe" /c powershell' -and $scripts -match 'Reverse shell\s+2 script\(s\).*zzsys\.ps1') 'case summary: EVTX command lines and script blocks under their types'
$disc = Get-Content (Join-Path $processed 'iocs_discovered.txt') -Raw -Encoding UTF8
Check ($disc -match 'dl\.badcdn\.example') 'domain only seen decoded goes to iocs_discovered.txt'

Write-Host 'Layout'

$kapeOut = Join-Path $WorkFolder 'Processed'
Check (@(Get-ChildItem $processed -Directory).Count -eq 3) 'three host folders in Level2\'
Check (-not (Test-Path (Join-Path $kapeOut 'CaseSummary.txt'))) 'nothing written into the KAPE output root (Processed\)'
Check (-not (Get-ChildItem $kapeOut -Recurse -Filter 'Findings.csv')) 'no results inside Processed\'

if ($failed -gt 0) { Write-Host "$failed check(s) failed. Output kept in $WorkFolder" -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
