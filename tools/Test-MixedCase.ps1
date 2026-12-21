<#
.SYNOPSIS
  Regression test for a case with both UAC and KAPE collections, analysed in
  parallel, plus a Microsoft 365 audit log export: one case summary across
  Linux and Windows hosts and the M365 tenant, an ORC
  collection still waiting for KAPE, and re-analysis keeping earlier results.

.EXAMPLE
  dotnet build; .\tools\Test-MixedCase.ps1 -Exe src\CsirtTriage.Cli\bin\Debug\net8.0\csirttriage.dll
#>
param(
    [Parameter(Mandatory)] [string] $Exe,
    [string] $WorkFolder = (Join-Path ([IO.Path]::GetTempPath()) 'MixedRegression')
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Exe)) { throw "Build first: $Exe not found." }

$marker = Join-Path $WorkFolder '.mixed-regression'
if (Test-Path $WorkFolder) {
    if (-not (Test-Path $marker)) { throw "$WorkFolder exists and was not created by this script; choose another -WorkFolder." }
    Remove-Item -LiteralPath $WorkFolder -Recurse -Force
}
& (Join-Path $PSScriptRoot 'New-UacTestCase.ps1') -Path $WorkFolder | Out-Null
& (Join-Path $PSScriptRoot 'New-KapeTestCase.ps1') -CaseFolder $WorkFolder 3>$null | Out-Null
& (Join-Path $PSScriptRoot 'New-M365TestCase.ps1') -CaseFolder $WorkFolder | Out-Null
Set-Content -Path $marker -Value 'created by Test-MixedCase.ps1'
Copy-Item (Join-Path $PSScriptRoot 'example-iocs.txt') (Join-Path $WorkFolder 'iocs.txt') -Force
# String IOCs: a command-line switch on Windows and Linux, and one that must not match (--transfer is not --transfers)
Add-Content -Path (Join-Path $WorkFolder 'iocs.txt') -Value "--transfers  # rclone tuning`n--pool  # miner`n--transfer  # must not match`nstring:remote:loot  # only in PowerShell history"
# An ORC collection the processing script hasn't handled yet
New-Item -ItemType Directory -Force (Join-Path $WorkFolder 'Decompressed/ORC_WorkStation_WS99_20261103_080000/Windows') | Out-Null

function Run([string[]] $extra, [string] $logName) {
    $runArgs = @('--case', $WorkFolder, '--name', 'Mixed') + $extra
    if ($Exe -like '*.dll') { $file = 'dotnet'; $runArgs = @($Exe) + $runArgs } else { $file = $Exe }
    $log = Join-Path $WorkFolder $logName
    $p = Start-Process -FilePath $file -ArgumentList $runArgs -Wait -PassThru -NoNewWindow -RedirectStandardOutput $log
    return @{ Code = $p.ExitCode; Log = (Get-Content $log -Raw -Encoding UTF8) }
}

$failed = 0
function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  PASS  $what" } else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed++ }
}

Write-Host 'Scan'
$list = (Run @('--list') 'list.log').Log
Check ($list -match 'ORC_WorkStation_WS99_20261103_080000\s+WS99\s+KAPE.*Waiting for KAPE') 'ORC collection without KAPE output: waiting'
Check ($list -match 'WS01\s+WS01\s+KAPE.*KAPE output ready') 'KAPE host ready'
Check ($list -match 'uac-web01-linux-20261101\s+web01\s+UAC.*Not extracted') 'UAC archive not extracted'
Check ($list -match 'uac-mail01-linux-20261104\s+mail01\s+UAC.*Analysed') 'UAC collection already analysed'
Check ($list -match '(?m)^M365\s+M365\s+M365.*Audit log ready') 'M365 audit log export ready'

Write-Host 'Parallel run'
$run = Run @('--parallel', '4') 'run.log'
Check ($run.Code -eq 3) "exit code 3, one failed collection (got $($run.Code))"
Check ($run.Log -match 'Running 9 collection\(s\), up to 4 at a time') 'nine collections selected (mail01 already analysed)'
Check ($run.Log -match 'Run finished: 8 analysed, 1 failed, 0 cancelled') 'eight analysed, the corrupt archive failed'
$level2 = Join-Path $WorkFolder 'Level2'
$infos = Get-ChildItem $level2 -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'host.txt') } |
    ForEach-Object { Get-Content (Join-Path $_.FullName 'host.txt') -Raw }
Check (@($infos | Where-Object { $_ -match 'Kind=UAC' }).Count -eq 4) 'four UAC collections in Level2\'
Check (@($infos | Where-Object { $_ -match 'Kind=KAPE' }).Count -eq 3) 'three KAPE collections in Level2\'
Check (@($infos | Where-Object { $_ -match 'Kind=M365' }).Count -eq 1) 'one M365 collection in Level2\'

Write-Host 'One case across Linux, Windows and Microsoft 365'
$summary = Get-Content (Join-Path $level2 'CaseSummary.txt') -Raw -Encoding UTF8
Check ($summary -match 'Hosts: 8') 'case summary covers all eight hosts (seven machines and the tenant)'
$multi = ($summary -split "`n" | Where-Object { $_ -match '203\.0\.113\.45\s+EXTERNAL' }) -join ' '
Check ($multi -match 'corp\.example' -and $multi -match 'web01' -and $multi -match 'WS01') "attacker IP 203.0.113.45 linked across the tenant, Linux and Windows ($($multi.Trim()))"
foreach ($h in 'web01', 'db01', 'WS01', 'DC01', 'FS01', 'corp\.example') { Check ($summary -match "(?m)^\s+$h\s+\d+") "$h ranked in the case summary" }
$caseFindings = @(Import-Csv (Join-Path $level2 'CaseFindings.csv') -Encoding UTF8)

Write-Host 'Lateral movement drawing'
$svgPath = Join-Path $level2 'LateralMovement.svg'
Check (Test-Path $svgPath) 'Level2\LateralMovement.svg written'
$svg = if (Test-Path $svgPath) { Get-Content $svgPath -Raw -Encoding UTF8 } else { '' }
foreach ($edge in @(
        @('203.0.113.45 → WS01: RDP (interactive)', '#D55E00'),
        @('203.0.113.45 → web01: SSH', '#E69F00'),
        @('203.0.113.45 → corp.example: Cloud sign-in', '#56B4E9'),
        @('WS01 → DC01: Network logon', '#0072B2'),
        @('WS01 → FS01: Admin share', '#CC79A7'),
        @('file01 → web01: File copy / share', '#009E73'))) {
    $rx = '<title>' + [regex]::Escape($edge[0]) + '[^<]*</title><path [^>]*stroke="' + $edge[1] + '"'
    Check ($svg -match $rx) "drawing: $($edge[0]) in $($edge[1])"
}
Check ($svg -match 'Source outside the case' -and $svg -match 'Microsoft 365') 'drawing legend names host types'
Check (@($caseFindings | Where-Object Source -eq 'EVTX').Count -gt 0 -and @($caseFindings | Where-Object Source -eq 'AUTH').Count -gt 0 -and @($caseFindings | Where-Object Source -like 'M365-*').Count -gt 0) 'CaseFindings.csv has Windows, Linux and M365 findings'

Write-Host 'String IOCs'
$wsHits = @(Import-Csv (Join-Path $level2 'WS01/IocHits.csv') -Encoding UTF8)
$webHits = @(Get-ChildItem $level2 -Directory -Filter 'uac-web01*' | ForEach-Object { Import-Csv (Join-Path $_.FullName 'IocHits.csv') -Encoding UTF8 })
Check (@($wsHits | Where-Object { $_.Ioc -eq '--transfers' }).Count -eq 1) 'string IOC --transfers found on WS01 (rclone command line)'
Check (@($webHits | Where-Object { $_.Ioc -eq '--pool' }).Count -eq 1) 'string IOC --pool found on web01 (miner cron job)'
$psHit = @($wsHits | Where-Object { $_.Ioc -eq 'remote:loot' })
Check ($psHit.Count -eq 1 -and $psHit[0].Sources -eq 'PSHISTORY' -and $psHit[0].Hits -eq '1') "string IOC found only in PowerShell history, two copies of the file counted once (hits $($psHit.Hits), $($psHit.Sources))"
Check (@($wsHits + $webHits | Where-Object { $_.Ioc -eq '--transfer' }).Count -eq 0) 'string IOC --transfer does not match --transfers'

Write-Host 'Case tracker workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$xlsx = [IO.Compression.ZipFile]::OpenRead((Join-Path $level2 'CaseTracker.xlsx'))
function SheetRows([string] $part) {
    $xml = (New-Object IO.StreamReader ($xlsx.GetEntry($part).Open())).ReadToEnd()
    foreach ($row in [regex]::Matches($xml, '(?s)<x:row[^>]*>(.*?)</x:row>')) {
        ,@([regex]::Matches($row.Groups[1].Value, '(?s)<x:c[^>]*>(.*?)</x:c>') | ForEach-Object { $_.Groups[1].Value -replace '<[^>]+>', '' })
    }
}
$book = (New-Object IO.StreamReader ($xlsx.GetEntry('xl/workbook.xml').Open())).ReadToEnd()
Check ($book -match 'name="Hosts"' -and $book -match 'name="M365"') 'CaseTracker.xlsx has a Hosts and an M365 sheet'
$hostRows = @(SheetRows 'xl/worksheets/sheet1.xml' | Select-Object -Skip 1)
$m365Rows = @(SheetRows 'xl/worksheets/sheet2.xml' | Select-Object -Skip 1)
$scriptHeader = @(SheetRows 'xl/worksheets/sheet3.xml' | Select-Object -First 1)
$scriptRows = @(SheetRows 'xl/worksheets/sheet3.xml' | Select-Object -Skip 1)
$xlsx.Dispose()
Check ($book -match 'name="Scripts"' -and ($scriptHeader[0] -join '|') -match '\|Script\|Script type\|Severity\|') 'CaseTracker.xlsx has a Scripts sheet (Script, Script type, Severity)'
foreach ($e in @(@('WS01', 'update\.ps1$', 'Persistence, Downloader', 'HIGH'), @('WS01', 'help\.aspx$', 'Webshell', 'CRITICAL'),
                 @('WS01', 'cleanup\.bat$', 'Unclassified', 'SUSPICIOUS'), @('web01', '^/tmp/\.update\.sh$', 'Reverse shell', 'HIGH'),
                 @('web01', '^/tmp/run\.py$', 'Downloader', 'HIGH'))) {
    $hit = @($scriptRows | Where-Object { $_[2] -eq $e[0] -and $_[4] -match $e[1] -and $_[5] -eq $e[2] -and $_[6] -eq $e[3] })
    Check ($hit.Count -eq 1) "Scripts sheet: $($e[0]) $($e[1]) = $($e[2]) ($($e[3]))"
}
Check (@($scriptRows | Where-Object { $_[2] -eq 'WS01' -and $_[1] -eq 'KAPE: EVTX Sysmon 1' -and $_[4] -match '^"C:\\WINDOWS\\system32\\cmd\.exe" /c powershell -nop -w hidden -enc' -and $_[5] -eq 'Credential theft' }).Count -eq 1) 'Scripts sheet: Sysmon 1 command line from EVTX, Credential theft'
Check (@($scriptRows | Where-Object { $_[2] -eq 'WS01' -and $_[1] -eq 'KAPE: EVTX 4104' -and $_[4] -eq 'zzsys.ps1' -and $_[5] -eq 'Reverse shell' -and $_[9] -match 'Time UTC \(event\)' }).Count -eq 1) 'Scripts sheet: 4104 script block from EVTX, Reverse shell'
Check (@($hostRows | Where-Object { $_[2] -eq 'WS01' -and $_[4] -match 'help\.aspx' -and $_[12] -match 'Script type: Webshell' }).Count -eq 1) 'Hosts sheet: script rows carry the script type in Notes'
Check (@($hostRows | Where-Object { $_[2] -eq 'web01' -and $_[1] -like 'UAC: *' }).Count -gt 0) 'Hosts sheet: Linux rows labelled UAC'
Check (@($hostRows | Where-Object { $_[2] -eq 'WS01' -and $_[1] -like 'KAPE: *' }).Count -gt 0) 'Hosts sheet: Windows rows labelled KAPE'
Check (@($hostRows | Where-Object { $_[2] -eq 'web01' -and $_[1] -like 'KAPE: *' }).Count -eq 0) 'Hosts sheet: no Linux row labelled KAPE'
Check (@($hostRows | Where-Object { $_[2] -eq 'corp.example' }).Count -eq 0) 'Hosts sheet: no M365 rows'
Check (@($m365Rows | Where-Object { $_[1] -like 'M365: *' -and $_[2] -eq 'corp.example' }).Count -eq $m365Rows.Count -and $m365Rows.Count -gt 0) "M365 sheet: $($m365Rows.Count) rows, all from the tenant"
Check (@($m365Rows | Where-Object { $_[6] -like 'Sign-in from a new country for jdoe*' -and $_[3] -eq 'jdoe@corp.example' -and $_[4] -eq '203.0.113.45' -and $_[5] -like 'Amsterdam*NL' }).Count -eq 1) 'M365 sheet: account, source IP and location filled in'
Check (@($m365Rows | Where-Object { $_[6] -like 'Impossible travel for jdoe*' -and $_[4] -eq '203.0.113.45' }).Count -eq 1) 'M365 sheet: impossible travel points to the new IP, not the usual one'

Write-Host 'Re-analyse keeps earlier results'
$re = Run @('--only', 'WS01,uac-web01-linux-20261101') 'rerun.log'
Check ($re.Code -eq 0) "re-run exit code 0 (got $($re.Code))"
$previous = Join-Path $level2 '_previous'
Check (@(Get-ChildItem $previous -Directory -Filter 'WS01-*').Count -eq 1) 'earlier WS01 results moved to Level2\_previous'
Check (@(Get-ChildItem $previous -Directory -Filter 'uac-web01-linux-20261101-*').Count -eq 1) 'earlier web01 results moved to Level2\_previous'
Check (Test-Path (Join-Path $level2 'WS01/.processed')) 'WS01 analysed again'
$summary2 = Get-Content (Join-Path $level2 'CaseSummary.txt') -Raw -Encoding UTF8
Check ($summary2 -match 'Hosts: 8') '_previous is not counted as a host'

if ($failed -gt 0) { Write-Host "$failed check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.'
