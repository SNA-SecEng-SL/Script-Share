<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) IOC triage. Read-only. Run elevated on server flagged by 
    NemesIISExposureCheck.

.DESCRIPTION
    Answers three questions for a server that tripped the IIS log IOC in Get-NemesIISExposure.ps1:
      1. What were the matching requests: pattern, status code, source IP, time?
      2. Did they land before or after the patch and the IIS worker restart?
      3. Is there any sign one succeeded: o_*.txt files, changed web files,
         processes started by w3wp?
    IIS log times are UTC. File, hotfix and process times are local.

.NOTES
    Internal v0.2 rapid IoC triage checker. 
#>
param(
    [string]  $LogRoot = "$env:SystemDrive\inetpub\logs\LogFiles",
    [datetime]$Since   = '2026-12-07'
)

$patterns = 'aspnet_webadmin', '/o_[a-z0-9]{6}\.txt', 'HttpContext\.Current\.Response', '#Const\+P=1'
function Show($obj) { $obj | Out-String -Width 300 }

# --- 1. Parse matching log lines into fields (opened ReadWrite-shared so live logs work) ---
$rows = foreach ($f in Get-ChildItem $LogRoot -Recurse -Filter *.log -ErrorAction SilentlyContinue |
                      Where-Object LastWriteTime -ge $Since) {
    $fields = $null; $n = 0
    $sr = [IO.StreamReader]::new([IO.FileStream]::new($f.FullName, 'Open', 'Read', 'ReadWrite'))
    try {
        while ($null -ne ($line = $sr.ReadLine())) {
            $n++
            if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim() -split ' '; continue }
            if ($line.StartsWith('#') -or -not $fields) { continue }
            $hit = $patterns | Where-Object { $line -match $_ } | Select-Object -First 1
            if (-not $hit) { continue }
            $v = $line -split ' '
            $o = [ordered]@{ File = "$($f.Directory.Name)\$($f.Name)"; Line = $n; Pattern = $hit }
            for ($i = 0; $i -lt $fields.Count; $i++) { $o[$fields[$i]] = $v[$i] }
            [pscustomobject]$o
        }
    } finally { $sr.Close() }
}

"== $(@($rows).Count) matching requests since $($Since.ToString('yyyy-MM-dd')) (log times UTC) =="
"-- By pattern and status --"
Show ($rows | Group-Object Pattern, 'sc-status' | Sort-Object Count -Descending | Select-Object Count, Name)
"-- By source IP --"
Show ($rows | Group-Object 'c-ip' | Sort-Object Count -Descending | Select-Object -First 15 Count, Name)
"-- First and last seen --"
Show ($rows | Select-Object -First 1 date, time, File, Line)
Show ($rows | Select-Object -Last 1 date, time, File, Line)
"-- NOT 4xx: look at these first. Huntress: status codes don't prove success or failure; host checks decide --"
Show ($rows | Where-Object { $_.'sc-status' -notmatch '^4' } |
      Select-Object date, time, File, Line, Pattern, 'cs-method', 'cs-uri-stem', 'sc-status', 'c-ip')
"-- First 25 requests --"
Show ($rows | Select-Object -First 25 date, time, Line, 'cs-method', 'cs-uri-stem', 'cs-uri-query', 'sc-status', 'c-ip', 'cs(User-Agent)')

# --- 2. Patch and worker timing ---
"== Patch timing (local time) =="
$sw = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll" -ErrorAction SilentlyContinue
if ($sw) { "System.Web.dll $($sw.VersionInfo.FileVersion), written $($sw.LastWriteTime)" }
Show (Get-HotFix | Where-Object InstalledOn -ge $Since.AddDays(-1) | Select-Object HotFixID, Description, InstalledOn)
"Last boot: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"
Show (Get-Process w3wp -ErrorAction SilentlyContinue | Select-Object Id, StartTime)

# --- 3. Signs of success ---
"== o_*.txt in Windows\Temp =="
Show (Get-ChildItem "$env:WINDIR\Temp" -Filter 'o_*.txt' -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime, Length)

"== Web content changed since $($Since.ToString('yyyy-MM-dd')) =="
$appcmd = "$env:WINDIR\System32\inetsrv\appcmd.exe"
$roots  = @(& $appcmd list vdir /text:physicalPath 2>$null) + "$env:SystemDrive\inetpub\wwwroot" |
          ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique
Show (Get-ChildItem $roots -Recurse -Include *.aspx, *.ashx, *.asmx, *.asax, *.config, *.dll -ErrorAction SilentlyContinue |
      Where-Object LastWriteTime -ge $Since | Select-Object FullName, LastWriteTime)

"== Processes started by w3wp (Security 4688; empty if process auditing is off) =="
Show (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -match 'Creator Process Name:\s+\S*w3wp\.exe' } |
      Select-Object -First 25 TimeCreated, @{ n = 'Process'; e = { $_.Properties[5].Value } }, @{ n = 'CommandLine'; e = { $_.Properties[8].Value } })
