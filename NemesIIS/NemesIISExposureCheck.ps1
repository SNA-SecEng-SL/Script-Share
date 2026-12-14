# SCRIPT 1 OF 2: NemesIIS exposure and IOC check. NinjaOne version
<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) exposure and IOC check for NinjaOne. Read-only.

.DESCRIPTION
    Performs the following checks:
      1. IIS (W3SVC) installed / running
      2. ASP.NET on .NET Framework loaded by IIS (ManagedEngine global module + managed app pools)
      3. System.Web.dll file version vs Dec 8, 2026 fixed builds
      4. Pending reboot, and w3wp workers older than the patched System.Web.dll
      5. Server 2012 / 2012 R2 (no fix exists)
      6. IOC sweep, Huntress through Update #8 (2026-12-12):
         host: o_*.txt / KB*.tmp output files, payload names and hashes, netsvc miner + Defender
               exclusion, Edge-named startup cmd and scheduled task, _vti_ webshells, exploit
               strings in Temporary ASP.NET Files, w3wp child processes (4688/Sysmon),
               WinSxS carrier read (4663), connections/DNS to listed infrastructure,
               ransomware stage (DeviceHealth staging/task, WinSingle mutex, FileEncryptor,
               .sorry files, MSBuild-as-SYSTEM tasks, SQL service stops), hidden local admins,
               Cloudflare tunnel binaries
         logs: request patterns since 2026-12-07, timed against when the patch took effect

    Exit codes (use as NinjaOne condition / script result):
      0 = Clear or not applicable
      1 = Vulnerable (unpatched, pending reboot, or stale worker)
      2 = Unsupported OS with IIS+ASP.NET (Server 2012/R2, no patch)
      3 = Investigate: host indicators, OR log attempts that landed before the patch took
          effect, OR attempts on a server that is still unpatched.
          Attempts only after the patch, with no host indicators, stay 0 with status
          "PATCHED - attempts after patch, no host IOCs".

    Custom fields (create as Device fields, Automation write access):
      nemesiisStatus  (Text)       e.g. "VULNERABLE - pending reboot"
      nemesiisDetail  (Multi-line) full findings

.NOTES
    Version:  2.3.0 (NinjaOne)
    Updated:  2026-12-13

        DRAFT - the fixed build numbers come from Tenable's reading of MSRC; which binary they
    describe is not stated. System.Web.dll is used here as the best proxy. Confirm against the
    MSRC KB list before treating "PATCHED" as authoritative.
#>

# --- 64-bit relaunch (Ninja can start 32-bit PowerShell; inetsrv config is invisible under WOW64) ---
if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64' -and -not [Environment]::Is64BitProcess) {
    $sysnative = "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe"
    & $sysnative -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @args
    exit $LASTEXITCODE
}

$ErrorActionPreference = 'SilentlyContinue'
$findings = [System.Collections.Generic.List[string]]::new()
$ScriptVersion = '2.3.0'
$findings.Add("Scanner: NemesIIS exposure check v$ScriptVersion (NinjaOne), IOCs current to Huntress Update #8 (2026-12-12)")
$exit     = 0
$status   = 'CLEAR'
$iocSince = Get-Date '2026-12-07'

function Set-Result([string]$s, [int]$code) {
    # Highest exit code wins; status follows it
    if ($code -gt $script:exit) { $script:exit = $code; $script:status = $s }
}

function Write-NinjaField($name, $value) {
    # Try the cmdlet first; fall back to the agent CLI (works in a relaunched 64-bit child,
    # where the injected Ninja cmdlets are often missing). Never fail silently.
    $cli = "$env:ProgramData\NinjaRMMAgent\ninjarmm-cli.exe"
    # No NinjaOne agent: skip field writes quietly; results still print and the exit code still applies
    if (-not (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue) -and -not (Test-Path $cli)) {
        $script:noNinja = $true; return
    }
    try {
        if (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue) {
            Ninja-Property-Set $name $value -ErrorAction Stop | Out-Null
            $via = 'cmdlet'
        } elseif (Test-Path $cli) {
            $out = & $cli set $name $value 2>&1
            if ($LASTEXITCODE -ne 0) { throw "ninjarmm-cli exit $LASTEXITCODE : $out" }
            $via = 'cli'
        } else {
            throw 'No Ninja-Property-Set cmdlet and no ninjarmm-cli.exe found'
        }
        # Read back to prove it stuck
        $back = if ($via -eq 'cmdlet') { Ninja-Property-Get $name } else { & $cli get $name }
        # Multi-line fields read back as an array of lines; compare with whitespace collapsed
        $norm = { param($x) ((@($x) -join ' ') -replace '\s+', ' ').Trim() }
        if ((& $norm $back) -ne (& $norm $value)) { throw "read-back mismatch (got '$back')" }
        Write-Output "Field ${name}: written via $via"
    } catch {
        Write-Output "FIELD WRITE FAILED for ${name}: $($_.Exception.Message)"
        $script:fieldFail = $true
    }
}

# --- Check 1: IIS ---
$svc = Get-Service W3SVC
if (-not $svc) {
    $findings.Add('IIS (W3SVC) not installed.')
    Write-NinjaField 'nemesiisStatus' 'N/A - no IIS'
    Write-NinjaField 'nemesiisDetail' ($findings -join "`n")
    Write-Output ($findings -join "`n"); exit 0
}
$findings.Add("W3SVC: $($svc.Status), StartType $($svc.StartType)")

# --- Check 2: ASP.NET on .NET Framework ---
$ahc = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
[xml]$cfg = Get-Content $ahc -Raw
$managedEngine = @($cfg.configuration.'system.webServer'.globalModules.add | Where-Object { $_.name -like 'ManagedEngine*' })

$defaultRt = $cfg.configuration.'system.applicationHost'.applicationPools.applicationPoolDefaults.managedRuntimeVersion
if ($null -eq $defaultRt) { $defaultRt = 'v4.0' }   # IIS default when not set
$pools = foreach ($p in $cfg.configuration.'system.applicationHost'.applicationPools.add) {
    $rt = if ($p.HasAttribute('managedRuntimeVersion')) { $p.managedRuntimeVersion } else { $defaultRt }
    [pscustomobject]@{ Name = $p.name; Runtime = $rt }
}
$managedPools = @($pools | Where-Object { $_.Runtime -in 'v4.0', 'v2.0' })

if ($managedEngine.Count -eq 0 -or $managedPools.Count -eq 0) {
    $findings.Add("ASP.NET Framework not loaded (ManagedEngine modules: $($managedEngine.Count), managed pools: $($managedPools.Count)). Static / ASP.NET Core only.")
    $status = 'CLEAR - no ASP.NET Framework'
} else {
    $findings.Add("ASP.NET Framework loaded. Managed pools: " + (($managedPools | ForEach-Object { "$($_.Name) [$($_.Runtime)]" }) -join ', '))
}

# Bindings, for the exposure call (endpoint can't tell if the firewall publishes it)
$bindings = foreach ($s in $cfg.configuration.'system.applicationHost'.sites.site) {
    foreach ($b in $s.bindings.binding) { "$($s.name): $($b.protocol) $($b.bindingInformation)" }
}
$findings.Add("Bindings: " + ($bindings -join '; '))

$aspnetInPlay = $managedEngine.Count -gt 0 -and $managedPools.Count -gt 0

if ($aspnetInPlay) {
    # --- Check 5: OS ---
    $os = Get-CimInstance Win32_OperatingSystem
    $findings.Add("OS: $($os.Caption) build $($os.BuildNumber)")
    if ([int]$os.BuildNumber -lt 14393) {
        $findings.Add('Server 2012/2012 R2 or older: NO FIX EXISTS. Isolate, WAF, or migrate.')
        Set-Result 'UNSUPPORTED - no patch available' 2
    }

    # --- Check 3: patch level (System.Web.dll) ---
    $sw = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    if (-not $sw) { $sw = Get-Item "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
    if ($sw) {
        $vi  = $sw.VersionInfo
        $ver = [version]"$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
        $min = switch ($true) {
            ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 10000) { [version]'4.8.10011.0'; break }  # 4.8.1 on Win11 26H2
            ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 9000)  { [version]'4.8.9366.0';  break }  # 4.8.1
            ($ver.Major -eq 4 -and $ver.Minor -eq 8)                           { [version]'4.8.4813.0';  break }  # 4.8
            ($ver.Major -eq 4 -and $ver.Minor -eq 7)                           { [version]'4.7.4152.0';  break }  # 4.6.2-4.7.2
            default { $null }
        }
        $findings.Add("System.Web.dll (4.x): $ver, modified $($sw.LastWriteTime.ToString('yyyy-MM-dd HH:mm')); fixed minimum: $min")
        if ($null -eq $min) {
            $findings.Add('Unrecognized .NET 4.x build line - check manually.')
            Set-Result 'CHECK - unknown .NET build' 1
        } elseif ($ver -lt $min) {
            Set-Result 'VULNERABLE - unpatched' 1
        }

        # --- Check 4: stale workers (patched on disk, old code in memory) ---
        # Servicing keeps the file's build date, so LastWriteTime is not the install time.
        # Use the latest update install since Dec 8 (Setup log) when it is later.
        $installed = (Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 2; StartTime = (Get-Date '2026-12-08') } |
                      Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
        $cutoff = @($sw.LastWriteTime, $installed) | Where-Object { $_ } | Sort-Object | Select-Object -Last 1
        # Servicing often logs "Installed" a few minutes AFTER the reboot that finished it, while
        # app pools are already starting. A worker started after that boot loaded the new files.
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        if ($installed -and $boot -and $installed -ge $boot -and ($installed - $boot).TotalMinutes -le 30) {
            $cutoff = @($sw.LastWriteTime, $boot) | Sort-Object | Select-Object -Last 1
        }
        foreach ($w in Get-Process w3wp) {
            if ($w.StartTime -lt $cutoff) {
                $findings.Add("w3wp PID $($w.Id) started $($w.StartTime.ToString('yyyy-MM-dd HH:mm')), before the update was installed ($($cutoff.ToString('yyyy-MM-dd HH:mm'))) - recycle or reboot.")
                Set-Result 'VULNERABLE - stale worker process' 1
            }
        }
    } else {
        $findings.Add('System.Web.dll (4.x) not found.')
    }

    # .NET 3.5 pools: report only (fixed build varies by OS: 2.0.50727.8990 / .9077 / .9192)
    if ($managedPools.Runtime -contains 'v2.0') {
        $sw2 = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
        if ($sw2) {
            $v2 = $sw2.VersionInfo
            $findings.Add("System.Web.dll (2.0/3.5): $($v2.FileMajorPart).$($v2.FileMinorPart).$($v2.FileBuildPart).$($v2.FilePrivatePart) - compare to MSRC for this OS.")
            if ($v2.FilePrivatePart -lt 8990) { Set-Result 'VULNERABLE - .NET 3.5 unpatched' 1 }
        }
    }

    # Pending reboot
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pending) {
        $findings.Add('Reboot pending.')
        Set-Result 'VULNERABLE - pending reboot' 1
    }

    # Legacy path handling stopgap present? (informational; not a clear)
    $lph = Get-ChildItem 'C:\inetpub\wwwroot', 'D:\inetpub' -Filter web.config -Recurse -Depth 3 |
           Select-String 'UseLegacyPathHandling=false' -SimpleMatch -List
    if ($lph) { $findings.Add("Legacy path handling disabled in: " + (($lph.Path) -join ', ') + ' (reduces, does not clear)') }
}

# --- Check 6: IOCs. Source: Huntress NemesIIS post, Update #4 (data as of 2026-12-10 14:34 UTC) ---
# Huntress: a request in the logs shows an attempt, not execution, and status codes
# (200/404/500) do not show success or failure. Host indicators decide compromise.
$hostIoc   = [System.Collections.Generic.List[string]]::new()
$blindSpot = [System.Collections.Generic.List[string]]::new()
$since     = $iocSince

function Get-Bytes([string]$path) {
    try {
        $fs = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { $b = New-Object byte[] ($fs.Length); [void]$fs.Read($b, 0, $b.Length); ,$b } finally { $fs.Close() }
    } catch { $null }
}

# Where attacker files land: Windows\Temp, every profile's Temp (app pool identities included), ProgramData
$tempDirs = @("$env:WINDIR\Temp") +
            @((Get-Item "$env:SystemDrive\Users\*\AppData\Local\Temp" -Force).FullName) +
            @((Get-Item "$env:WINDIR\ServiceProfiles\*\AppData\Local\Temp" -Force).FullName) |
            Where-Object { $_ } | Select-Object -Unique
$recent = @(foreach ($d in $tempDirs + "$env:ProgramData") {
    Get-ChildItem $d -File -Force | Where-Object { $_.LastWriteTime -ge $since }
})

$badNames = 'gp.exe', 'nm-helper.exe', 'netsvc.exe', 'install.ps1', 'recovery-stage.ps1', 'Administrator_svc.ps1',
            'EfsRuntime.cs.gz', 'tesst.json', 'netsrv.exe', 'FinalNimAgent.exe', 'nw.exe', 'm15.dll'
foreach ($f in $recent) {
    $n = $f.Name
    if ($n -match '^o_[a-z0-9]{6}\.txt$')                         { $hostIoc.Add("Command output file $($f.FullName)") }
    elseif ($n -match '^KB\d+\.tmp$' -and $f.DirectoryName -eq "$env:WINDIR\Temp") { $hostIoc.Add("whoami output file $($f.FullName)") }
    elseif ($n -match '^nemesis_url-main_\d+\.txt$')              { $hostIoc.Add("Exploit kit output file $($f.FullName)") }
    elseif ($n -match '^cloudflared.*\.exe$')                      { $hostIoc.Add("Cloudflare tunnel binary in a temp or ProgramData folder: $($f.FullName)") }
    elseif ($n -eq 'svchost.exe')                                  { $hostIoc.Add("svchost.exe in a temp folder: $($f.FullName)") }
    elseif ($n -match '^[0-9a-f]{8}_svc\.cmd$')                    { $hostIoc.Add("Loader script $($f.FullName)") }
    elseif ($badNames -contains $n)                                { $hostIoc.Add("Known payload name $($f.FullName)") }
}
foreach ($d in $tempDirs) {
    if (Test-Path "$d\EdgeComponentStaging") { $hostIoc.Add("Embedded Python staging folder $d\EdgeComponentStaging") }
}
if (Test-Path "$env:ProgramData\netsvc") { $hostIoc.Add("Miner folder $env:ProgramData\netsvc") }
$excl = @((Get-MpPreference).ExclusionPath) | Where-Object { $_ -match 'netsvc' }
if ($excl) { $hostIoc.Add("Defender exclusion for miner path: $($excl -join ', ')") }

# Startup persistence and scheduled task
$startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
            @((Get-Item "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Force).FullName)
foreach ($s in $startups | Where-Object { $_ }) {
    Get-ChildItem $s -File -Force | Where-Object { $_.Name -eq 'MicrosoftEdgeUpdate.cmd' -or $_.Name -match '^[0-9a-f]{8}_svc\.cmd$' } |
        ForEach-Object { $hostIoc.Add("Startup persistence $($_.FullName)") }
}
# Real Edge tasks end in Core/UA plus a GUID; the attacker's ends in 4 hex characters
Get-ScheduledTask | Where-Object { $_.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-fA-F]{4}$' } |
    ForEach-Object { $hostIoc.Add("Scheduled task $($_.TaskPath)$($_.TaskName)") }

# Webshells under every site's physical path
$webRoots = @($cfg.configuration.'system.applicationHost'.sites.site | ForEach-Object { $_.application } |
              ForEach-Object { $_.virtualDirectory } | ForEach-Object { $_.physicalPath }) +
            "$env:SystemDrive\inetpub\wwwroot" |
            Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } |
            Where-Object { Test-Path $_ } | Select-Object -Unique
foreach ($r in $webRoots) {
    Get-ChildItem $r -Recurse -File -Force -Include *.aspx, *.ashx, *.asmx, *.asax |
        Where-Object { $_.Name -match '^_vti_[0-9a-f]{6}\.aspx$' -or
                       ($_.LastWriteTime -ge $since -and $_.DirectoryName -match '\\(aspnet_client|system_web|Config|App_Start|app_protected_files)(\\|$)') } |
        ForEach-Object { $hostIoc.Add("Possible webshell $($_.FullName) ($($_.LastWriteTime.ToString('MM-dd HH:mm')))") }
}
# Any page changed since the window opened, anywhere in a web root, that carries webshell code
$shellRx = 'Process\.Start|ProcessStartInfo|WScript\.Shell|cmd\.exe|Assembly\.Load|Convert\.FromBase64String\s*\(\s*Request|Request\.Headers\[\s*"X-|eval\s*\(\s*Request'
$newBins = [System.Collections.Generic.List[string]]::new()
foreach ($r in $webRoots) {
    Get-ChildItem $r -Recurse -File -Force -Include *.aspx, *.ashx, *.asmx, *.asax, *.cshtml, *.config |
        Where-Object { $_.LastWriteTime -ge $since -and $_.Length -lt 2MB } |
        ForEach-Object {
            if ((Get-Content $_.FullName -Raw) -match $shellRx) {
                $hostIoc.Add("Changed page with webshell code ($($Matches[0])): $($_.FullName) ($($_.LastWriteTime.ToString('MM-dd HH:mm')))")
            }
        }
    # Webshells loaded as assemblies: new DLLs in a site's bin folder. Could be an app update, so listed, not alerted
    Get-ChildItem $r -Recurse -File -Force -Filter *.dll |
        Where-Object { $_.LastWriteTime -ge $since -and $_.DirectoryName -match '\\bin(\\|$)' } |
        ForEach-Object { $newBins.Add("$($_.FullName) ($($_.LastWriteTime.ToString('MM-dd HH:mm')))") }
}
if ($newBins.Count) {
    $findings.Add("Review: $($newBins.Count) DLL(s) in site bin folders changed since $($since.ToString('MM-dd')). Confirm each matches an app deployment: " +
                  (($newBins | Select-Object -First 5) -join '; '))
}

# Compiled exploit code in Temporary ASP.NET Files (Huntress YARA strings, ASCII and UTF-16).
# Generated files can be deleted after compile, so a clean result here is not proof.
$markers = 'NEMESIIS|X-NemesIIS|__NEM_|Sub R\(__ctrl\)|aspnet_webadmin'
$tmpAsp = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
          "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
foreach ($t in $tmpAsp | Where-Object { Test-Path $_ }) {
    Get-ChildItem $t -Recurse -File -Force |
        Where-Object { $_.LastWriteTime -ge $since -and $_.Length -lt 5MB -and $_.Extension -in '.vb', '.cmdline', '.out', '.err', '.dll' } |
        ForEach-Object {
            $b = Get-Bytes $_.FullName
            if ($b -and (([Text.Encoding]::ASCII.GetString($b) + [Text.Encoding]::Unicode.GetString($b)) -match $markers)) {
                $hostIoc.Add("Exploit strings in compiled ASP.NET file $($_.FullName)")
            }
        }
}
$blindSpot.Add('Custom ASP.NET tempDirectory locations are not scanned')

# Known-bad hashes (Huntress list) on recent files in temp folders and ProgramData
$badHash = @{
    '651C19579D6448C72974C71E595FD5053E633A4FBD2CF03D8F6EB1814C51CC08' = 'ransomware payload.dat'
    'F0B037E52231C4E83A0EEDAC7662FF5DD968239DD24732B560EAECC45F0CC4BD' = 'ransomware project.xml'
    '79B3B8B1760BB33A4040D6C4C7D23937492CC8805C0ED0D65BD0E942EBFE633D' = 'ransomware decrypted DLL'
    '1A7E72BA208A6BF250530FF5B7796FDA7AA23FB7DB9DDCDE0F894675B48529C0' = 'recovery-stage.ps1'
    '1E2D3265E4B6EB47F79A5B0AA7C81E809AECE78F302B328054DCE44BE4E11E96' = 'Administrator_svc.ps1'
    '3759C83512FB5E5012177285393A5DDCC3B221CA426373DA997D5DD7DC029ADB' = 'batch script f'
    '5CA0E85CCAE777EE3E0FFCF3588BC7FE03229753F4E9E49331426EF7A28C1257' = 'kaquanhao payload'
    '904F2BA6D5A4D7D1987170F87D21B6D8C2CB32DC17BB2A3576E168EA2FD6DBB9' = 'EfsRuntime.cs.gz'
    '90A17FD47FE1042CD86AE32FBA8D9A5CCDEF6162578D9C384FE534112700FB64' = 'Invoke-ConPtyShell.ps1'
    '92E0EF107B8F1091B57D552075417D246CB2ECE5ABEF48C85DA58D63C4BB7BBD' = 'x script'
    '99D8CAC47B4375CC521D625FDBB3EF80DD735FB0B698C79B5D43DAC1FB974820' = 'ASPX webshell'
    '9A8E9D587B570D4074F1C8317B163AA8D0C566EFD88F294D9D85BC7776352A28' = 'GodPotato'
    '9B37D451A5FF56A337A5398713326E98B07F70C672E3A1FD642DFC68A016D97B' = 'Rust miner dropper'
    'A50D9954C0A50E5804065A8165B18571048160200249766BFA2F75D03C8CB6D0' = 'svchost malware'
    '7AE476E5512CFC5A1B8E43047FFD4E9D04B0E5D4BA80DB5E1C0F3C99F655EBFE' = 'FinalNimAgent.exe'
    '0D3F761873A729132988C52770E8AA379724E582BF37FC917C07E05BED1A7FA3' = 'tesst.json'
    '30F1D6969E87AFD2412BE26DCD1BF2327345A76F718C40BDDD5691F6123D28A2' = 'netsrv.exe'
    '29034AFDC04C9BA19B0C14C4F62AC3ADECEBD161366F4DCB511F170B47BC4FAA' = 'netsrv.exe'
}
$hashTargets = @($recent) + @(Get-ChildItem "$env:ProgramData\netsvc" -File -Force)
foreach ($f in $hashTargets | Where-Object { $_ -and $_.Length -lt 50MB }) {
    $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
    if ($h -and $badHash.ContainsKey($h)) { $hostIoc.Add("Known-bad hash ($($badHash[$h])): $($f.FullName)") }
}

# Ransomware stage (Huntress Update #8): DeviceHealth staging, task, mutex, encrypted files
foreach ($d in @(Get-ChildItem "$env:ProgramData" -Force -Filter 'DeviceHealth_*')) {
    $hostIoc.Add("Ransomware staging item $($d.FullName)")
    if ($d.PSIsContainer) {
        foreach ($x in @(Get-ChildItem $d.FullName -File -Force | Where-Object { $_.Length -lt 50MB })) {
            $h = (Get-FileHash $x.FullName -Algorithm SHA256).Hash
            if ($h -and $badHash.ContainsKey($h)) { $hostIoc.Add("Known-bad hash ($($badHash[$h])): $($x.FullName)") }
        }
    }
}
Get-ScheduledTask -TaskPath '\Microsoft\Windows\DeviceHealth\*' |
    ForEach-Object { $hostIoc.Add("Scheduled task $($_.TaskPath)$($_.TaskName)") }
$mx = $null
if ([System.Threading.Mutex]::TryOpenExisting('Global\WinSingle', [ref]$mx)) { $hostIoc.Add('Ransomware mutex Global\WinSingle is held'); $mx.Dispose() }
foreach ($d in @("$env:ProgramData", "$env:SystemDrive\test") + $tempDirs) {
    Get-ChildItem $d -Recurse -Depth 2 -File -Force -Filter 'FileEncryptor*.dll' |
        ForEach-Object { $hostIoc.Add("Ransomware assembly $($_.FullName)") }
}
# Encrypted files: web roots plus the top three levels of each fixed drive (not a full disk walk)
$sorry = @(foreach ($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3').DeviceID) {
    Get-ChildItem "$v\" -Recurse -Depth 3 -File -Force -Include *.sorry, *.tmpab, *.tmpac
}) + @(foreach ($r in $webRoots) { Get-ChildItem $r -Recurse -File -Force -Include *.sorry, *.tmpab, *.tmpac })
if ($sorry.Count) { $hostIoc.Add("Encrypted or ransomware temp files: $($sorry.Count), e.g. $($sorry[0].FullName)") }

# Scheduled tasks that run MSBuild as SYSTEM (ransomware launcher)
Get-ScheduledTask | Where-Object {
    ($_.Actions | Where-Object { $_.Execute -match 'msbuild' }) -and $_.Principal.UserId -match '^(SYSTEM|NT AUTHORITY\\SYSTEM|S-1-5-18)$'
} | ForEach-Object { $hostIoc.Add("Scheduled task runs MSBuild as SYSTEM: $($_.TaskPath)$($_.TaskName)") }

# Hidden local admins (names ending in $) and accounts created or added to Administrators since the window opened
Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.PrincipalSource -eq 'Local' -and $_.Name -match '\$$' } |
    ForEach-Object { $hostIoc.Add("Hidden local administrator $($_.Name)") }
$acctEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $since } -MaxEvents 200)
$newAccts = @($acctEvents | Where-Object { $_.Id -eq 4720 } | ForEach-Object { "$($_.Properties[0].Value) ($($_.TimeCreated.ToString('MM-dd HH:mm')))" })
# 4732 fields: MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid
$adminAdds = @($acctEvents | Where-Object { $_.Id -eq 4732 -and "$($_.Properties[4].Value)" -eq 'S-1-5-32-544' } |
               ForEach-Object {
                   $sid = "$($_.Properties[1].Value)"
                   $who = $sid
                   try { $who = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch { }
                   "$who ($($_.TimeCreated.ToString('MM-dd HH:mm')))"
               })
$accessNote = @()
if ($newAccts.Count)  { $accessNote += "accounts created: $(($newAccts | Select-Object -First 5) -join ', ')" }
if ($adminAdds.Count) { $accessNote += "added to local Administrators: $(($adminAdds | Select-Object -First 5) -join ', ')" }
$rdpOn   = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0
$winrmOn = (Get-Service WinRM).Status -eq 'Running'
$cfSvc   = @(Get-Service | Where-Object { $_.Name -match 'cloudflared' -or $_.DisplayName -match 'cloudflared' })
if ($cfSvc.Count) { $accessNote += "cloudflared service: $(($cfSvc.Name) -join ', ')" }

# Live connections and DNS cache against Huntress infrastructure
$badIps = '198.211.104.54', '129.226.91.205', '38.102.85.181', '45.39.198.18', '104.243.43.115', '149.104.111.71', '149.56.17.168',
          '180.71.194.241', '59.96.60.100', '132.243.175.158', '134.255.225.217', '38.242.137.130'
Get-NetTCPConnection | Where-Object { $badIps -contains $_.RemoteAddress } |
    ForEach-Object { $hostIoc.Add("Connection to $($_.RemoteAddress):$($_.RemotePort) ($($_.State)), PID $($_.OwningProcess)") }
Get-DnsClientCache | Where-Object { $_.Entry -match 'kaquanhao\.oss-cn-hongkong|45-39-198-18\.sslip\.io|f1push-eino\.workers\.dev|un\.info\.np|moneroocean' } |
    ForEach-Object { $hostIoc.Add("DNS cache entry $($_.Entry)") }

# Cloud metadata from the IIS process tree (cloud agents query it legitimately, so only these owners count)
$metaOwners = 'w3wp', 'cmd', 'powershell', 'pwsh', 'python', 'pythonw', 'curl', 'certutil', 'bitsadmin', 'wscript', 'cscript', 'mshta'
Get-NetTCPConnection -RemoteAddress 169.254.169.254 | ForEach-Object {
    $pn = (Get-Process -Id $_.OwningProcess).ProcessName
    if ($metaOwners -contains $pn) { $hostIoc.Add("Cloud metadata connection from $pn (PID $($_.OwningProcess))") }
}
Get-DnsClientCache | Where-Object { $_.Entry -match '^metadata\.google\.internal' } |
    ForEach-Object { $findings.Add("Review: DNS cache has $($_.Entry). Normal on GCP VMs; suspicious anywhere else") }

# Command lines and PowerShell script blocks touching machine keys or cloud metadata, any process
$cmdRx = 'machineKey|AutoGenKeys|169\.254\.169\.254|metadata\.google\.internal|net\s+stop\s+MSSQL|mssql%|mysql%|schtasks.*DeviceHealth'
foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -MaxEvents 50000)) {
    $cl = [string]$e.Properties[8].Value
    if ($cl -match $cmdRx) {
        $hostIoc.Add("Command line with $($Matches[0]) at $($e.TimeCreated.ToString('MM-dd HH:mm')): $($cl.Substring(0, [Math]::Min(160, $cl.Length)))")
    }
}
# Script block logging (4104), if enabled. Skips blocks from this script itself.
foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -MaxEvents 20000)) {
    $sb = [string]$e.Properties[2].Value
    # Long scripts are logged in several blocks, so match this script's own variable names, not its header
    if ($sb -match $cmdRx -and $sb -notmatch '\$hostIoc|\$cmdRx|\$metaOwners') {
        $hostIoc.Add("PowerShell script block with $($Matches[0]) at $($e.TimeCreated.ToString('MM-dd HH:mm'))")
    }
}

# Processes started by IIS workers (Security 4688, and Sysmon 1 if installed)
$w3wpX = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$($since.ToUniversalTime().ToString('s'))Z']]] and " +
         "*[EventData[Data[@Name='ParentProcessName']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='ParentProcessName']='C:\Windows\SysWOW64\inetsrv\w3wp.exe']]"
$kids = @(Get-WinEvent -LogName Security -FilterXPath $w3wpX -MaxEvents 2000)
$badKids = '^(cmd|whoami|hostname|ipconfig|tasklist|netstat|net|net1|route|systeminfo|quser|query|nltest|arp|wmic|powershell|pwsh|cscript|wscript|mshta|certutil|rundll32|regsvr32|bitsadmin|curl)\.exe$'
$vbc = 0
foreach ($e in $kids) {
    $img = Split-Path $e.Properties[5].Value -Leaf
    $cmd = [string]$e.Properties[8].Value
    if ($img -eq 'vbc.exe') { $vbc++; continue }
    if ($img -match $badKids -or $cmd -match 'NEMESIIS|__NEM_|o_[a-z0-9]{6}\.txt|echo\s+RCE|set\s+/a\s+\d') {
        $hostIoc.Add("w3wp started $img $($e.TimeCreated.ToString('MM-dd HH:mm')): $($cmd.Substring(0, [Math]::Min(160, $cmd.Length)))")
    }
}
$auditOn = [bool](Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -MaxEvents 1)
if (-not $auditOn) { $blindSpot.Add('Process creation auditing (4688) is off: w3wp child processes not checked, use Huntress') }
if ($vbc) { $findings.Add("Info: w3wp started vbc.exe $vbc time(s) since $($since.ToString('MM-dd')). Normal ASP.NET compilation unless it lines up with log hits") }

$sysmon = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[(EventID=1)]] and *[EventData[Data[@Name='ParentImage']='C:\Windows\System32\inetsrv\w3wp.exe']]" -MaxEvents 500 |
            Where-Object { $_.TimeCreated -ge $since -and $_.Message -match '(?m)^Image: .*\\(cmd|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|systeminfo|quser|nltest|wmic|powershell|pwsh|cscript|wscript|mshta|certutil|rundll32)\.exe' })
foreach ($e in $sysmon) { $hostIoc.Add("Sysmon: w3wp child process at $($e.TimeCreated.ToString('MM-dd HH:mm'))") }

# Carrier read (Huntress high-fidelity): w3wp reading the WinSxS aspnet_webadmin default.aspx.
# Only present if File System auditing and a ReadData SACL are set on those files.
$readX = "*[System[(EventID=4663) and TimeCreated[@SystemTime>='$($since.ToUniversalTime().ToString('s'))Z']]] and " +
         "*[EventData[Data[@Name='ProcessName']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='ProcessName']='C:\Windows\SysWOW64\inetsrv\w3wp.exe']]"
$carrier = @(Get-WinEvent -LogName Security -FilterXPath $readX -MaxEvents 5000 |
             Where-Object { $_.Properties[6].Value -match 'aspnet_webadmin' -and $_.Properties[8].Value -match '%%4416' })
if ($carrier) { $hostIoc.Add("w3wp read the aspnet_webadmin carrier page $($carrier.Count) time(s), first $($carrier[-1].TimeCreated.ToString('MM-dd HH:mm'))") }

if ($hostIoc.Count) {
    $findings.Add("HOST IOC ($($hostIoc.Count)):`n  " + (($hostIoc | Select-Object -First 15) -join "`n  "))
    Set-Result 'IOC - host indicators, investigate' 3
}

# --- Request logs: attempts. Pre-patch timing decides whether they matter ---
$logDirs = @($cfg.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory) +
           @($cfg.configuration.'system.applicationHost'.sites.site | ForEach-Object { $_.logFile.directory }) +
           '%SystemDrive%\inetpub\logs\LogFiles' |
           Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique

$patterns = 'aspnet_webadmin', '/o_[a-z0-9]{6}\.txt', 'HttpContext\.Current\.Response', '#Const\+P=1',
            'NEMESIIS', 'X-NemesIIS', 'Sub\+R\(__ctrl\)', 'Shared\+Sub\+New'
$pre = 0
$hits = @(foreach ($d in $logDirs) {
    Get-ChildItem $d -Recurse -Filter *.log | Where-Object { $_.LastWriteTime -ge $since } |
        Select-String -Pattern $patterns | Select-Object -First 500
})
# Recon: a NemesIIS user agent with no payload in the request (e.g. "NemesIIS-preflight/1.0" on GET /).
# Counted and reported, but only requests carrying a payload are timed against the patch.
$payloadRx = 'aspnet_webadmin|/o_[a-z0-9]{6}\.txt|HttpContext\.Current\.Response|#Const\+P=1|Sub\+R\(__ctrl\)|Shared\+Sub\+New|X-NemesIIS'
$recon = @($hits | Where-Object { $_.Line -notmatch $payloadRx })
$hits  = @($hits | Where-Object { $_.Line -match $payloadRx })
if ($recon.Count) {
    $findings.Add("Recon: $($recon.Count) request(s) with a NemesIIS user agent and no payload, from " +
                  ((@($recon | ForEach-Object { ($_.Line -split ' ')[8] }) | Select-Object -Unique -First 5) -join ', ') + ' (field position assumes default W3C fields)')
}
if ($hits.Count) {
    # IIS W3C log times are UTC
    $times = @($hits | ForEach-Object {
        if ($_.Line -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
            [datetime]::SpecifyKind([datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $null), 'Utc')
        } } | Sort-Object)

    # When the fix took effect: last update install since Dec 8, or the reboot after it (conservative: later wins)
    $installUtc = (Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 2; StartTime = (Get-Date '2026-12-08') } |
                   Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
    $bootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $patchUtc = $null
    if ($installUtc) { $patchUtc = (@($installUtc, $bootUtc) | Sort-Object | Select-Object -Last 1).ToUniversalTime() }
    $pre = if ($patchUtc) { @($times | Where-Object { $_ -lt $patchUtc }).Count } else { $times.Count }

    $cap  = if ($hits.Count -ge 500) { '500+ (capped)' } else { "$($hits.Count)" }
    $span = if ($times.Count) { "$($times[0].ToString('MM-dd HH:mm'))Z to $($times[-1].ToString('MM-dd HH:mm'))Z" } else { 'times unreadable' }
    $pAt  = if ($patchUtc) { $patchUtc.ToString('MM-dd HH:mm') + 'Z' } else { 'unknown' }
    $findings.Add("Attempts: $cap request(s) carrying a payload, $span. Patch effective: $pAt. Before patch: $pre. First: " +
                  (($hits | Select-Object -First 3 | ForEach-Object { "$(Split-Path $_.Path -Leaf):$($_.LineNumber)" }) -join '; '))

    if ($exit -in 1, 2)  { Set-Result 'IOC - attempts on unpatched server' 3 }
    elseif ($pre -gt 0)  { Set-Result 'IOC - attempts before patch, investigate' 3 }
}

# Access changes are listed for review when the server has host IOCs, pre-patch attempts, or is unpatched
if ($hostIoc.Count -or $pre -gt 0 -or $exit -in 1, 2) {
    $state = "RDP $(if ($rdpOn) { 'enabled' } else { 'disabled' }), WinRM $(if ($winrmOn) { 'running' } else { 'stopped' })"
    $findings.Add("Review access: $state" + $(if ($accessNote.Count) { '; ' + ($accessNote -join '; ') } else { '' }) +
                  '. Check any account, admin add or remote access nobody can explain.')
} elseif ($accessNote.Count) {
    $findings.Add('Info: ' + ($accessNote -join '; '))
}

if ($blindSpot.Count) { $findings.Add('Not checked: ' + ($blindSpot -join '; ')) }

if ($aspnetInPlay -and $exit -eq 0) {
    $status = if ($hits.Count) { 'PATCHED - attempts after patch, no host IOCs' } else { 'PATCHED - verify build vs MSRC' }
}

# --- Output ---
$detail = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm')] $status`n" + ($findings -join "`n")
Write-NinjaField 'nemesiisStatus' $status
Write-NinjaField 'nemesiisDetail' $detail
Write-Output $detail
if ($script:noNinja) { Write-Output '(No NinjaOne agent found: custom fields not written.)' }
if ($script:fieldFail -and $exit -eq 0) { exit 4 }   # 4 = check ran, but fields did not update
exit $exit
