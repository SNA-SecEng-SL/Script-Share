# NemesIIS (CVE-2026-142748) exposure and IOC check

Two read-only PowerShell scripts for IIS servers, built to run from an RMM (written and tested on NinjaOne) or by hand in an elevated PowerShell.

| Script | Run it | Answers |
| --- | --- | --- |
| `NemesIISExposureCheck.ps1` | Fleet-wide from NinjaOne, on every Windows server | Is this server exposed, patched, and showing signs of compromise? |
| `NemesIISExposure-Generic.ps1` | The same check with no RMM dependency: by hand, Task Scheduler, GPO, or any RMM | Same answers, printed, with an exit code and optional JSON file |
| `NemesIIS-IocTriage.ps1` | Only on servers the first script flags with exit 3 | What hit it, when, and did anything run? |

**Use one exposure script (NinjaOne or Generic), plus the triage script separately.**

Neither script changes anything on the server.

## What NemesIIS is

CVE-2026-142748 is a pre-authentication remote code execution flaw (CVSS 3.1 9.8) in classic ASP.NET on .NET Framework 3.5 and 4.6.2 through 4.8.1, hosted on IIS. ASP.NET Core is not affected. Microsoft fixed it in the December 8, 2026 .NET Framework cumulative update, and the fix needs a restart. Exploitation in the wild started December 9 and the CVE is on CISA KEV.

## NemesIISExposureCheck.ps1

Checks the following:

1. **IIS** installed and running.
2. **ASP.NET on .NET Framework** loaded: the ManagedEngine module plus at least one app pool on v4.0 or v2.0. Static sites and ASP.NET Core only are reported as clear.
3. **Patch level:** `System.Web.dll` file version against the fixed minimum for its .NET line.
4. **Still running old code:** a pending reboot, or `w3wp.exe` workers started before the update was installed.
5. **OS:** Server 2012 / 2012 R2 have no fix.
6. **Indicators of compromise,** from Huntress's published guidance (Update #4, data as of 2026-12-10 14:34 UTC):
   - **On the server:**
     - Command output files (`o_*.txt`, `KB*.tmp`) and known payload file names, in every temp folder and ProgramData.
     - SHA-256 matches against the published hashes.
     - The `ProgramData\netsvc` miner folder, and a Defender exclusion for it.
     - `MicrosoftEdgeUpdate.cmd` in Startup, `<8hex>_svc.cmd`, and the `MicrosoftEdgeUpdateTask<4hex>` scheduled task.
     - `_vti_<6hex>.aspx` webshells and recently changed pages in `aspnet_client`, `system_web`, `Config`, `App_Start` and `app_protected_files`.
     - Exploit strings in recently compiled files under Temporary ASP.NET Files.
     - Pages changed since 12/7 anywhere in a web root that contain webshell code (`Process.Start`, `WScript.Shell`, `Assembly.Load`, header-driven commands). New DLLs in site `bin` folders are listed for review, since app updates also do that.
     - Command shells and recon tools started by `w3wp.exe`, including `systeminfo`, `net user`, `set /a` and `echo RCE` tests (Security 4688, and Sysmon event 1 if installed).
     - `machineKey`, `AutoGenKeys` or cloud metadata (`169.254.169.254`, `metadata.google.internal`) in any command line or PowerShell script block (4104, if enabled).
     - Connections to the cloud metadata address from `w3wp.exe`, shells or script hosts. Cloud agents query it too, so only those owners count.
     - `w3wp.exe` reading the WinSxS `aspnet_webadmin` page (Security 4663, ReadData).
     - Live connections and DNS cache entries for the published infrastructure.
   - **In the IIS logs:** request patterns since 2026-12-07, timed against when the patch took effect.
   - **Ransomware stage (Huntress Update #8):**
     - `C:\ProgramData\DeviceHealth_*` staging folders and marker files, with the files inside checked against the published payload hashes
     - Scheduled tasks under `\Microsoft\Windows\DeviceHealth\`, and any scheduled task that runs MSBuild as SYSTEM
     - The `Global\WinSingle` mutex, and `FileEncryptor*.dll` in ProgramData, the temp folders or `C:\test`
     - `.sorry`, `.tmpab` and `.tmpac` files in the web roots and the top three folder levels of each fixed drive
     - `net stop MSSQL`, or `mssql%` / `mysql%` service stops, in command lines
- **Access changes:** hidden local administrators (names ending in `$`), and Cloudflare tunnel binaries in temp or ProgramData folders. When a server has host indicators, attempts before the patch, or is unpatched, the result also lists accounts created and Administrators additions since 12/7, RDP and WinRM state, and any `cloudflared` service, for a person to review.
- **New indicators:** the beacon address `198.211.104[.]54`, three ransomware payload hashes, and `nemesis_url-main_*.txt` output files.

Log hits are attempts, not proof of anything. Huntress notes that response status codes (200, 404, 500) don't show whether an attempt worked. The script splits log hits three ways:

- **Recon:** a NemesIIS user agent with no exploit code (for example `NemesIIS-preflight/1.0` on `GET /`). Reported, never alerts.
- **Attempts after the patch took effect:** reported, don't alert on their own.
- **Attempts before the patch took effect, or on a server still unpatched:** alert.

"Patch took effect" is the later of the last update installed since December 8 (Setup log) and the last boot. If an unrelated update was installed later, more hits count as pre-patch, so it errs toward alerting.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clear, not applicable, or patched with only post-patch attempts and no host indicators |
| 1 | Vulnerable: unpatched, pending reboot, stale worker, or unrecognized .NET build |
| 2 | Server 2012 / 2012 R2 running ASP.NET: no patch exists |
| 3 | Investigate: host indicators, attempts before the patch, or attempts on an unpatched server |
| 4 | The check ran, but the RMM fields didn't save |

Your RMM will mark any non-zero exit as a failed run. For 1 through 3 that's the point.

### Status values

- `CLEAR - ...`
- `PATCHED - verify build vs MSRC`
- `PATCHED - attempts after patch, no host IOCs`
- `VULNERABLE - unpatched | pending reboot | stale worker process | .NET 3.5 unpatched`
- `CHECK - unknown .NET build`
- `UNSUPPORTED - no patch available`
- `IOC - host indicators, investigate`
- `IOC - attempts before patch, investigate`
- `IOC - attempts on unpatched server`

### NinjaOne setup

1. Create two **device** custom fields with Automation write access:
   - `nemesiisStatus`: Text
   - `nemesiisDetail`: Multi-line
2. Add `NemesIISExposureCheck.ps1` as a PowerShell script, run as System.
3. Run it on all Windows servers, or on a schedule while the incident is live.
4. Optional: add a condition on `nemesiisStatus` containing `IOC` or `VULNERABLE`.

The script relaunches itself in 64-bit PowerShell when NinjaOne starts it as 32-bit, because IIS configuration isn't visible under WOW64. It writes fields with `Ninja-Property-Set`, falls back to `ninjarmm-cli.exe`, and reads each value back to confirm it saved. **Without NinjaOne** the script runs the same checks, prints the full result, and returns the same exit codes. It skips the field writes and notes that in its output. Run it in an elevated Windows PowerShell 5.1 session, or from any RMM that runs scripts as SYSTEM and records the exit code.

### Generic version

`NemesIISExposure-Generic.ps1` runs the same checks and returns the same exit codes 0 to 3, with no NinjaOne code. It prints the result. With `-JsonPath` it also writes a JSON file with the host, time, status, exit code and findings. A folder or UNC share gets `<hostname>.json`, so many servers can report to one place. Exit 4 means the JSON file couldn't be written.

```powershell
# One server, elevated Windows PowerShell 5.1
.\NemesIISExposure-Generic.ps1

# Collect results from many servers on a share (SYSTEM needs write access: grant the computer accounts)
.\NemesIISExposure-Generic.ps1 -JsonPath \\fileserver\nemesiis$

# Then summarize
Get-ChildItem \\fileserver\nemesiis$\*.json | ForEach-Object { Get-Content $_ -Raw | ConvertFrom-Json } |
    Sort-Object exitCode -Descending | Format-Table host, exitCode, status, checked -AutoSize
```

## NemesIIS-IocTriage.ps1

Run on a server that came back with exit 3. Its output is ordered so the important parts survive an RMM's output limit:

1. **Patch timing:** `System.Web.dll` version, hotfixes installed since the day before the window, last boot, and `w3wp.exe` start times. File, hotfix and process times are local.
2. **Signs of success:** `o_*.txt` files, web content (`.aspx`, `.ashx`, `.asmx`, `.asax`, `.config`, `.dll`) changed since the start date under every IIS virtual directory, and processes started by `w3wp.exe`.
3. **Request summary:** matching requests grouped by pattern and status, by source IP, first and last seen, anything that wasn't a 4xx, and payload type by source IP (probe vs `X-Cmd` webshell). IIS log times are UTC.

Defaults are the standard IIS log folder and a start date of 2026-12-07. Override with NinjaOne script variables `logRoot` and `since`, or environment variables of the same names.

To see a single flagged log line with its field names:

```powershell
$f='C:\inetpub\logs\LogFiles\W3SVC1\u_ex261209.log'; $n=927
$all=Get-Content $f; $h=($all[0..($n-1)] | ? {$_ -like '#Fields:*'} | select -Last 1).Substring(9).Trim() -split ' '
$v=$all[$n-1] -split ' '; 0..($h.Count-1) | % { '{0,-16} {1}' -f $h[$_],$v[$_] }
```

## Reading the results

- **Exploit attempts that all came after the patch took effect, with no host indicators:** failed attempts. Note it and move on.
- **A request before the patch:** check whether it carries exploit code. A `NemesIIS-preflight` `GET /` is a scanner checking the server is alive.
- **A probe followed seconds later by a `GET` for `/o_xxxxxx.txt` from the same IP:** that's the read-back after a command ran. Treat it as compromise.
- **Any host indicator:** treat it as an incident. Isolate the server, keep the IIS logs, rotate ASP.NET machine keys and the credentials of the app pool and any service accounts on the box, then investigate. Your EDR's process history for the window beats anything on disk.

## Known gaps

- **Fixed builds are a draft.** The minimum `System.Web.dll` versions come from secondary reporting of MSRC data, and `System.Web.dll` is a proxy for the whole update. Confirm against MSRC's KB list before treating "PATCHED" as final.
- **.NET 3.5 (v2.0 pools) is approximate.** The fixed build varies by OS, and the script only flags builds below 2.0.50727.8990.
- **Process checks need auditing.** With Security 4688 off and no Sysmon, the script can't see commands run through IIS, and it says so in its output. Check your EDR instead.
- **The 4663 carrier read is the highest-confidence signal, but only works if you set it up.** It needs Audit File System plus a ReadData SACL on the WinSxS `aspnet_webadmin` files. Without them it finds nothing.
- **Compiled exploit files can be deleted.** A clean result from Temporary ASP.NET Files is not proof. Custom ASP.NET `tempDirectory` locations aren't scanned.
- **The log scan doesn't URL-decode** and only matches known strings. Huntress notes attackers can change tokens, markers and WinSxS folders.
- **Exposure is per server.** The script reports bindings, but it can't tell whether your firewall publishes them to the internet.
- **Indicators keep growing.** This copy is current to Huntress Update #8. Check their post and the IOC CSV in [huntresslabs/threat-intel](https://github.com/huntresslabs/threat-intel) (2026-12 folder) for newer entries.
- **Run in production on Windows Server 2022 with Windows PowerShell 5.1.** Written for Server 2016 and later. Server 2012 R2 needs WMF 5.1.
- **The encrypted-file check is shallow.** It looks at web roots and three folder levels of each fixed drive, not every file.
- **New-account checks rely on account management auditing** (Security events 4720 and 4732), which servers record by default.

## Sources

- Microsoft Security Update Guide: [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Huntress: [Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- Huntress IOC CSV: [huntresslabs/threat-intel](https://github.com/huntresslabs/threat-intel)
- Microsoft: [Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)

## Changelog

Every result starts with a `Scanner:` line naming the version that produced it. The generic script's JSON has a `version` field. A result without either came from a version older than 2.3.0: re-run it.

| Version | Date | Changes |
| --- | --- | --- |
| 2.3.0 | 2026-12-13 | Huntress Updates #5 to #8: ransomware stage artifacts, hidden admins, MSBuild tasks, Cloudflare tunnel binaries, beacon IP, new payload hashes. Version line in every result and in the JSON. Access review when a server is in question |
| 2.2.0 | 2026-12-11 | Stale-worker check no longer flags workers started right after the patch reboot. Webshell content scan, machineKey / AutoGenKeys and cloud metadata in command lines, more recon tools |

## Author

Created by Steven Lorenz at SecureNA during the December 2026 NemesIIS response, and shared so other teams don't have to build it from scratch. Issues and pull requests are welcome, especially corrected fixed builds and new indicators.

## License

MIT. Copyright (c) 2026 Secure Network Administration, LLC. See [LICENSE](LICENSE).

The scripts are provided as is, without warranty. They read the server and report; they don't prove a server is clean. Check results against your own EDR and Microsoft's guidance.
