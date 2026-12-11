# NemesIIS (CVE-2026-142748) exposure and IOC check

Two read-only PowerShell scripts for IIS servers, built to run from an RMM (written and tested on NinjaOne) or by hand in an elevated PowerShell.

| Script | Run it | Answers |
| --- | --- | --- |
| `NemesIISExposureCheck.ps1` | Fleet-wide | Is this server exposed, patched, and showing signs of compromise? |
| `NemesIIS-IocTriage.ps1` | Only on servers the first script flags with exit 3 | What hit it, when, and did anything run? |

Neither script modifies anything during execution.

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
     - Command shells and recon tools started by `w3wp.exe` (Security 4688, and Sysmon event 1 if installed).
     - `w3wp.exe` reading the WinSxS `aspnet_webadmin` page (Security 4663, ReadData).
     - Live connections and DNS cache entries for the published infrastructure.
   - **In the IIS logs:** request patterns since 2026-12-07, timed against when the patch took effect.

Log hits are attempts, not proof of compromise. Huntress notes that response status codes (200, 404, 500) don't show whether an attack landed. The script splits log hits three ways:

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
4. Optional: add an alert condition on `nemesiisStatus` containing `IOC` or `VULNERABLE`.

The script relaunches itself in 64-bit PowerShell when NinjaOne starts it as 32-bit, because IIS configuration isn't visible under WOW64. It writes fields with `Ninja-Property-Set`, falls back to `ninjarmm-cli.exe`, and reads each value back to confirm it saved. Outside NinjaOne the field writes fail, the script prints the result, and it exits 4 when the result would otherwise have been 0.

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
- **Indicators keep growing.** This copy is current to Huntress Update #4. Check their post and the IOC CSV in [huntresslabs/threat-intel](https://github.com/huntresslabs/threat-intel) (2026-12 folder) for newer entries.
- **Run in production on Windows Server 2022 with Windows PowerShell 5.1.** Written for Server 2016 and later. Server 2012 R2 needs WMF 5.1.

## Sources

- Microsoft Security Update Guide: [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Huntress: [Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- Huntress IOC CSV: [huntresslabs/threat-intel](https://github.com/huntresslabs/threat-intel)
- Microsoft: [Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
