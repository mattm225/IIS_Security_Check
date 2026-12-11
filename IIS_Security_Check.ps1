<#
.SYNOPSIS
    IIS Security Check - one report with two tabs:
      Tab 1  PATCH STATUS : is IIS installed (running or not), and are the December 8, 2026 fixes for
                            NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) installed?
                            Install updates, Restart and Refresh buttons work from this tab.
      Tab 2  SCANNING     : everything found on the servers, in one place: the IIS log scan, new or modified
                            executable, script and web page files in %SystemRoot%\Temp, and other NemesIIS /
                            IIS2Bleed indicators (the "hunt"). Results for all servers are summarized first
                            (with the number of servers for each finding), then every server has its own
                            collapsed section. A search box finds the same pattern across servers.
    Checks the local computer, a list of servers, or every computer in the AD domain, then opens
    the report in Microsoft Edge (or Internet Explorer if Edge is not installed).

.DESCRIPTION
    Each computer is contacted once. On that computer the script:
      1. Collects OS name, OS version (e.g. 25H2, 1809), OS build, IIS version, W3SVC state,
         the .NET Framework version and installed updates, and works out:
           - IIS2Bleed status (Windows cumulative update / HTTP.sys - checked by OS build and UBR)
           - NemesIIS status  (.NET Framework update - checked by the System.Web.dll version)
      2. If IIS is installed, finds every IIS log folder (from applicationHost.config, plus
         %SystemDrive%\inetpub\logs\LogFiles), and scans log files written in the last -Days days
         (by default back to December 2, 2026, the day the flaw was reported) for the suspicious patterns.
         Only matching lines come back over the network.

    Results are saved to C:\Temp\IIS_Security_Scan (the folder is created if it does not exist).
    Every run creates new, date/time stamped files - older results are never overwritten:
      IIS_Security_<mode>_<date_time>.html              The two-tab report (opens automatically)
      IIS_Security_<mode>_<date_time>_PatchStatus.csv   Patch status, one row per computer (Excel)
      IIS_Security_<mode>_<date_time>_LogHits.csv       Every matching log line, parsed into fields
      IIS_Security_<mode>_<date_time>_LogServers.csv    Log scan status of every server
      IIS_Security_<mode>_<date_time>_Unreachable.csv   LIST/DOMAIN only: computers not checked and why
      IIS_Security_<mode>_<date_time>_State.clixml      The scan data, so the live page can be reopened later (-Resume)

    Fixed builds and KB numbers come from public security-vendor advisories dated 2026-12-09.
    Confirm them against the Microsoft Security Update Guide and edit the fix tables in this
    script if Microsoft revises them. IIS log times are UTC and are shown as logged.

    ======================================================================================
     THREE WAYS TO RUN
    ======================================================================================
      1. LOCAL  - checks only the computer the script runs on.
      2. LIST   - checks servers you name, or servers listed in a text file.
      3. DOMAIN - checks every enabled Windows computer in Active Directory.

     Start the script with no -Local / -ComputerName / -ComputerListFile / -Domain option
     (for example press F5 in ISE) and an interactive MENU asks which of these to run and
     what options to use. Type the options on the command line instead to skip the menu.
     The menu is also skipped with -NoMenu or -NoBrowser (this computer is checked), and
     when PowerShell is not interactive.

    ======================================================================================
     REQUIREMENTS
    ======================================================================================
     ALL MODES
       - Windows PowerShell 5.1 (built into Windows 10/11 and Server 2016 and later).
         Run it in PowerShell ISE or the normal PowerShell window.
       - PowerShell ISE / PowerShell must be started with "Run as administrator".
       - Write access to C:\Temp (any local administrator has this).
       - Microsoft Edge (preferred) or Internet Explorer on the computer you run it from, to
         view the report. If neither is found, the default program for .html files is used.
         Server Core has no browser: copy the .html file to another computer to view it.

     LOCAL mode
       - A local administrator account on the computer being checked (needed to read the
         IIS logs and IIS configuration). Nothing else.

     LIST and DOMAIN modes (in addition to the above)
       - Run from a domain-joined computer, signed in with an account (or using
         -Credential with an account) that is a local administrator on every target
         computer, for example a domain admin or server-admin group account.
       - PowerShell Remoting (WinRM) enabled on every target computer. It is on by default
         on Windows Server 2012 and later. Turn it on with Group Policy, or on a single
         computer by running:   Enable-PSRemoting -Force
       - Firewall: TCP port 5985 (WinRM over HTTP) open from this computer to the targets.
         To test one server, run:   Test-WSMan SERVERNAME
       - Use computer names (short or fully qualified), not IP addresses. IP addresses
         need extra WinRM TrustedHosts configuration.

     DOMAIN mode only (in addition to the above)
       - The Active Directory PowerShell module (part of RSAT). To install it:
           Windows Server :  Install-WindowsFeature RSAT-AD-PowerShell
           Windows 10/11  :  Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
         Domain controllers already have it.

    ======================================================================================
     STEP-BY-STEP: RUNNING IN POWERSHELL ISE (ELEVATED)
    ======================================================================================
      1. Click Start, type  PowerShell ISE , right-click "Windows PowerShell ISE"
         (NOT the "(x86)" one) and choose "Run as administrator". Click Yes.
         The title bar must start with "Administrator:".
      2. If you only see a blue pane, click View > Show Script Pane (or press Ctrl+R).
      3. Click File > Open and open IIS_Security_Check.ps1 (or File > New, paste the whole
         script into the white script pane, then File > Save As  C:\Temp\IIS_Security_Check.ps1 ).
         If C:\Temp does not exist, create it with "New folder" in the Save dialog.
      4. Click in the blue console pane at the bottom, type these lines and press Enter
         after each one:
             Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
             Unblock-File -Path 'C:\Temp\IIS_Security_Check.ps1'
         This affects only this ISE window. It does not change the computer's policy.
      5. Choose how to run it - EITHER:

         OPTION A - Press F5 and use the menu
           A numbered menu appears in the blue console pane. Type a number and press
           Enter, then answer the questions (server names, days of logs, and so on).
           Type Q at the main menu to quit.

         OPTION B - Type a command in the blue console pane and press Enter, for example:
             & 'C:\Temp\IIS_Security_Check.ps1'                                  (this computer)
             & 'C:\Temp\IIS_Security_Check.ps1' -ComputerName WEB01,WEB02,APP03  (named servers)
             & 'C:\Temp\IIS_Security_Check.ps1' -ComputerListFile C:\Temp\servers.txt
             & 'C:\Temp\IIS_Security_Check.ps1' -Domain -ServersOnly             (all domain servers)
             & 'C:\Temp\IIS_Security_Check.ps1' -Domain -ServersOnly -Days 7     (logs: last 7 days)
           Typing a mode option (-Local, -ComputerName, -ComputerListFile or -Domain) skips
           the menu. Other options typed (such as -Days) are used and not asked again.

      6. Wait. LOCAL mode usually takes under a minute (longer with very large logs). A domain
         scan can take several minutes. A progress bar with a spinning | / - \ and a count of
         finished computers shows that it is still working.
         Do not close ISE until "Results saved to" appears.
      7. The report opens in Microsoft Edge (or Internet Explorer). Click the tabs at the top:
           "Patch status" - which computers are missing the NemesIIS / IIS2Bleed fixes
           "Scanning"     - log scan, temp files and hunt findings, summarized across servers and per server
         Because ISE is running as administrator, Edge may also run as administrator and
         show a notice about it - this is expected.
      8. To find the saved files later: press Windows key + R, type  C:\Temp\IIS_Security_Scan
         and press Enter. Double-click the .html file to open the report again.

     Server list file format (for -ComputerListFile or menu option 3): plain text, one
     computer name per line. Blank lines and lines starting with # are ignored. Commas
     also work as separators.

    ======================================================================================
     LIVE REPORT (Refresh, Install updates and Restart)
    ======================================================================================
     After a scan the report opens as a web page served by this script on this computer only
     (http://127.0.0.1:<port>/). While the script window stays open the Patch status tab has:
       Refresh           re-checks the patch status, the %SystemRoot%\Temp files and the hunt findings of
                         one computer and reloads the page (the log scan results stay from the original scan).
                         Computers in the "Could not be checked" list have a Retry button.
       Install updates   installs the missing KBs on one computer (.NET first, then the Windows
                         cumulative update), then re-checks it. You are asked to confirm first.
       Restart           shown for computers that need a restart (status RESTART REQUIRED, or a restart is
                         pending). Restarts the computer after a 30 second warning (shutdown /a cancels it),
                         waits until it has restarted and is reachable again (up to 20 minutes), then
                         checks it again. You are asked to confirm first. Never shown for the computer that
                         runs the script, and not available with -NoPatch.
       Tick boxes        tick several computers (the box in the heading ticks all shown ones) and
                         use Refresh selected / Install updates on selected / Restart selected. "Select
                         computers needing a restart" ticks the ones that need one. Only ticked computers
                         that are not hidden by a filter are used. -MaxParallelActions run at once;
                         the rest wait in a queue.
       Activity list     shows every action: Waiting, Working (with the current step), Succeeded,
                         Succeeded - restart needed, Check needed, or Failed, with the reason.
                         After each install the computer is checked again automatically; when all
                         actions have finished the page reloads with the new status.
     How Install updates works (-InstallMethod Catalog, the default): this computer looks up each KB in
     the Microsoft Update Catalog and picks the entry that matches the target's OS version and
     architecture (x64 / ARM64 / x86), downloads it once into the Updates folder under -OutputFolder
     (reused for every computer), and checks it against the catalog digest and the Microsoft
     signature. It then connects with PowerShell Remoting, copies the file into a locked-down folder on
     the target (%ProgramData%\IIS_Security_Check), installs it with wusa.exe (dism.exe for .cab) through a
     one-time scheduled task that runs as SYSTEM, and deletes the task and files afterwards. The target
     needs no internet access and no WSUS approval. If a KB cannot be downloaded or does not apply, Windows
     Update on the target (or its WSUS server) is tried once. With -InstallMethod WindowsUpdate the order is
     reversed. Computers are never restarted automatically - use the Restart button (or restart them yourself).
     If neither method can install a KB the page says why.
     Safety: the page only answers requests from this computer, needs the secret link the script
     prints, and can only act on computers that are in the report. Stop it with the Stop server
     button on the page, Ctrl+C, or after -ServerIdleMinutes of no activity. Use -NoPatch to remove
     the Install updates and Restart buttons, or -StaticReport to get a plain report file as before.
     The saved .html and PatchStatus .csv are updated with the latest status when the page stops.
     To work on a previous scan again without scanning, run the script with -Resume (newest scan) or
     -ResumeFrom <file or folder>, or choose "Reopen a previous scan" in the menu.

    ======================================================================================
     READING THE RESULTS
    ======================================================================================
     PATCH STATUS tab
      OK                 Both fixes installed and active. Nothing to do.
      IIS NOT INSTALLED  IIS is not on the computer. Nothing to do.
      RESTART REQUIRED   An update is installed but not active until the computer restarts (running IIS workers
                         keep the old code). Use the Restart button, or restart the computer yourself.
      REVIEW             Status could not be confirmed (e.g. Server 2016 or an unknown build).
      VULNERABLE         A fix is missing, or the OS has no fix (Server 2012 / 2012 R2: isolate or retire them).
                         Install the December 2026 Windows cumulative update AND the .NET
                         Framework update, restart, and run the check again.
     SCANNING tab (IIS computers only; the whole tab is part of the log scan, so -SkipLogScan skips it)
      The top has one section each for the Log scan, Temp files and Hunt, summarizing ALL servers: each
      finding shows how many servers have it and which ones (click a name to jump to that server). Below
      them every server has its own collapsed section with summary chips; click it to see its log lines,
      temp files and findings. Search box: type words (all must match); put - in front of a word to exclude it
      (php-cgi -where.exe), use "quotes" for phrases (-"Program Files"); the same works in every table's
      search and column filter boxes. "Expand all" / "Collapse all" and "Top" buttons float at the bottom right.
      Log scan
       Red banner        Suspicious patterns were found. Escalate to IT Security / your manager.
                         Rows in bold red returned a 2xx (successful) response - look at these first.
       Yellow banner     Some servers could not be fully scanned.
       Green banner      Nothing found.
       Includes the NemesIIS indicator from public reporting: a quote or newline character (raw,
       %22 %27 %0A %0D or double-encoded) in the URL path.
       Client addresses: c-ip is whatever connected to IIS. Behind a load balancer, reverse proxy or WAF that is
       the proxy, so if the log also has a forwarded-for column (X-Forwarded-For, X-Real-IP, True-Client-IP,
       CF-Connecting-IP) the real client is taken from it (the last non-private address, because clients can
       forge the start of the header) and the proxy is shown as "Via". To log it: IIS Manager, site, Logging,
       Select Fields, Add Field, Source Type "Request Header", Source "X-Forwarded-For". The header is only as
       trustworthy as the proxy that sets it; also check the proxy's own logs.
      Temp files
       Only files created or modified inside the -Days window are listed, grouped by file name.
       Red banner        Files without a valid signature were found in %SystemRoot%\Temp (bold red rows).
                         This covers programs, scripts and web pages (.asp, .aspx, .htm, ...); web pages
                         cannot be signed, so they always count. Check the SHA-256 in a reputation service
                         before trusting or deleting a file. A file that starts with "MZ" but has another
                         extension is shown as "PE executable (disguised extension)". Files named like
                         NemesIIS output (o_xxxxxx.txt) or tools seen in attacks are marked as known artifacts.
       Yellow banner     Only validly signed files were found, or some computers could not be checked.
       Green banner      No such files found.
      Hunt (high findings first; a finding is a reason to look, not proof of compromise)
       w3wp.exe starting cmd.exe, whoami.exe and other programs it has no reason to start (High);
       w3wp.exe starting vbc.exe, the VB compiler (Medium: NemesIIS compiles attacker code, but vbc.exe is also
       normal the first time a page compiles); normal children such as php-cgi.exe, dotnet.exe and csc.exe are
       Info and counted once. Also: explicit machineKeys, web shells, scheduled tasks, Defender exclusions,
       new accounts, unsigned IIS modules, dropped files, IIS workers that started before the .NET update (a
       restart is still needed), application pools that run as LocalSystem or a domain account, and
       Exchange / SharePoint / WSUS / Remote Desktop Web Access / DotNetNuke servers (patch these first).

     Exit codes (only when run outside ISE, e.g. from a scheduled task or an RMM tool -
     use -NoBrowser there):
      0 = all OK                  1 = VULNERABLE found      2 = RESTART REQUIRED
      3 = REVIEW                  4 = setup error           5 = some computers unreachable
      6 = suspicious log matches found (takes priority over 1-5)
      7 = unsigned / invalidly signed files (programs, scripts, web pages) found in %SystemRoot%\Temp (priority over 1-5, after 6)
      8 = high-severity Hunt findings (after 6 and 7, priority over 1-5)

    ======================================================================================
     TROUBLESHOOTING
    ======================================================================================
      "must be run as administrator"     Restart ISE with "Run as administrator" (step 1).
      "running scripts is disabled"      Repeat step 4 in the same ISE window.
      "ActiveDirectory module ..."       Install RSAT (see Requirements) or use LIST mode.
      The report did not open            Open C:\Temp\IIS_Security_Scan and double-click the
                                         newest .html file. If Edge was already open, check
                                         for a new tab or window.
      In the "Could not be checked" list:
        "Access is denied"               The account is not an administrator on that computer.
        "WinRM cannot complete" / "cannot connect"
                                         The computer is off, WinRM is not enabled, or the
                                         firewall blocks TCP port 5985.
        "cannot be resolved"             The name is wrong or not in DNS.

.NOTES
    Version   : 2.7.0 (2026-12-11)
    Author    : Matt Moore
    Copyright : (c) 2026 Matt Moore
    License   : MIT. Free to use, copy and modify, including commercially, as long as the copyright
                notice and this attribution are kept. Provided "as is", without warranty. See LICENSE.
    Sources   : Fixed builds and KB numbers are taken from public security-vendor advisories dated
                2026-12-09 for CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed);
                confirm them with the Microsoft Security Update Guide. Update download links point
                to the Microsoft Update Catalog (catalog.update.microsoft.com).
    Credits   : Developed with assistance from GitHub Copilot.
    Changes   : 2.7.0  -Resume / -ResumeFrom and a menu choice reopen the live page from a previous scan without scanning
                       again (each scan now saves a _State.clixml file next to its report; no credentials in it).
                       The saved data is also kept current while Refresh / Install updates / Restart actions finish.
                       Log scan: the real client address is taken from a forwarded-for column (X-Forwarded-For ...)
                       when the log has one, with the connecting proxy shown as "Via"; the IIS2Bleed correlation uses
                       it too; a warning explains how to log it when the addresses are all private. Search
                       and filter boxes accept -word to exclude and "quotes" for phrases. Fixed the Temp files
                       chip when a computer had a single file or finding.
                2.6.0  The log scan, temp files and hunt results are now one Scanning tab: summaries across all servers
                       (with server counts and a search box), then a collapsed section per server; floating
                       Top / Expand all / Collapse all buttons. The Patch status tab gets Restart buttons
                       (single and bulk) that restart a computer, wait for it and re-check it. Items from the
                       Horizon3 NemesIIS write-up: log window back to December 2, quote / newline characters in
                       the URL path, w3wp.exe starting vbc.exe, IIS workers older than the .NET update,
                       application pool identities, Exchange / SharePoint / WSUS / RD Web Access / DotNetNuke
                       servers. Expected w3wp.exe children (php-cgi.exe, dotnet.exe, compilers) are Info and
                       counted once. Fixed: the patch status CSV, screen output and exit codes 1-5 were empty.
                2.5.0  New Hunt tab with checks taken from public NemesIIS / IIS2Bleed reporting (explicit machineKeys,
                       HTTP/2 and HTTP/3, web shells in the web roots, w3wp.exe child processes, suspicious
                       scheduled tasks, Defender exclusions, new accounts, unsigned IIS modules, dropped files);
                       log scan adds the IIS2Bleed 404-then-206 correlation, padded long requests, ~1.con
                       and the HTTP.sys error logs; the Temp files tab lists only files created or modified
                       in the -Days window and flags known NemesIIS file names (o_xxxxxx.txt ...); -SinceDate.
                2.4.2  The temp folder check is part of the log scan (-SkipLogScan skips both; the separate
                       -SkipTempScan switch is gone). Refresh re-checks the temp folder and updates the Temp
                       files table.
                2.4.1  The temp check also covers script files (.ps1 .vbs .js .py .php ...) and web pages
                       (.asp .aspx .ashx .asmx .cshtml .php .jsp .htm .html ...); the tab is now "Temp files".
                2.4.0  Log scan also looks for "end sub", "end+sub" and "end%20sub"; new Temp files tab lists
                       executable files (by extension and by MZ header) in %SystemRoot%\Temp on IIS
                       computers with signature, hash and age (part of the log scan, exit code 7).
                2.3.0  Install updates downloads each KB from the Microsoft Update Catalog on this computer
                       (matched to the target's OS and architecture, digest and signature checked),
                       copies it to the target and installs it there; Windows Update is the fallback
                       (-InstallMethod).
                2.2.0  Live report: tick several computers and Refresh / Install updates on all of them
                       (-MaxParallelActions at a time); an Activity list monitors every action
                       (waiting, stage, succeeded, restart needed, failed) and the page reloads with
                       fresh status when everything has finished.
                2.1.0  The totals at the top of each tab follow the table filters and say which filter
                       they are based on (with a Clear filters link).
                2.0.0  Live report: the report is served from a local web page (127.0.0.1 only) with a
                       Refresh button per computer and an Install updates button that installs the
                       missing KBs remotely through Windows Update. See LIVE REPORT in the help.
                1.3.0  Report tables can be sorted (click a column heading) and filtered (per-column
                       boxes plus a search box).
                1.2.1  Spinning progress bar with finished-computer count while checks run.
                1.2.0  Only the .NET Framework updates matching the installed .NET versions are listed;
                       install order and restart guidance added to the report.
                1.1.0  Interactive menu (default); Microsoft Update Catalog links in the report.
                1.0.0  Initial release: patch status and IIS log scan, local/list/domain modes.

.PARAMETER Local
    Check only this computer. This is the default when no other option is given.

.PARAMETER ComputerName
    One or more computer names to check, separated by commas.

.PARAMETER ComputerListFile
    Path to a text file with one computer name per line. Can be combined with -ComputerName.

.PARAMETER Domain
    Check every enabled Windows computer in Active Directory.

.PARAMETER SearchBase
    DOMAIN mode: limit the search to one OU, e.g. "OU=Servers,DC=example,DC=com".

.PARAMETER ServersOnly
    DOMAIN mode: check only computers running Windows Server. Much faster in large domains.

.PARAMETER StaleDays
    DOMAIN mode: skip computers that have not logged on to the domain in this many days
    (default 90). Use 0 to check all of them.

.PARAMETER Days
    LOG SCAN: scan log files (and temp folder files) written within this many days. The default reaches back to
    December 2, 2026, when the flaw was reported (minimum 4 days, at most 60).

.PARAMETER LogPath
    LOG SCAN: skip automatic log folder discovery and scan only these folders on every target.

.PARAMETER Pattern
    LOG SCAN: regular expressions to search for (case-insensitive). Defaults to the list below.

.PARAMETER Resume
    Reopens the live report (Refresh, Install updates, Restart buttons) from the newest saved scan in
    -OutputFolder, without scanning again. Every scan saves its data next to the report in a file named
    IIS_Security_<mode>_<date_time>_State.clixml (it never contains credentials). The results are as of that scan;
    use Refresh on the page to check a computer again. If the scan used -Credential you are asked for it again.
    Scans made before version 2.7.0 have no saved data and cannot be reopened. You can also choose
    "Reopen a previous scan" in the menu.

.PARAMETER ResumeFrom
    Like -Resume, but for a specific scan: the path of a _State.clixml file, of the report .html, or of a folder
    (the newest saved scan in it is used).

.PARAMETER SinceDate
    The date the NemesIIS / IIS2Bleed fixes were released (default 2026-12-08). The Hunt checks only report web
    root files, scheduled tasks, events and dropped files created or changed on or after this date.

.PARAMETER SkipLogScan
    Check patch status only: do not scan the IIS logs, do not look for program, script or web page
    files in %SystemRoot%\Temp, and do not run the Hunt checks (they are all part of the log scan).
    The Scanning tab says they were skipped.

.PARAMETER MaxHitsPerServer
    LOG SCAN: cap on matching lines returned per server (all matches are still counted).
    Default 50000. 0 = no cap.

.PARAMETER HtmlDetailLimit
    LOG SCAN: maximum match detail rows shown in the report (the CSV has every returned hit).
    Default 2000. 0 = omit the detail table.

.PARAMETER Credential
    LIST/DOMAIN mode: connect to the targets with a different admin account.
    Example:  -Credential (Get-Credential)

.PARAMETER ThrottleLimit
    LIST/DOMAIN mode: number of computers checked at the same time (default 32).

.PARAMETER OutputFolder
    Where results are saved. Default: C:\Temp\IIS_Security_Scan

.PARAMETER NoMenu
    Do not show the menu when no mode is given; check this computer instead.

.PARAMETER StaticReport
    Do not start the local report web page. The report is saved and opened as a plain file, so the
    Refresh and Install updates buttons are not available.

.PARAMETER NoPatch
    Live report only: show the Refresh buttons but not the Install updates buttons.

.PARAMETER ServerIdleMinutes
    Live report only: stop the local web server after this many minutes without any activity
    (default 60). Use 0 to never stop it automatically.

.PARAMETER InstallMethod
    Live report only: how Install updates gets the KBs onto a computer.
      Catalog        (default) This computer downloads the update from the Microsoft Update Catalog, matched
                     to the target's OS and architecture, copies it to the target and installs it there.
                     The target needs no internet access and no WSUS approval. If that fails for a KB,
                     Windows Update on the target is tried.
      WindowsUpdate  The target's own update source (Windows Update or WSUS) is asked first. KBs it does
                     not offer are then downloaded from the catalog as above.
    Downloads are saved in the Updates folder inside -OutputFolder and reused for every computer.

.PARAMETER MaxParallelActions
    Live report only: how many Refresh / Install updates actions run at the same time when several
    computers are selected (default 5). The rest wait in a queue.

.PARAMETER NoBrowser
    Save the report but do not open a browser and do not start the web page (for scheduled tasks
    and RMM tools).

.EXAMPLE
    & 'C:\Temp\IIS_Security_Check.ps1'
    Checks this computer and opens the two-tab report.

.EXAMPLE
    & 'C:\Temp\IIS_Security_Check.ps1' -ComputerName WEB01,WEB02 -Days 7
    Checks two servers; scans the last 7 days of IIS logs.

.EXAMPLE
    & 'C:\Temp\IIS_Security_Check.ps1' -ComputerListFile C:\Temp\servers.txt
    Checks every server listed in the text file.

.EXAMPLE
    & 'C:\Temp\IIS_Security_Check.ps1' -Domain -ServersOnly
    Checks every enabled Windows Server computer in the domain.

.EXAMPLE
    & 'C:\Temp\IIS_Security_Check.ps1' -Domain -SearchBase "OU=Servers,DC=example,DC=com" -Credential (Get-Credential)
    Checks computers in one OU, connecting with a different admin account.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File C:\Temp\IIS_Security_Check.ps1 -Domain -ServersOnly -NoBrowser
    Unattended run (scheduled task / RMM): saves the report and returns an exit code.
#>
[CmdletBinding()]
param(
    [switch]$Local,
    [string[]]$ComputerName,
    [string]$ComputerListFile,
    [switch]$Domain,
    [string]$SearchBase,
    [switch]$ServersOnly,
    [int]$StaleDays = 90,

    [ValidateRange(1, 3650)]
    [int]$Days = [Math]::Max(4, [Math]::Min(60, [int][Math]::Ceiling(((Get-Date).Date.AddDays(1) - [datetime]'2026-12-02').TotalDays))),
    [string[]]$LogPath,
    [string[]]$Pattern = @(
        'aspnet_webadmin',
        'externalsource',
        'shared.sub.new',
        '%u2028',
        '%u201c',
        '%u201d',
        '%e2%80%a8',
        '%e2%80%9c',
        '%e2%80%9d',
        '/\.\.\./',
        '%2e%2e%2e',
        '%5c%2e%2e',
        '\(S\(',
        '\(X\(',
        'end sub',
        'end\+sub',
        'end%20sub',
        '~\d\.con\b'
    ),
    [switch]$SkipLogScan,
    [ValidateRange(0, 10000000)]
    [int]$MaxHitsPerServer = 50000,
    [ValidateRange(0, 100000)]
    [int]$HtmlDetailLimit = 2000,

    [System.Management.Automation.PSCredential]$Credential,
    [ValidateRange(1, 256)]
    [int]$ThrottleLimit = 32,
    [string]$OutputFolder = 'C:\Temp\IIS_Security_Scan',
    [switch]$NoMenu,
    [switch]$StaticReport,
    [switch]$NoPatch,
    [ValidateRange(0, 1440)]
    [int]$ServerIdleMinutes = 60,
    [ValidateRange(1, 64)]
    [int]$MaxParallelActions = 15,
    [ValidateSet('Catalog', 'WindowsUpdate')]
    [string]$InstallMethod = 'Catalog',
    [datetime]$SinceDate = [datetime]'2026-12-08',
    [switch]$Resume,
    [string]$ResumeFrom,
    [switch]$NoBrowser
)

$ScriptVersion = '2.7.0'
# Labels of the log detections that are not simple text patterns (they are produced inside $RemoteBlock; keep in step).
$LogExtraLabels = @('Long request padded with one repeated character (100+ in a row)',
                    'IIS2Bleed pattern: 404 on a short (8.3) name followed by 206 from the same client',
                    'NemesIIS indicator: quote or newline character (encoded or not) in the URL path')

#region ---- Fix reference tables (update these if Microsoft revises the bulletins) ----
# IIS2Bleed (CVE-2026-145705): Windows cumulative update. Patched when OS build UBR >= Ubr.
$IIS2BleedFixes = @(
    @{ Build=26100; Server=$true;  Ubr=34029; HotUbr=33917; KB='KB5134635'; HotKB='KB5134633' } # Server 2025
    @{ Build=20348; Server=$true;  Ubr=6016;  KB='KB5133464' }                                  # Server 2022
    @{ Build=17763; Server=$null;  Ubr=9623;  KB='KB5134640' }                                  # Server 2019 / Win10 1809
    @{ Build=26100; Server=$false; Ubr=10248; HotUbr=10185; KB='KB5135566'; HotKB='KB5135659' } # Win11 24H2
    @{ Build=26200; Server=$false; Ubr=10248; HotUbr=10185; KB='KB5135566'; HotKB='KB5135659' } # Win11 25H2
    @{ Build=26300; Server=$false; Ubr=10248; HotUbr=10185; KB='KB5135566'; HotKB='KB5135659' } # Win11 26H2
    @{ Build=28000; Server=$false; Ubr=3779;  KB='KB5135564' }                                  # Win11 26H1
    @{ Build=19044; Server=$false; Ubr=7940;  KB='KB5134642' }                                  # Win10 21H2
    @{ Build=19045; Server=$false; Ubr=7940;  KB='KB5134642' }                                  # Win10 22H2
)

# NemesIIS (CVE-2026-142748): .NET Framework update KBs by OS build. Fw lists the .NET Framework versions each
# KB covers (source: Microsoft Learn, "December 2026 cumulative update - .NET Framework").
$NemesIISKBs = @{
    26100 = @( @{ KB='KB5137282'; Fw=@('3.5','4.8.1') } )
    26200 = @( @{ KB='KB5137282'; Fw=@('3.5','4.8.1') } )
    26300 = @( @{ KB='KB5137299'; Fw=@('3.5','4.8.1') } )
    28000 = @( @{ KB='KB5137297'; Fw=@('4.8.1') }, @{ KB='KB5138063'; Fw=@('3.5') } )
    22631 = @( @{ KB='KB5137286'; Fw=@('3.5','4.8.1') } )
    20348 = @( @{ KB='KB5137287'; Fw=@('3.5','4.8') },   @{ KB='KB5137284'; Fw=@('3.5','4.8.1') } )
    17763 = @( @{ KB='KB5137289'; Fw=@('3.5','4.8') },   @{ KB='KB5137290'; Fw=@('3.5','4.7.2') } )
    14393 = @( @{ KB='KB5137295'; Fw=@('4.8') },         @{ KB='KB5134786'; Fw=@('3.5','4.6.2','4.7','4.7.1','4.7.2') } )
    19044 = @( @{ KB='KB5137288'; Fw=@('3.5','4.8') },   @{ KB='KB5137285'; Fw=@('3.5','4.8.1') } )
    19045 = @( @{ KB='KB5137288'; Fw=@('3.5','4.8') },   @{ KB='KB5137285'; Fw=@('3.5','4.8.1') } )
}

function Get-Net4Label([int]$Release) {
    if     ($Release -ge 533320) { '4.8.1' }
    elseif ($Release -ge 528040) { '4.8' }
    elseif ($Release -ge 461808) { '4.7.2' }
    elseif ($Release -ge 461308) { '4.7.1' }
    elseif ($Release -ge 460798) { '4.7' }
    elseif ($Release -ge 394802) { '4.6.2' }
}

function Get-Net4Fix([int]$Release, [int]$Build) {
    if     ($Release -ge 533320) { @{ Family='4.8.1'; Min = $(if ($Build -eq 26300) {'4.8.10011.0'} else {'4.8.9366.0'}) } }
    elseif ($Release -ge 528040) { @{ Family='4.8';         Min='4.8.4813.0' } }
    elseif ($Release -ge 394802) { @{ Family='4.6.2-4.7.2'; Min='4.7.4152.0' } }
    elseif ($Release -gt 0)      { @{ Family='<4.6.2 (unsupported)'; Min=$null } }
}
function Get-Net35Min([int]$Build) {
    switch ($Build) { 14393 {'2.0.50727.8990'} 17763 {'2.0.50727.9077'} default {'2.0.50727.9192'} }
}
#endregion

#region ---- Collection block (runs ON each computer checked) -----------------
# Returns: one 'Vuln' record (patch data), then - unless the log scan is skipped -
# zero or more 'Hit' records and one 'Summary' record for the log scan.
$RemoteBlock = {
    param([int]$Days, [string[]]$Patterns, [string[]]$LogPathOverride, [int]$MaxHits, [bool]$SkipLogScan, [bool]$SkipTempScan = $true, [string]$SinceDateText = '')
    Set-StrictMode -Off

    # =================== PART 1: PATCH STATUS DATA ===================
    function Get-FileVer([string[]]$Paths) {
        foreach ($p in $Paths) {
            if (Test-Path $p) {
                $vi = (Get-Item $p).VersionInfo
                return '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
            }
        }
        $null
    }

    $os      = Get-CimInstance Win32_OperatingSystem
    $cv      = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $inetStp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
    $svc     = Get-Service -Name W3SVC -ErrorAction SilentlyContinue

    # OS release version: DisplayVersion (20H2+, Win11, Server 2022/2025), else ReleaseId (1607/1809), else N/A
    $osVersion = if ($cv.DisplayVersion) { $cv.DisplayVersion } elseif ($cv.ReleaseId) { $cv.ReleaseId } else { 'N/A' }

    $d = [ordered]@{
        RecordType   = 'Vuln'
        ComputerName = $env:COMPUTERNAME
        IISInstalled = [bool]($svc -or $inetStp)     # counts even if W3SVC is stopped or disabled
        OSName       = $os.Caption
        OSVersion    = $osVersion
        Build        = [int]$cv.CurrentBuildNumber
        UBR          = [int]$cv.UBR
        IsServer     = ($os.ProductType -ne 1)
        Arch         = $(switch ($(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE })) { 'AMD64' { 'x64' } 'ARM64' { 'ARM64' } default { 'x86' } })
        LastBoot     = $os.LastBootUpTime
    }

    if ($d.IISInstalled) {
        $comp  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
        $ndp4  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
        $ndp35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
        $w     = $env:windir

        $iisVer = $null
        if ($inetStp) {
            $iisVer = if ($inetStp.VersionString) { $inetStp.VersionString -replace '^Version\s*','' }
                      else { '{0}.{1}' -f $inetStp.MajorVersion, $inetStp.MinorVersion }
        }

        $d.IISVersion    = $iisVer
        $d.W3SVCStatus   = if ($svc) { "$($svc.Status) / $($svc.StartType)" } else { 'Not present' }
        $d.AspNet45      = [bool]($comp -and $comp.ASPNET45 -eq 1)
        $d.AspNet35      = [bool]($comp -and $comp.ASPNET -eq 1)
        $d.NetRelease    = [int]$ndp4.Release
        $d.Net35         = [bool]($ndp35 -and $ndp35.Install -eq 1)
        $d.SystemWeb4    = Get-FileVer @("$w\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
                                         "$w\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
        $d.SystemWeb2    = Get-FileVer @("$w\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
                                         "$w\assembly\GAC_32\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
        $d.HotFixes      = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { $_.HotFixID })
        $d.PendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    }
    [pscustomobject]$d

    # =================== PART 1b: EXECUTABLE FILES IN %SYSTEMROOT%\Temp (IIS computers only) ===================
    if ($d.IISInstalled -and -not $SkipTempScan) {
        $tempDir    = Join-Path $env:SystemRoot 'Temp'
        $tempStart  = (Get-Date).AddDays(-$Days)
        $webExt     = @('.asp', '.aspx', '.ashx', '.asmx', '.ascx', '.asax', '.master', '.cshtml', '.vbhtml', '.svc', '.php', '.jsp', '.jspx',
                        '.cfm', '.htm', '.html', '.shtml', '.xhtml')
        $scriptExt  = @('.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.ps1xml', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.wsc', '.sct',
                        '.hta', '.jar', '.py', '.pl', '.rb', '.sh')
        $execExt    = @('.exe', '.dll', '.scr', '.com', '.sys', '.cpl', '.ocx', '.msi', '.msp', '.pif') + $scriptExt + $webExt
        $maxEnum    = 200000
        $maxReport  = 5000
        $tErrors    = New-Object System.Collections.Generic.List[string]
        $tFound     = 0
        $tUnsigned  = 0
        $tTruncated = $false
        $tStatus    = 'Scanned'
        $enumerated = 0

        function Get-FileSha256([string]$Path) {
            $fs = $null
            try {
                $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
                $sha = [System.Security.Cryptography.SHA256]::Create()
                return (([BitConverter]::ToString($sha.ComputeHash($fs))) -replace '-', '').ToLower()
            }
            catch { return $null }
            finally { if ($fs) { $fs.Dispose() } }
        }
        function Test-PEHeader([string]$Path) {
            $fs = $null
            try {
                $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
                $b = New-Object byte[] 2
                return (($fs.Read($b, 0, 2) -eq 2) -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A)
            }
            catch { return $false }
            finally { if ($fs) { $fs.Dispose() } }
        }
        # Names and markers seen in public reporting of NemesIIS (CVE-2026-142748) attacks.
        $knownNames = @('zz.exe', 'main.exe', 'i.bat', 'b.bat', 'p.ps1', 'agent.exe', 'iis2.exe', 'rns.exe', 'install-1.bat', 'finalnimagent.exe',
                        'sspicli.dll', 'mswsock.dll', 'ms-render.exe', 'runtime.dll', 'runtime.png', 'shell.aspx', 'cfa64.exe', 'run.exe', 'm25.exe')
        function Get-KnownArtifact($fi) {
            if ($fi.Name -match '^o_[A-Za-z0-9]{6}\.txt$') {
                $marker = $false
                try { $marker = ((Get-Content -LiteralPath $fi.FullName -TotalCount 40 -ErrorAction Stop) -join "`n") -match 'NEMESIIS' } catch {}
                if ($marker) { return 'NemesIIS command output file (contains the NEMESIIS marker)' }
                return 'Name matches NemesIIS command output files (o_xxxxxx.txt)'
            }
            if ($knownNames -contains $fi.Name.ToLower()) { return 'Name used in reported NemesIIS attacks' }
            return $null
        }

        if (-not (Test-Path -LiteralPath $tempDir -PathType Container)) {
            $tStatus = 'Folder not found'
        }
        else {
            $stack = New-Object System.Collections.Generic.Stack[string]
            $stack.Push($tempDir)
            while ($stack.Count -gt 0 -and $enumerated -lt $maxEnum) {
                $dir = $stack.Pop()
                try {
                    $di = New-Object System.IO.DirectoryInfo($dir)
                    foreach ($sub in $di.EnumerateDirectories()) {
                        if (-not ($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $stack.Push($sub.FullName) }
                    }
                    foreach ($fi in $di.EnumerateFiles()) {
                        $enumerated++
                        if ($enumerated -ge $maxEnum) { $tTruncated = $true; break }
                        # Only files created or modified inside the scan window (-Days) are examined and listed.
                        if ($fi.LastWriteTime -lt $tempStart -and $fi.CreationTime -lt $tempStart) { continue }
                        $ext   = $fi.Extension.ToLower()
                        $isExt = $execExt -contains $ext
                        $isPE  = $false
                        if ($fi.Length -ge 64) { $isPE = Test-PEHeader $fi.FullName }
                        $artifact = Get-KnownArtifact $fi
                        if (-not ($isExt -or $isPE -or $artifact)) { continue }

                        if ($tFound -ge $maxReport) { $tTruncated = $true; continue }
                        $tFound++
                        $sigStatus = 'Unknown'; $signer = $null
                        if ($webExt -contains $ext) {
                            $sigStatus = 'Not signable'   # web pages cannot carry an Authenticode signature
                        } else {
                            try {
                                $sig = Get-AuthenticodeSignature -LiteralPath $fi.FullName -ErrorAction Stop
                                $sigStatus = "$($sig.Status)"
                                if ($sig.SignerCertificate) { $signer = ($sig.SignerCertificate.Subject -replace '^.*?CN=("?)([^,"]+).*$', '$2') }
                            } catch { $sigStatus = 'Unreadable' }
                        }
                        if ($sigStatus -ne 'Valid') { $tUnsigned++ }
                        $vi = $null; try { $vi = $fi.VersionInfo } catch {}
                        $kind = if ($isPE) { 'PE executable' } elseif ($webExt -contains $ext) { 'Web page / server script' } elseif ($scriptExt -contains $ext) { 'Script' } elseif ($ext -in '.msi', '.msp') { 'Installer' } elseif ($isExt) { 'Executable type' } else { 'Known attack artifact' }
                        if ($isPE -and -not $isExt) { $kind = 'PE executable (disguised extension)' }

                        [pscustomobject]@{
                            RecordType      = 'TempFile'
                            ComputerName    = $env:COMPUTERNAME
                            Path            = $fi.FullName
                            Name            = $fi.Name
                            Extension       = $fi.Extension
                            Kind            = $kind
                            Artifact        = $artifact
                            SizeKB          = [math]::Round($fi.Length / 1KB, 1)
                            CreatedUtc      = $fi.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm')
                            ModifiedUtc     = $fi.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm')
                            SignatureStatus = $sigStatus
                            Signer          = $signer
                            Company         = $(if ($vi) { $vi.CompanyName } else { $null })
                            Product         = $(if ($vi) { $vi.ProductName } else { $null })
                            FileVersion     = $(if ($vi) { $vi.FileVersion } else { $null })
                            Sha256          = Get-FileSha256 $fi.FullName
                        }
                    }
                }
                catch { $tErrors.Add("${dir}: $($_.Exception.Message)") }
            }
        }
        [pscustomobject]@{
            RecordType   = 'TempSummary'
            ComputerName = $env:COMPUTERNAME
            Status       = $tStatus
            Folder       = $tempDir
            FilesFound   = $tFound
            Unsigned     = $tUnsigned
            Truncated    = $tTruncated
            Errors       = (($tErrors | Select-Object -First 5) -join ' | ')
        }
    }

    # =================== PART 1c: HUNT - other indicators from NemesIIS / IIS2Bleed reporting (IIS computers only) ===================
    # Every result is a 'Finding' record. Machine key values are never read into the results.
    if ($d.IISInstalled -and -not $SkipTempScan) {
        $since = [datetime]'2026-12-08'
        if ($SinceDateText) { try { $since = [datetime]$SinceDateText } catch {} }
        $findings = New-Object System.Collections.Generic.List[object]
        function Add-Finding([string]$Check, [string]$Severity, [string]$Subject, [string]$Detail, $When) {
            if ($Detail.Length -gt 600) { $Detail = $Detail.Substring(0, 600) + '...' }
            if ($Subject.Length -gt 400) { $Subject = $Subject.Substring(0, 400) + '...' }
            $findings.Add([pscustomobject]@{
                RecordType = 'Finding'; ComputerName = $env:COMPUTERNAME; Check = $Check; Severity = $Severity
                Subject = $Subject; Detail = $Detail
                TimeUtc = $(if ($When) { ([datetime]$When).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') } else { $null }) })
        }
        function Get-Sig([string]$Path) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                return [pscustomobject]@{ Status = "$($s.Status)"; Signer = $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }) }
            } catch { return [pscustomobject]@{ Status = 'Unreadable'; Signer = '' } }
        }

        function Get-EventsSafe([string]$Xml, [int]$Max, [string]$What, [bool]$Report) {
            try { return @(Get-WinEvent -FilterXml $Xml -MaxEvents $Max -ErrorAction Stop) }
            catch {
                if ($Report -and $_.Exception.Message -notmatch 'No events were found') {
                    Add-Finding 'Check error' 'Info' $What "Could not read the log: $($_.Exception.Message)" $null
                }
                return @()
            }
        }

        $infoKids = @{}   # expected w3wp.exe children are counted and reported once each, so they do not drown out real findings
        function Add-ChildInfo($Rt, [string]$Path, [string]$Cmd, $When, [string]$Source) {
            $k = "$($Rt.Check) ($Source)|$Path"
            if ($infoKids.ContainsKey($k)) { $infoKids[$k].Count++; return }
            $infoKids[$k] = @{ Rt = $Rt; Path = $Path; Cmd = $Cmd; When = $When; Source = $Source; Count = 1 }
        }
        function Get-ChildRating([string]$Path, [string]$Name) {
            $leaf = $Name; if ($Path) { $leaf = $Path.Substring($Path.LastIndexOf('\') + 1) }
            $leaf = "$leaf".ToLower()
            $std  = [bool]($Path -match '^[A-Za-z]:\\(Program Files( \(x86\))?|Windows)\\')
            if ($leaf -eq 'vbc.exe') {
                return @{ Severity = 'Medium'; Check = 'w3wp.exe started the Visual Basic compiler (vbc.exe)'
                          Note = 'NemesIIS makes ASP.NET compile attacker code; Huntress saw vbc.exe start twice for each exploit attempt that reached the compiler. It is also normal the first time a page is compiled after a deployment, so compare the time with your deployments and with the log scan results.' }
            }
            if ($leaf -in 'csc.exe', 'cvtres.exe') { return @{ Severity = 'Info'; Check = 'w3wp.exe started the .NET compiler'; Note = 'Normal when ASP.NET compiles a page.' } }
            if ($std -and $leaf -in 'php-cgi.exe', 'dotnet.exe') {
                return @{ Severity = 'Info'; Check = 'w3wp.exe started an expected host process (PHP FastCGI / ASP.NET Core)'; Note = 'Normal for sites that run PHP or ASP.NET Core under IIS.' }
            }
            return $null
        }

        # --- web roots and applicationHost.config
        $ahPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        $ahXml  = $null
        $webRoots = New-Object System.Collections.Generic.List[string]
        try {
            if (Test-Path -LiteralPath $ahPath) {
                [xml]$ahXml = Get-Content -LiteralPath $ahPath -Raw -ErrorAction Stop
                foreach ($vd in $ahXml.SelectNodes('//virtualDirectory')) {
                    $pp = $vd.GetAttribute('physicalPath')
                    if ($pp) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($pp).TrimEnd('\')) }
                }
            }
        } catch { Add-Finding 'Check error' 'Info' 'applicationHost.config' "Could not read it: $($_.Exception.Message)" $null }
        $webRoots.Add((Join-Path $env:SystemDrive 'inetpub\wwwroot'))
        $roots2 = @($webRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Sort-Object -Unique)

        # --- 1. HTTP/2 and HTTP/3 (IIS2Bleed needs one of them)
        try {
            $hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
            $h2 = if ($null -ne $hp.EnableHttp2Tls -and $hp.EnableHttp2Tls -eq 0) { 'disabled' } else { 'enabled (default)' }
            $h3 = if ($null -ne $hp.EnableHttp3 -and $hp.EnableHttp3 -eq 1) { 'enabled' } else { 'not enabled' }
            Add-Finding 'HTTP/2 and HTTP/3' 'Info' 'HTTP.sys' "HTTP/2 over TLS: $h2. HTTP/3: $h3. IIS2Bleed (CVE-2026-145705) is only reachable over HTTP/2 or HTTP/3." $null
        } catch {}

        # --- 2. Explicit machineKey entries (values are NOT read into the results)
        try {
            $cfgs = New-Object System.Collections.Generic.List[string]
            foreach ($fw in 'Framework64', 'Framework') {
                foreach ($ver in 'v4.0.30319', 'v2.0.50727') {
                    foreach ($n in 'web.config', 'machine.config') {
                        $p = Join-Path $env:windir "Microsoft.NET\$fw\$ver\Config\$n"
                        if (Test-Path -LiteralPath $p) { $cfgs.Add($p) }
                    }
                }
            }
            foreach ($r in $roots2) {
                foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -Filter 'web.config' -File -ErrorAction SilentlyContinue | Select-Object -First 2000)) { $cfgs.Add($f.FullName) }
            }
            foreach ($p in ($cfgs | Sort-Object -Unique)) {
                $txt = $null; try { $txt = [System.IO.File]::ReadAllText($p) } catch {}
                if ($txt -and $txt -match '(?is)<machineKey\b[^>]*\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[^"]+"') {
                    $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
                    $changed = if ($fi -and $fi.LastWriteTime -ge $since) { ' The file changed after the disclosure date.' } else { '' }
                    Add-Finding 'Explicit machineKey' 'Medium' $p ('An explicit machineKey is set (values not shown). A key read through IIS2Bleed or NemesIIS stays valid after patching: rotate it and other secrets if the server was exposed.' + $changed) $(if ($fi) { $fi.LastWriteTime })
                }
            }
        } catch { Add-Finding 'Check error' 'Info' 'machineKey search' $_.Exception.Message $null }

        # --- 3. Web shells: script files in the web roots created or changed since the disclosure date
        try {
            $siteExt   = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.asp', '.cshtml', '.vbhtml', '.svc', '.php', '.jsp', '.master', '.config')
            $indicator = '(?i)Convert\.FromBase64String|System\.Diagnostics\.Process|Process\.Start|ProcessStartInfo|cmd\.exe|powershell|Assembly\.Load|WScript\.Shell|\beval\s*\(|Runtime\.getRuntime\(\)\.exec|ValidationKeyInternal|DecryptionKeyInternal|NEMESIIS|certutil|FromBase64String'
            $count = 0
            foreach ($r in $roots2) {
                foreach ($fi in (Get-ChildItem -LiteralPath $r -Recurse -File -ErrorAction SilentlyContinue)) {
                    if ($count -ge 300) { break }
                    if ($siteExt -notcontains $fi.Extension.ToLower()) { continue }
                    if ($fi.LastWriteTime -lt $since -and $fi.CreationTime -lt $since) { continue }
                    $count++
                    $hits = @()
                    if ($fi.Length -le 1MB) {
                        $t = $null; try { $t = [System.IO.File]::ReadAllText($fi.FullName) } catch {}
                        if ($t) { $hits = @([regex]::Matches($t, $indicator) | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique) }
                    }
                    $sev = if ($hits.Count -gt 0) { 'High' } else { 'Medium' }
                    $det = "Created $($fi.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm')) UTC, modified $($fi.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm')) UTC, $($fi.Length) bytes, SHA-256 $(Get-FileSha256 $fi.FullName)."
                    if ($hits.Count -gt 0) { $det += ' Contains: ' + ($hits -join ', ') + '.' } else { $det += ' May be a normal deployment; check it was expected.' }
                    Add-Finding 'Web root file created or changed since the disclosure date' $sev $fi.FullName $det $fi.LastWriteTime
                }
            }
            if ($count -ge 300) { Add-Finding 'Web root file created or changed since the disclosure date' 'Info' 'Limit reached' 'Only the first 300 files are listed.' $null }
        } catch { Add-Finding 'Check error' 'Info' 'Web root file search' $_.Exception.Message $null }

        # --- 4. Processes: children of w3wp.exe, and anything running from Temp / Public
        try {
            $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
            $w3ids = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
            foreach ($c in @($procs | Where-Object { $w3ids -contains $_.ParentProcessId -and $_.Name -notmatch '^(conhost|werfault)\.exe$' })) {
                $rt = Get-ChildRating $c.ExecutablePath $c.Name
                if ($rt -and $rt.Severity -eq 'Info') { Add-ChildInfo $rt "$($c.Name)" "$($c.CommandLine)" $c.CreationDate 'running now' }
                elseif ($rt) { Add-Finding ($rt.Check + ' (running now)') $rt.Severity "$($c.Name) (PID $($c.ProcessId))" "$($rt.Note) Command line: $($c.CommandLine)" $c.CreationDate }
                else     { Add-Finding 'Child process of w3wp.exe (running now)' 'High' "$($c.Name) (PID $($c.ProcessId))" "Command line: $($c.CommandLine)" $c.CreationDate }
            }
            foreach ($c in @($procs | Where-Object { $_.ExecutablePath -match '\\Windows\\Temp\\|\\Users\\Public\\' })) {
                Add-Finding 'Process running from a Temp or Public folder' 'High' $c.ExecutablePath "PID $($c.ProcessId). Command line: $($c.CommandLine)" $c.CreationDate
            }
            foreach ($c in @($procs | Where-Object { $_.Name -match '^(xmrig|godpotato|mimikatz|finalnimagent|minermonitor)' })) {
                Add-Finding 'Known attack tool running' 'High' "$($c.Name) (PID $($c.ProcessId))" "Command line: $($c.CommandLine)" $c.CreationDate
            }
        } catch { Add-Finding 'Check error' 'Info' 'Process list' $_.Exception.Message $null }

        # --- 5. Past w3wp.exe child processes (Security 4688 / Sysmon 1), if process creation was recorded
        try {
            $w3path = (Join-Path $env:windir 'System32\inetsrv\w3wp.exe')
            $stamp  = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
            $skipChild = '^(conhost|werfault)\.exe$'
            $q = "<QueryList><Query Id='0' Path='Security'><Select Path='Security'>*[System[(EventID=4688) and TimeCreated[@SystemTime&gt;='$stamp']]] and *[EventData[Data[@Name='ParentProcessName']='$w3path']]</Select></Query></QueryList>"
            foreach ($ev in (Get-EventsSafe $q 3000 'Security log (w3wp.exe child processes)' $true)) {
                $x = [xml]$ev.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
                if ((Split-Path $dd.NewProcessName -Leaf) -match $skipChild) { continue }
                $rt = Get-ChildRating $dd.NewProcessName ''
                if ($rt -and $rt.Severity -eq 'Info') { Add-ChildInfo $rt $dd.NewProcessName "$($dd.CommandLine)" $ev.TimeCreated 'Security log 4688' }
                elseif ($rt) { Add-Finding ($rt.Check + ' (Security log 4688)') $rt.Severity $dd.NewProcessName "$($rt.Note) Command line: $($dd.CommandLine)" $ev.TimeCreated }
                else     { Add-Finding 'w3wp.exe started a process (Security log 4688)' 'High' $dd.NewProcessName "Command line: $($dd.CommandLine)" $ev.TimeCreated }
            }
            $q2 = "<QueryList><Query Id='0' Path='Microsoft-Windows-Sysmon/Operational'><Select Path='Microsoft-Windows-Sysmon/Operational'>*[System[(EventID=1) and TimeCreated[@SystemTime&gt;='$stamp']]] and *[EventData[Data[@Name='ParentImage']='$w3path']]</Select></Query></QueryList>"
            foreach ($ev in (Get-EventsSafe $q2 3000 'Sysmon log' $false)) {
                $x = [xml]$ev.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
                if ((Split-Path $dd.Image -Leaf) -match $skipChild) { continue }
                $rt = Get-ChildRating $dd.Image ''
                if ($rt -and $rt.Severity -eq 'Info') { Add-ChildInfo $rt $dd.Image "$($dd.CommandLine)" $ev.TimeCreated 'Sysmon event 1' }
                elseif ($rt) { Add-Finding ($rt.Check + ' (Sysmon event 1)') $rt.Severity $dd.Image "$($rt.Note) Command line: $($dd.CommandLine)" $ev.TimeCreated }
                else     { Add-Finding 'w3wp.exe started a process (Sysmon event 1)' 'High' $dd.Image "Command line: $($dd.CommandLine)" $ev.TimeCreated }
            }
            foreach ($v in $infoKids.Values) {
                Add-Finding ($v.Rt.Check + ' (' + $v.Source + ')') 'Info' $v.Path "$($v.Rt.Note) Seen $($v.Count) time(s) since the disclosure date. Example command line: $($v.Cmd)" $v.When
            }
            $audit = (& auditpol.exe /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /r 2>$null) -join "`n"
            if ($audit -match 'No Auditing') {
                Add-Finding 'Process creation auditing is off' 'Info' 'Security log' 'Process creation (event 4688) is not audited, so commands run by w3wp.exe in the past cannot be reviewed on this computer. Consider enabling it (with command line logging) or using an EDR.' $null
            }
        } catch { Add-Finding 'Check error' 'Info' 'w3wp.exe child process events' $_.Exception.Message $null }

        # --- 6. Scheduled tasks that run from Temp / Public / ProgramData, use encoded commands, or were created since the disclosure date
        try {
            foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
                if ($t.TaskPath -like '\Microsoft\*') { continue }
                $cmd = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ')
                $reg = $null; try { $reg = [datetime]$t.Date } catch {}
                if ($cmd -match '(?i)\\Windows\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.(exe|bat|cmd|ps1|vbs)|-enc\b|-encodedcommand|FromBase64String|mshta|certutil') {
                    Add-Finding 'Scheduled task runs from a suspicious location or uses an encoded command' 'High' "$($t.TaskPath)$($t.TaskName)" "Runs: $cmd. Account: $($t.Principal.UserId)." $reg
                }
                elseif ($reg -and $reg -ge $since) {
                    Add-Finding 'Scheduled task created since the disclosure date' 'Medium' "$($t.TaskPath)$($t.TaskName)" "Runs: $cmd. Account: $($t.Principal.UserId)." $reg
                }
            }
        } catch {}

        # --- 7. Microsoft Defender exclusions (attackers add them to hide tools)
        try {
            $mp = Get-MpPreference -ErrorAction Stop
            foreach ($e in @($mp.ExclusionPath)) {
                if ($e) {
                    $sev = if ($e -match '(?i)comsvcs\.dll|\\Temp|\\Public|inetpub|\.aspx') { 'High' } else { 'Medium' }
                    Add-Finding 'Defender path exclusion' $sev $e 'Check that this exclusion is expected.' $null
                }
            }
            foreach ($e in @($mp.ExclusionProcess)) { if ($e) { Add-Finding 'Defender process exclusion' 'Medium' $e 'Check that this exclusion is expected.' $null } }
            foreach ($e in @($mp.ExclusionExtension)) { if ($e) { Add-Finding 'Defender extension exclusion' 'Medium' $e 'Check that this exclusion is expected.' $null } }
        } catch {}

        # --- 8. New local accounts and Administrators group changes since the disclosure date
        try {
            $stamp2 = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
            $q3 = "<QueryList><Query Id='0' Path='Security'><Select Path='Security'>*[System[(EventID=4720 or EventID=4728 or EventID=4732) and TimeCreated[@SystemTime&gt;='$stamp2']]]</Select></Query></QueryList>"
            foreach ($ev in (Get-EventsSafe $q3 100 'Security log (account changes)' $false)) {
                $x = [xml]$ev.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
                if ($ev.Id -eq 4720) { Add-Finding 'Local account created' 'Medium' $dd.TargetUserName "Created by $($dd.SubjectDomainName)\$($dd.SubjectUserName)." $ev.TimeCreated }
                else { Add-Finding 'Member added to a security group' 'Medium' "$($dd.TargetUserName)" "Member $($dd.MemberName) $($dd.MemberSid) added by $($dd.SubjectDomainName)\$($dd.SubjectUserName)." $ev.TimeCreated }
            }
        } catch {}

        # --- 9. IIS modules and ISAPI filters that are unsigned or not from Microsoft (IIS backdoor technique)
        try {
            if ($ahXml) {
                foreach ($m in @($ahXml.SelectNodes('//globalModules/add')) + @($ahXml.SelectNodes('//isapiFilters/filter'))) {
                    $img = $(if ($m.GetAttribute('image')) { $m.GetAttribute('image') } else { $m.GetAttribute('path') })
                    if (-not $img) { continue }
                    $img = [Environment]::ExpandEnvironmentVariables($img)
                    if (-not (Test-Path -LiteralPath $img)) { continue }
                    $sg = Get-Sig $img
                    $ms = ($sg.Status -eq 'Valid' -and $sg.Signer -match 'O=Microsoft')
                    if (-not $ms) {
                        $sev = if ($sg.Status -ne 'Valid') { 'High' } else { 'Medium' }
                        Add-Finding 'IIS native module or ISAPI filter not signed by Microsoft' $sev "$($m.GetAttribute('name')): $img" "Signature: $($sg.Status) $($sg.Signer). Third-party modules are normal for some products; unsigned ones are a known IIS backdoor technique." $null
                    }
                }
                foreach ($m in @($ahXml.SelectNodes('//system.webServer/modules/add'))) {
                    $type = $m.GetAttribute('type')
                    if ($type -and $type -notmatch '^(System|Microsoft)\.') {
                        Add-Finding 'Managed IIS module from a non-Microsoft assembly' 'Medium' $m.GetAttribute('name') "Type: $type" $null
                    }
                }
            }
        } catch {}

        # --- 10. Programs and scripts dropped in C:\Users\Public and the top level of C:\ProgramData since the disclosure date
        try {
            $dropRoots = @(@{ Path = (Join-Path $env:SystemDrive 'Users\Public'); Recurse = $true }, @{ Path = (Join-Path $env:SystemDrive 'ProgramData'); Recurse = $false })
            foreach ($dr in $dropRoots) {
                if (-not (Test-Path -LiteralPath $dr.Path -PathType Container)) { continue }
                $n = 0
                foreach ($fi in (Get-ChildItem -LiteralPath $dr.Path -File -Recurse:$dr.Recurse -Force -ErrorAction SilentlyContinue)) {
                    if ($n -ge 200) { break }
                    if ($fi.LastWriteTime -lt $since -and $fi.CreationTime -lt $since) { continue }
                    $ext = $fi.Extension.ToLower()
                    $isPE = ($fi.Length -ge 64 -and (Test-PEHeader $fi.FullName))
                    if (-not (($execExt -contains $ext) -or $isPE)) { continue }
                    $n++
                    $sg = if ($webExt -contains $ext) { [pscustomobject]@{ Status = 'Not signable'; Signer = '' } } else { Get-Sig $fi.FullName }
                    $legit = ($sg.Status -eq 'Valid' -and $sg.Signer -match 'O=Microsoft')
                    Add-Finding "Program or script dropped in $(Split-Path $dr.Path -Leaf) since the disclosure date" $(if ($legit) { 'Medium' } else { 'High' }) $fi.FullName "Signature: $($sg.Status) $($sg.Signer). Created $($fi.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm')) UTC. SHA-256 $(Get-FileSha256 $fi.FullName)." $fi.LastWriteTime
                }
            }
        } catch {}

        # --- 11. Roles Horizon3 saw NemesIIS confirmed against (and shares code with): patch these first
        try {
            $roleChecks = @(
                @{ Role = 'Exchange Server';          Found = (Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer') }
                @{ Role = 'SharePoint Server';        Found = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions') }
                @{ Role = 'WSUS';                     Found = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup') }
                @{ Role = 'Remote Desktop Web Access'; Found = (Test-Path (Join-Path $env:windir 'Web\RDWeb')) }
                @{ Role = 'DotNetNuke';               Found = [bool]@($roots2 | Where-Object { Test-Path -LiteralPath (Join-Path $_ 'bin\DotNetNuke.dll') }).Count }
            )
            foreach ($rc in $roleChecks) {
                if ($rc.Found) {
                    Add-Finding 'Priority: product built on ASP.NET' 'Info' $rc.Role 'Shares the vulnerable ASP.NET code or was confirmed exploitable (Horizon3 tested IIS default sites, WSUS, Remote Desktop Web Access, DotNetNuke and the Exchange back end). Patch these first, then follow the vendor guidance for the product.' $null
                }
            }
        } catch {}

        # --- 12. Application pool identities: what an attacker inherits on this server (credentials and trust)
        try {
            if ($ahXml) {
                $defPm  = $ahXml.SelectSingleNode('//applicationPoolDefaults/processModel')
                $defId  = if ($defPm -and $defPm.GetAttribute('identityType')) { $defPm.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }
                foreach ($pool in @($ahXml.SelectNodes('//applicationPools/add'))) {
                    $pm   = $pool.SelectSingleNode('processModel')
                    $idt  = if ($pm -and $pm.GetAttribute('identityType')) { $pm.GetAttribute('identityType') } else { $defId }
                    $user = if ($pm) { $pm.GetAttribute('userName') } else { '' }
                    if ($idt -eq 'LocalSystem') {
                        Add-Finding 'Application pool runs as LocalSystem' 'Medium' $pool.GetAttribute('name') 'Code that runs in this pool (for example through NemesIIS) has full control of the computer. Use ApplicationPoolIdentity or a least-privilege account.' $null
                    }
                    elseif ($idt -eq 'SpecificUser' -and $user) {
                        $domainAccount = ($user -match '\\' -or $user -match '@')
                        Add-Finding $(if ($domainAccount) { 'Priority: application pool runs as a domain account' } else { 'Application pool runs as a specific account' }) 'Info' $pool.GetAttribute('name') "Runs as $user. An attacker who gets code execution in this pool can use that account's access, so the machine keys, web.config secrets and the account's password are in scope if this server was exposed." $null
                    }
                }
            }
        } catch {}

        # --- 13. IIS workers that started before the .NET Framework update: they may still run the old code until recycled
        try {
            $sysWebFiles = @("$env:windir\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
                             "$env:windir\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
                             "$env:windir\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
                             "$env:windir\assembly\GAC_32\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
            $updated = @($sysWebFiles | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ } | Where-Object { $_.LastWriteTime -ge $since })
            if ($updated.Count -gt 0) {
                $newest = ($updated | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                foreach ($w in @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction Stop)) {
                    if ($w.CreationDate -lt $newest) {
                        Add-Finding 'IIS worker process started before the .NET Framework update' 'Medium' "w3wp.exe (PID $($w.ProcessId))" "Started $($w.CreationDate.ToString('yyyy-MM-dd HH:mm')) but System.Web.dll was updated $($newest.ToString('yyyy-MM-dd HH:mm')). The worker may still be running the old, vulnerable code. Restart the computer (or at least run iisreset) after installing the update." $w.CreationDate
                    }
                }
            }
        } catch {}

        foreach ($f in $findings) { $f }
    }

    if ($SkipLogScan) { return }

    # =================== PART 2: IIS LOG SCAN ===================
    function Get-W3CField {
        param([string[]]$Fields, [string[]]$Values, [string]$Name)
        if (-not $Fields) { return $null }
        $i = [array]::IndexOf($Fields, $Name)
        if ($i -ge 0 -and $i -lt $Values.Count -and $Values[$i] -ne '-') { return $Values[$i] }
        return $null
    }

    # Behind a load balancer, reverse proxy or WAF, c-ip is the proxy. If IIS also logs a forwarded-for header, the real client is in it.
    function Test-PrivateIp([string]$Ip) {
        return [bool]($Ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -or $Ip -match '^(?i)(::1$|f[cd][0-9a-f]{2}:|fe80:)')
    }
    function Get-RealClientIp([string]$ConnectingIp, [string]$Forwarded) {
        # The header can be forged by the client, so walk it from the right (the entries added by our own proxies) and take
        # the first address that is not a private one. If every address is private, the leftmost one is the original client.
        if (-not $Forwarded) { return $ConnectingIp }
        $list = New-Object System.Collections.Generic.List[string]
        foreach ($part in @($Forwarded -split '[,;\s]+')) {
            $t = $part.Trim().Trim('"').Trim('[', ']')
            if ($t -match '^(\d{1,3}(\.\d{1,3}){3}):\d+$') { $t = $Matches[1] }
            $addr = $null
            if ($t -and [System.Net.IPAddress]::TryParse($t, [ref]$addr)) { $list.Add($t) }
        }
        for ($i = $list.Count - 1; $i -ge 0; $i--) { if (-not (Test-PrivateIp $list[$i])) { return $list[$i] } }
        if ($list.Count -gt 0) { return $list[0] }
        return $ConnectingIp
    }
    function Get-ForwardedValue([string[]]$Fields, [string[]]$Values, [string]$FwdField) {
        if (-not $FwdField) { return $null }
        $raw = Get-W3CField $Fields $Values $FwdField
        if (-not $raw) { return $null }
        $raw = $raw.Replace('+', ' ')
        try { $raw = [Uri]::UnescapeDataString($raw) } catch {}
        return $raw
    }

    $start        = (Get-Date).AddDays(-$Days)
    $errors       = New-Object System.Collections.Generic.List[string]
    $status       = 'Scanned'
    $iisVersion   = $null
    $roots        = @()
    $filesScanned = 0
    [long]$bytesScanned = 0
    $hitCount     = 0
    $returned     = 0
    $truncated    = $false

    try {
        if ($inetStp) { $iisVersion = $inetStp.VersionString }

        if (-not $svc -and -not $LogPathOverride) {
            $status = 'IIS not installed'
        }
        else {
            # ---- Find log directories ----
            $dirs = New-Object System.Collections.Generic.List[string]
            if ($LogPathOverride) {
                foreach ($p in $LogPathOverride) { $dirs.Add($p) }
            }
            else {
                $cfgFile = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
                if (Test-Path -LiteralPath $cfgFile) {
                    try {
                        [xml]$cfg = Get-Content -LiteralPath $cfgFile -Raw -ErrorAction Stop
                        $ah = $cfg.configuration.'system.applicationHost'
                        if ($ah.sites.siteDefaults.logFile.directory) { $dirs.Add($ah.sites.siteDefaults.logFile.directory) }
                        foreach ($site in @($ah.sites.site)) {
                            if ($site -and $site.logFile.directory) { $dirs.Add($site.logFile.directory) }
                        }
                        if ($ah.log.centralW3CLogFile.directory) { $dirs.Add($ah.log.centralW3CLogFile.directory) }
                    }
                    catch { $errors.Add("Could not read applicationHost.config: $($_.Exception.Message)") }
                }
                $dirs.Add('%SystemDrive%\inetpub\logs\LogFiles')   # IIS default
                $dirs.Add('%SystemRoot%\System32\LogFiles\HTTPERR') # HTTP.sys error logs (requests rejected before IIS logs them)
            }

            $roots = @($dirs |
                ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } |
                Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } |
                Sort-Object -Unique)

            if ($roots.Count -eq 0) {
                $status = 'No log directory found'
            }
            else {
                # ---- Build matchers ----
                $opts       = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
                $individual = @(foreach ($p in $Patterns) {
                    [pscustomobject]@{ Pattern = $p; Regex = [regex]::new($p, $opts) }
                })
                $combined   = [regex]::new(
                    (($Patterns | ForEach-Object { "(?:$_)" }) -join '|'),
                    ($opts -bor [System.Text.RegularExpressions.RegexOptions]::Compiled))
                $shortNameRx = [regex]::new('/[^/\s?]*~\d[^/\s?]*', $opts)
                $fwdFieldRx  = [regex]::new('forwarded|x-real-ip|true-client-ip|cf-connecting-ip|x-client-ip', $opts)
                $repeatRx    = [regex]::new('([^\s])\1{99,}', ($opts -bor [System.Text.RegularExpressions.RegexOptions]::Compiled))
                # NemesIIS: a malformed URL carrying quotes or newline characters (raw, URL-encoded or double-encoded) in the path
                $encodedRx   = [regex]::new('%(?:22|27|0[ad])|%25(?:22|27|0[ad])|[''"]', ($opts -bor [System.Text.RegularExpressions.RegexOptions]::Compiled))

                # ---- Collect files in the window (deduplicated across overlapping roots) ----
                $found = @(foreach ($r in $roots) {
                    Get-ChildItem -LiteralPath $r -Filter '*.log' -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable gciErr |
                        Where-Object { $_.LastWriteTime -ge $start }
                    foreach ($e in $gciErr) { $errors.Add("$($e.TargetObject): $($e.Exception.Message)") }
                })
                $files = @($found | Sort-Object -Property FullName -Unique)

                # ---- Stream each file (shared read so active logs are not locked) ----
                foreach ($file in $files) {
                    $filesScanned++
                    $bytesScanned += $file.Length
                    $fields = $null
                    $fwdField = $null   # name of a logged forwarded-for column (X-Forwarded-For ...), if this log has one
                    $lineNo = 0
                    $stream = $null
                    $reader = $null
                    $probeClients = @{}   # clients that requested an 8.3 short name and got a 404 (IIS2Bleed probe)
                    try {
                        $stream = [System.IO.File]::Open($file.FullName,
                            [System.IO.FileMode]::Open,
                            [System.IO.FileAccess]::Read,
                            [System.IO.FileShare]'ReadWrite, Delete')
                        $reader = [System.IO.StreamReader]::new($stream)

                        while ($null -ne ($line = $reader.ReadLine())) {
                            $lineNo++
                            if ($line.Length -eq 0) { continue }
                            if ($line[0] -eq '#') {
                                if ($line.StartsWith('#Fields:')) {
                                    $fields   = $line.Substring(8).Trim().Split(' ')
                                    $fwdField = $fields | Where-Object { $_ -ne 'c-ip' -and $fwdFieldRx.IsMatch($_) } | Select-Object -First 1
                                }
                                continue
                            }

                            # Extra detections that are not simple text patterns (keep these labels in step with $LogExtraLabels)
                            $extra = @()
                            if ($line.Length -gt 1000 -and $repeatRx.IsMatch($line)) { $extra += 'Long request padded with one repeated character (100+ in a row)' }
                            if ($line.IndexOf('~') -ge 0 -and $line.IndexOf(' 404 ') -ge 0 -and $shortNameRx.IsMatch($line)) {
                                $lv = $line.Split(' ')
                                $cip = Get-RealClientIp (Get-W3CField $fields $lv 'c-ip') (Get-ForwardedValue $fields $lv $fwdField)
                                if ($cip) { $probeClients[$cip] = $true }
                            }
                            elseif ($probeClients.Count -gt 0 -and $line.IndexOf(' 206 ') -ge 0) {
                                $lv = $line.Split(' ')
                                $cip = Get-RealClientIp (Get-W3CField $fields $lv 'c-ip') (Get-ForwardedValue $fields $lv $fwdField)
                                if ($cip -and $probeClients.ContainsKey($cip)) { $extra += 'IIS2Bleed pattern: 404 on a short (8.3) name followed by 206 from the same client' }
                            }
                            if ($encodedRx.IsMatch($line)) {
                                $stem = Get-W3CField $fields $line.Split(' ') 'cs-uri-stem'
                                if ($stem -and $encodedRx.IsMatch($stem)) { $extra += 'NemesIIS indicator: quote or newline character (encoded or not) in the URL path' }
                            }
                            if ($extra.Count -eq 0 -and -not $combined.IsMatch($line)) { continue }

                            $hitCount++
                            if ($MaxHits -gt 0 -and $returned -ge $MaxHits) { $truncated = $true; continue }
                            $returned++

                            $matched = (@(@($individual | Where-Object { $_.Regex.IsMatch($line) } | ForEach-Object { $_.Pattern }) + @($extra) | Where-Object { $_ })) -join '; '
                            $v       = $line.Split(' ')
                            $date    = Get-W3CField $fields $v 'date'
                            $time    = Get-W3CField $fields $v 'time'
                            $sc      = Get-W3CField $fields $v 'sc-status'
                            $sub     = Get-W3CField $fields $v 'sc-substatus'
                            $ts      = $null
                            if ($date -and $time) { $ts = "$date $time" }
                            $http    = $sc
                            if ($sc -and $sub -and $sub -ne '0') { $http = "$sc.$sub" }
                            $connIp  = Get-W3CField $fields $v 'c-ip'
                            $fwdVal  = Get-ForwardedValue $fields $v $fwdField

                            [pscustomobject]@{
                                RecordType      = 'Hit'
                                ComputerName    = $env:COMPUTERNAME
                                TimestampUtc    = $ts
                                ClientIP        = $connIp
                                ForwardedFor    = $fwdVal
                                RealClientIP    = Get-RealClientIp $connIp $fwdVal
                                Method          = Get-W3CField $fields $v 'cs-method'
                                UriStem         = Get-W3CField $fields $v 'cs-uri-stem'
                                UriQuery        = Get-W3CField $fields $v 'cs-uri-query'
                                HttpStatus      = $http
                                Username        = Get-W3CField $fields $v 'cs-username'
                                UserAgent       = Get-W3CField $fields $v 'cs(User-Agent)'
                                Referer         = Get-W3CField $fields $v 'cs(Referer)'
                                ServerIP        = Get-W3CField $fields $v 's-ip'
                                Port            = Get-W3CField $fields $v 's-port'
                                HostHeader      = Get-W3CField $fields $v 'cs-host'
                                SiteLogFolder   = $file.Directory.Name
                                MatchedPatterns = $matched
                                LogFile         = $file.FullName
                                LineNumber      = $lineNo
                                RawLine         = $line
                            }
                        }
                    }
                    catch { $errors.Add("$($file.FullName): $($_.Exception.Message)") }
                    finally {
                        if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }
                    }
                }
            }
        }
    }
    catch {
        $status = 'Error'
        $errors.Add($_.Exception.Message)
    }

    if ($status -eq 'Scanned' -and $errors.Count -gt 0) { $status = 'Scanned (with errors)' }

    [pscustomobject]@{
        RecordType     = 'Summary'
        ComputerName   = $env:COMPUTERNAME
        Status         = $status
        IISVersion     = $iisVersion
        LogDirectories = ($roots -join '; ')
        FilesScanned   = $filesScanned
        MBScanned      = [math]::Round($bytesScanned / 1MB, 1)
        HitCount       = $hitCount
        HitsReturned   = $returned
        Truncated      = $truncated
        Errors         = ($errors -join ' | ')
    }
}
#endregion

#region ---- Evaluation -------------------------------------------------------
function Get-VulnStatus($r, [string]$CheckedAt) {
    $res = [ordered]@{
        ComputerName = $r.ComputerName; CheckedAt = $CheckedAt; OverallStatus = $null
        OSName = $r.OSName; OSVersion = $r.OSVersion; OSBuild = "$($r.Build).$($r.UBR)"
        IISVersion = $null; W3SVC = $null; ASPNET45Enabled = $null; ASPNET35Enabled = $null
        DotNet4 = $null; SystemWeb4Version = $null; SystemWeb2Version = $null
        IIS2Bleed_Status = $null; IIS2Bleed_KB = $null; IIS2Bleed_HotpatchKB = $null
        NemesIIS_Status = $null; NemesIIS_KBs = $null; NemesIIS_KBsNeeded = $null; NemesIIS_KBsFound = $null; NemesIIS_Detail = $null
        DotNetFrameworks = $null
        PendingReboot = $null; LastBoot = $r.LastBoot
    }
    if (-not $r.IISInstalled) { $res.OverallStatus = 'IIS NOT INSTALLED'; return [pscustomobject]$res }

    $build = [int]$r.Build; $ubr = [int]$r.UBR; $hf = @($r.HotFixes); $isServer = [bool]$r.IsServer

    # IIS2Bleed (Windows CU / HTTP.sys)
    $fix = $IIS2BleedFixes | Where-Object { $_.Build -eq $build -and ($null -eq $_.Server -or $_.Server -eq $isServer) } |
           Select-Object -First 1
    $bleedKB = $null
    if ($fix) {
        $bleedKB = $fix.KB
        if ($ubr -ge $fix.Ubr -or ($fix.HotUbr -and $ubr -ge $fix.HotUbr -and $hf -contains $fix.HotKB)) { $bleed = 'Patched' }
        elseif ($hf -contains $fix.KB -or ($fix.HotKB -and $hf -contains $fix.HotKB)) { $bleed = 'KB installed - RESTART REQUIRED' }
        else { $bleed = 'VULNERABLE' }
    }
    elseif ($build -lt 14393) { $bleed = 'VULNERABLE - unsupported OS, no fix' }
    elseif ($build -eq 14393) { $bleed = 'REVIEW - Server 2016 not listed in advisory' }
    else                      { $bleed = 'REVIEW - build not in fix table' }

    # NemesIIS (.NET Framework). Only the KBs for the .NET versions installed on this computer are listed.
    $label4  = Get-Net4Label $r.NetRelease
    $entries = @($NemesIISKBs[$build] | Where-Object { $_ })
    $kb4     = @($entries | Where-Object { $label4 -and $_.Fw -contains $label4 })
    $kb35    = @()
    if ($r.Net35) {
        $kb35 = @($kb4 | Where-Object { $_.Fw -contains '3.5' })
        if ($kb35.Count -eq 0) { $kb35 = @($entries | Where-Object { $_.Fw -contains '3.5' }) }
    }
    $nemesKBs   = @(@($kb4) + @($kb35) | ForEach-Object { $_.KB } | Select-Object -Unique)
    $nemesFound = @($nemesKBs | Where-Object { $hf -contains $_ })
    $frameworks = @(); if ($label4) { $frameworks += $label4 }; if ($r.Net35) { $frameworks += '3.5' }
    $issues = @(); $review = $false; $bad4 = $false; $bad35 = $false
    $f4 = Get-Net4Fix $r.NetRelease $build
    if ($build -lt 14393) {
        $nemes = 'VULNERABLE - unsupported OS, no fix'
    } else {
        if ($f4) {
            if (-not $f4.Min)             { $issues += ".NET $($f4.Family)"; $bad4 = $true }
            elseif (-not $r.SystemWeb4)   { $review = $true; $bad4 = $true; $issues += '.NET 4 System.Web.dll not found' }
            elseif ([version]$r.SystemWeb4 -lt [version]$f4.Min) { $bad4 = $true; $issues += ".NET $($f4.Family): $($r.SystemWeb4) < $($f4.Min)" }
        }
        if ($r.Net35 -and $r.SystemWeb2) {
            $min35 = Get-Net35Min $build
            if ([version]$r.SystemWeb2 -lt [version]$min35) { $bad35 = $true; $issues += ".NET 3.5: $($r.SystemWeb2) < $min35" }
        }
        $nemes = if ($issues.Count -eq 0)                    { 'Patched' }
                 elseif ($review -and $issues.Count -eq 1)   { 'REVIEW' }
                 elseif ($nemesFound -and $r.PendingReboot)  { 'KB installed - RESTART REQUIRED' }
                 else                                        { 'VULNERABLE' }
    }
    $nemesNeeded = @()
    if ($nemes -match '^(VULNERABLE|REVIEW)') {
        if ($bad4)  { $nemesNeeded += @($kb4  | ForEach-Object { $_.KB }) }
        if ($bad35) { $nemesNeeded += @($kb35 | ForEach-Object { $_.KB }) }
        $nemesNeeded = @($nemesNeeded | Where-Object { $_ } | Select-Object -Unique)
    }

    $res.OverallStatus = if     ("$bleed $nemes" -match 'VULNERABLE') { 'VULNERABLE' }
                         elseif ("$bleed $nemes" -match 'RESTART')    { 'RESTART REQUIRED' }
                         elseif ("$bleed $nemes" -match 'REVIEW')     { 'REVIEW' }
                         else                                         { 'OK' }
    $res.IISVersion        = $r.IISVersion
    $res.W3SVC             = $r.W3SVCStatus
    $res.ASPNET45Enabled   = $r.AspNet45
    $res.ASPNET35Enabled   = $r.AspNet35
    $res.DotNet4           = if ($f4) { $f4.Family } else { 'Not installed' }
    $res.SystemWeb4Version = $r.SystemWeb4
    $res.SystemWeb2Version = $r.SystemWeb2
    $res.IIS2Bleed_Status  = $bleed
    $res.IIS2Bleed_KB      = $bleedKB
    $res.IIS2Bleed_HotpatchKB = if ($fix -and $fix.HotKB) { $fix.HotKB } else { $null }
    $res.NemesIIS_Status   = $nemes
    $res.NemesIIS_KBs      = ($nemesKBs -join ', ')
    $res.NemesIIS_KBsNeeded = ($nemesNeeded -join ', ')
    $res.DotNetFrameworks  = ($frameworks -join ', ')
    $res.NemesIIS_KBsFound = ($nemesFound -join ', ')
    $res.NemesIIS_Detail   = ($issues -join '; ')
    $res.PendingReboot     = $r.PendingReboot
    [pscustomobject]$res
}
#endregion

#region ---- Report helpers (run on the computer running the script) ---------
$StatusAdvice = [ordered]@{
    'VULNERABLE'        = 'A fix is missing, or the OS has no fix (Server 2012 / 2012 R2: isolate these computers from the internet or retire them). Install the December 2026 Windows cumulative update AND the .NET Framework update, restart, and run the check again.'
    'RESTART REQUIRED'  = 'The update is installed but not active until the computer restarts (running IIS workers keep the old, vulnerable code even when the update reports success). Restart, then run the check again.'
    'REVIEW'            = 'The status could not be confirmed automatically (for example Server 2016 or an unknown build). Review the details.'
    'OK'                = 'Both fixes are installed and active. No action needed.'
    'IIS NOT INSTALLED' = 'IIS is not installed on the computer. No action needed.'
}

function ConvertTo-HtmlText {
    param([object]$Value, [int]$MaxLength = 0)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm') }
    if ($Value -is [bool]) { if ($Value) { return 'Yes' } else { return 'No' } }
    $s = [string]$Value
    if ($MaxLength -gt 0 -and $s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength) + '...' }
    return [System.Net.WebUtility]::HtmlEncode($s)
}
function ConvertTo-KbLinks {
    # HTML-encodes the text and turns every KB number into a Microsoft Update Catalog link.
    param([string]$Text)
    if (-not $Text) { return '' }
    $enc = [System.Net.WebUtility]::HtmlEncode($Text)
    return [regex]::Replace($enc, 'KB(\d{6,8})', '<a href="https://www.catalog.update.microsoft.com/Search.aspx?q=KB$1" target="_blank" rel="noopener">KB$1</a>')
}
function Get-StatusClass([string]$Status) {
    if     ($Status -match 'VULNERABLE')    { return 'bad' }
    elseif ($Status -match 'RESTART')       { return 'warn' }
    elseif ($Status -match 'REVIEW')        { return 'review' }
    elseif ($Status -match 'UNREACHABLE')   { return 'warn' }
    elseif ($Status -match '^(OK|Patched)') { return 'good' }
    else                                    { return 'neutral' }
}
function Get-Badge([string]$Status) {
    if (-not $Status) { return '' }
    return ('<span class="badge b-{0}">{1}</span>' -f (Get-StatusClass $Status), (ConvertTo-HtmlText $Status))
}

# Generic table used by the Log scan tab (all values HTML-encoded: log content is attacker-controlled)
function New-HtmlTable {
    param(
        [object[]]$Rows,
        [string[]]$Columns,
        [hashtable]$Headers = @{},
        [hashtable]$MaxLength = @{},
        [scriptblock]$RowClass,
        [string]$Id,
        [string]$Title,
        [switch]$Capped
    )
    $sb = New-Object System.Text.StringBuilder
    $attrs = ''
    if ($Id)     { $attrs += ' id="' + (ConvertTo-HtmlText $Id) + '"' }
    if ($Title)  { $attrs += ' data-title="' + (ConvertTo-HtmlText $Title) + '"' }
    if ($Capped) { $attrs += ' data-capped="1"' }
    [void]$sb.Append('<table' + $attrs + '><thead><tr>')
    foreach ($c in $Columns) {
        $h = $c
        if ($Headers.ContainsKey($c)) { $h = $Headers[$c] }
        [void]$sb.Append('<th>' + (ConvertTo-HtmlText $h) + '</th>')
    }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        $cls = ''
        if ($RowClass) { $cls = [string](& $RowClass $r) }
        [void]$sb.Append('<tr class="' + $cls + '">')
        foreach ($c in $Columns) {
            $len = 0
            if ($MaxLength.ContainsKey($c)) { $len = $MaxLength[$c] }
            [void]$sb.Append('<td>' + (ConvertTo-HtmlText -Value $r.$c -MaxLength $len) + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

# Neutralise spreadsheet formula injection: log fields are attacker-controlled.
function Protect-CsvRow {
    param([Parameter(ValueFromPipeline = $true)]$InputObject)
    process {
        $o = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) {
            $val = $p.Value
            if ($val -is [string] -and $val -match '^[=+\-@\t\r]') { $val = "'" + $val }
            $o[$p.Name] = $val
        }
        [pscustomobject]$o
    }
}

function Get-PatchPlan($s) {
    # KBs to install, in order (.NET first, then the Windows cumulative update). 'KB1|KB2' means either one
    # satisfies the requirement (the standard and the hotpatch update).
    $plan = @()
    if ($s.NemesIIS_Status -match '^VULNERABLE' -and $s.NemesIIS_KBsNeeded) {
        $plan += @($s.NemesIIS_KBsNeeded -split ',\s*' | Where-Object { $_ })
    }
    if ($s.IIS2Bleed_Status -match '^VULNERABLE' -and $s.IIS2Bleed_KB) {
        $plan += $(if ($s.IIS2Bleed_HotpatchKB) { "$($s.IIS2Bleed_KB)|$($s.IIS2Bleed_HotpatchKB)" } else { $s.IIS2Bleed_KB })
    }
    return @($plan)
}

function Test-NeedsRestart($s) {
    return [bool](($s.OverallStatus -eq 'RESTART REQUIRED') -or ($s.PendingReboot -eq $true))
}

function Get-ActionHtml($r, [bool]$AllowPatch) {
    $n = ConvertTo-HtmlText $r.ComputerName
    $o = '<button type="button" class="actbtn" data-act="refresh" data-c="' + $n + '" onclick="act(this)">Refresh</button>'
    if ($AllowPatch) {
        $plan = @(Get-PatchPlan $r)
        if ($plan.Count -gt 0) {
            $o += ' <button type="button" class="actbtn patch" data-act="patch" data-c="' + $n + '" data-kbs="' +
                  (ConvertTo-HtmlText ($plan -join ', ')) + '" onclick="act(this)">Install updates</button>'
        }
        if ((Test-NeedsRestart $r) -and -not (Test-IsLocal $r.ComputerName)) {
            $o += ' <button type="button" class="actbtn reboot" data-act="reboot" data-c="' + $n + '" title="Restart this computer (it is restarted after a 30 second warning)" onclick="act(this)">Restart</button>'
        }
    }
    return $o
}

function Get-PatchRowHtml($r, [bool]$Live = $false, [bool]$AllowPatch = $false) {
    $bleedCell = Get-Badge $r.IIS2Bleed_Status
    if ($r.IIS2Bleed_KB) { $bleedCell += '<span class="small">Fix: ' + (ConvertTo-KbLinks $r.IIS2Bleed_KB) + '</span>' }
    $nemesCell = Get-Badge $r.NemesIIS_Status
    if ($r.NemesIIS_KBs)      { $nemesCell += '<span class="small">Expected: ' + (ConvertTo-KbLinks $r.NemesIIS_KBs) + '</span>' }
    if ($r.NemesIIS_KBsFound) { $nemesCell += '<span class="small">Found: ' + (ConvertTo-KbLinks $r.NemesIIS_KBsFound) + '</span>' }
    if ($r.NemesIIS_Detail)   { $nemesCell += '<span class="small">' + (ConvertTo-HtmlText $r.NemesIIS_Detail) + '</span>' }
    $aspCell = '4.x: ' + (ConvertTo-HtmlText $r.ASPNET45Enabled) + '<br>3.5: ' + (ConvertTo-HtmlText $r.ASPNET35Enabled)

    $cells = @(
        ('<b>' + (ConvertTo-HtmlText $r.ComputerName) + '</b>')
        (Get-Badge $r.OverallStatus)
        (ConvertTo-HtmlText $r.OSName)
        (ConvertTo-HtmlText $r.OSVersion)
        (ConvertTo-HtmlText $r.OSBuild)
        (ConvertTo-HtmlText $r.IISVersion)
        (ConvertTo-HtmlText $r.W3SVC)
        $aspCell
        (ConvertTo-HtmlText $r.DotNet4)
        $bleedCell
        $nemesCell
        (ConvertTo-HtmlText $r.PendingReboot)
        (ConvertTo-HtmlText $r.LastBoot)
    )
    if ($Live) {
        $plan = @(); if ($AllowPatch) { $plan = @(Get-PatchPlan $r) }
        $kbAttr = if ($plan.Count -gt 0) { ' data-kbs="' + (ConvertTo-HtmlText ($plan -join ', ')) + '"' } else { '' }
        $rbAttr = if ($AllowPatch -and (Test-NeedsRestart $r) -and -not (Test-IsLocal $r.ComputerName)) { ' data-reboot="1"' } else { '' }
        $cb = '<input type="checkbox" class="selbox" data-c="' + (ConvertTo-HtmlText $r.ComputerName) + '"' + $kbAttr + $rbAttr + ' onclick="updateSel()" title="Select this computer">'
        $cells = @($cb) + $cells + @(Get-ActionHtml $r $AllowPatch)
    }
    return '<tr>' + (($cells | ForEach-Object { '<td>' + $_ + '</td>' }) -join '') + '</tr>'
}

function Get-DomId([string]$Prefix, [string]$Name) {
    return ($Prefix + [regex]::Replace([string]$Name, '[^A-Za-z0-9_-]', '_'))
}

# Computer names as links that open that computer's section (a few inline, more in a click-to-show list).
function Get-ServerListHtml {
    param([string[]]$Targets)
    $t = @($Targets | Where-Object { $_ } | Sort-Object -Unique)
    $links = @(foreach ($x in $t) {
        $id = Get-DomId 'm-' $x
        '<a href="#' + $id + '" onclick="return gotoM(''' + $id + ''')">' + (ConvertTo-HtmlText (($x -split '\.')[0])) + '</a>'
    })
    if ($t.Count -le 3) { return ($links -join ', ') }
    return '<details class="svl"><summary>Show ' + $t.Count + ' computers</summary>' + ($links -join ', ') + '</details>'
}

# Table for the all-computers summaries. Each row is @{ Class = ...; Cells = @(html, html, ...) } with the cells already HTML-encoded.
function New-XTable {
    param([string]$Id, [string]$Title, [string[]]$Headers, [object[]]$Rows)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table class="xs" id="' + (ConvertTo-HtmlText $Id) + '" data-title="' + (ConvertTo-HtmlText $Title) + '"><thead><tr>')
    foreach ($hd in $Headers) { [void]$sb.Append('<th>' + (ConvertTo-HtmlText $hd) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) { [void]$sb.Append('<tr class="' + $r.Class + '"><td>' + (@($r.Cells) -join '</td><td>') + '</td></tr>') }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

function Get-Chip([string]$Label, [string]$Text, [string]$Class) {
    return '<span class="chip b-' + $Class + '">' + (ConvertTo-HtmlText ($Label + ': ' + $Text)) + '</span>'
}

# The real client of a log hit: from the forwarded-for header when the log has one, else the connecting address.
function Test-PrivateIp([string]$Ip) {
    return [bool]($Ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -or $Ip -match '^(?i)(::1$|f[cd][0-9a-f]{2}:|fe80:)')
}
function Get-HitClient($Hit) {
    if ($Hit.RealClientIP) { return [string]$Hit.RealClientIP }
    if ($Hit.ClientIP)     { return [string]$Hit.ClientIP }
    return ''
}

# Groups findings that have the same check and subject (for example the same w3wp.exe child process), so one line
# shows how many computers / times it was seen. Used for the all-computers table and for each computer.
function Group-Findings {
    param([object[]]$Findings)
    $order = @{ 'High' = 0; 'Medium' = 1; 'Info' = 2 }
    $out = foreach ($g in @($Findings | Group-Object { "$($_.Check)`n$($_.Subject)" })) {
        $f = @($g.Group)
        $times = @($f | Where-Object { $_.TimeUtc } | ForEach-Object { $_.TimeUtc } | Sort-Object)
        $first = $f | Where-Object { $_.Detail } | Select-Object -First 1
        [pscustomobject]@{
            Severity = ($f | Sort-Object { $order["$($_.Severity)"] } | Select-Object -First 1).Severity
            Check    = $f[0].Check
            Subject  = $f[0].Subject
            Targets  = @($f | ForEach-Object { $_.Target } | Sort-Object -Unique)
            Count    = $f.Count
            First    = $times | Select-Object -First 1
            Last     = $times | Select-Object -Last 1
            Detail   = if ($first) { $first.Detail } else { '' }
        }
    }
    return @($out | Sort-Object @{ Expression = { $order["$($_.Severity)"] } }, @{ Expression = { $_.Targets.Count }; Descending = $true }, @{ Expression = { $_.Count }; Descending = $true }, Check, Subject)
}

# One object per IIS computer with everything the report shows for it, worst computers first.
function Get-MachineViews {
    param($State, $P, [object[]]$TempRecords)
    $hitsBy = @{}; $sumBy = @{}; $filesBy = @{}; $findBy = @{}; $tsumBy = @{}
    if ($State.L) {
        foreach ($x in @($State.L.Hits)) {
            $k = [string]$x.Target
            if (-not $hitsBy.ContainsKey($k)) { $hitsBy[$k] = New-Object System.Collections.Generic.List[object] }
            $hitsBy[$k].Add($x)
        }
        foreach ($s in @($State.L.Summaries)) { $sumBy[[string]$s.Target] = $s }
    }
    foreach ($x in @($TempRecords)) {
        $k = [string]$x.Target
        $map = switch ($x.RecordType) { 'TempFile' { $filesBy } 'Finding' { $findBy } default { $null } }
        if ($x.RecordType -eq 'TempSummary') { $tsumBy[$k] = $x; continue }
        if ($null -eq $map) { continue }
        if (-not $map.ContainsKey($k)) { $map[$k] = New-Object System.Collections.Generic.List[object] }
        $map[$k].Add($x)
    }
    $views = foreach ($r in @($P.IisHosts)) {
        $t = [string]$r.Target
        $files = @(if ($filesBy.ContainsKey($t)) { $filesBy[$t] | Sort-Object @{ Expression = { if ($_.Artifact) { 0 } else { 1 } } }, @{ Expression = { if ($_.SignatureStatus -eq 'Valid') { 1 } else { 0 } } }, @{ Expression = { $_.ModifiedUtc }; Descending = $true } })
        $finds = @(if ($findBy.ContainsKey($t)) { $findBy[$t].ToArray() })
        $ls = if ($sumBy.ContainsKey($t)) { $sumBy[$t] } else { $null }
        [pscustomobject]@{
            Target = $t; ComputerName = $r.ComputerName; Patch = $r
            LogSummary = $ls
            Hits       = @(if ($hitsBy.ContainsKey($t)) { $hitsBy[$t].ToArray() })
            HitCount   = $(if ($ls) { [int]$ls.HitCount } else { 0 })
            Files      = $files
            Unsigned   = @($files | Where-Object { $_.SignatureStatus -ne 'Valid' -or $_.Artifact }).Count
            TempSummary = $(if ($tsumBy.ContainsKey($t)) { $tsumBy[$t] } else { $null })
            Findings   = $finds
            High       = @($finds | Where-Object { $_.Severity -eq 'High' }).Count
            Medium     = @($finds | Where-Object { $_.Severity -eq 'Medium' }).Count
        }
    }
    $rank = @{ 'VULNERABLE' = 0; 'RESTART REQUIRED' = 1; 'REVIEW' = 2; 'OK' = 3 }
    return @($views | Sort-Object @{ Expression = { if ($_.HitCount -gt 0 -or $_.Unsigned -gt 0 -or $_.High -gt 0) { 0 } else { 1 } } },
                                  @{ Expression = { $rank[$_.Patch.OverallStatus] } },
                                  @{ Expression = { $_.High }; Descending = $true }, ComputerName)
}

# One collapsible computer section for the Scanning tab: a header line with summary chips, and that computer's log, temp file and hunt results inside.
function New-MachineSectionHtml {
    param($M, [bool]$LogOn, [bool]$TempOn, [int]$Days, [int]$DetailLimit,
          [string]$HitsCsvName, [string]$TempCsvName, [bool]$Open)
    $r       = $M.Patch
    $id      = Get-DomId 'm-' $M.Target
    $name    = ConvertTo-HtmlText $r.ComputerName
    $sb = New-Object System.Text.StringBuilder

    # ---- header line
    [void]$sb.Append('<div class="mach' + $(if ($Open) { ' open' } else { '' }) + '" id="' + $id + '">')
    [void]$sb.Append('<div class="mhead" onclick="headClick(event,this)">')
    [void]$sb.Append('<span class="caret">&#9656;</span><b class="mname">' + $name + '</b>')
    [void]$sb.Append('<span class="msub">' + (ConvertTo-HtmlText $r.OSName) + ' &middot; build ' + (ConvertTo-HtmlText $r.OSBuild) + ' &middot; IIS ' + (ConvertTo-HtmlText $r.IISVersion) + '</span>')
    [void]$sb.Append('<span class="chips">' + (Get-Badge $r.OverallStatus))
    if ($LogOn) {
        if ($M.HitCount -gt 0)                                          { [void]$sb.Append((Get-Chip 'Log scan' "$($M.HitCount) match(es)" 'bad')) }
        elseif (-not $M.LogSummary)                                     { [void]$sb.Append((Get-Chip 'Log scan' 'no data' 'neutral')) }
        elseif ($M.LogSummary.Status -ne 'Scanned')                     { [void]$sb.Append((Get-Chip 'Log scan' ([string]$M.LogSummary.Status).ToLower() 'warn')) }
        else                                                            { [void]$sb.Append((Get-Chip 'Log scan' 'no matches' 'good')) }
    }
    if ($TempOn) {
        if ($M.Unsigned -gt 0)         { [void]$sb.Append((Get-Chip 'Temp files' "$($M.Unsigned) unsigned of $($M.Files.Count)" 'bad')) }
        elseif ($M.Files.Count -gt 0)  { [void]$sb.Append((Get-Chip 'Temp files' "$($M.Files.Count) found" 'warn')) }
        else                           { [void]$sb.Append((Get-Chip 'Temp files' 'none' 'good')) }
        if ($M.High -gt 0)             { [void]$sb.Append((Get-Chip 'Hunt' "$($M.High) high, $($M.Medium) medium" 'bad')) }
        elseif ($M.Medium -gt 0)       { [void]$sb.Append((Get-Chip 'Hunt' "$($M.Medium) medium" 'warn')) }
        else                           { [void]$sb.Append((Get-Chip 'Hunt' 'clean' 'good')) }
    }
    [void]$sb.Append('</span>')
    [void]$sb.Append('</div>')

    # ---- body
    [void]$sb.Append('<div class="mbody"' + $(if ($Open) { '' } else { ' style="display:none"' }) + '>')

    if ($LogOn) {
        [void]$sb.Append('<div class="msec"><h3>Log scan</h3>')
        $ls = $M.LogSummary
        if ($ls) {
            $line = "$($ls.Status): $($ls.FilesScanned) log file(s), $($ls.MBScanned) MB scanned in the last $Days day(s). Folders: $($ls.LogDirectories)."
            if ($ls.Errors) { $line += " Errors: $($ls.Errors)" }
            [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText $line) + '</p>')
        }
        if ($M.Hits.Count -gt 0) {
            $shown = @($M.Hits | Select-Object -First $(if ($DetailLimit -gt 0) { $DetailLimit } else { 0 }))
            if ($M.Hits.Count -gt $shown.Count) { [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText "Showing $($shown.Count) of $($M.Hits.Count) matches; the full list is in $HitsCsvName.") + '</p>') }
            if ($shown.Count -gt 0) {
                $hasFwd = (@($shown | Where-Object { $_.ForwardedFor }).Count -gt 0)
                $hitCols = if ($hasFwd) { @('TimestampUtc', 'ClientIP', 'ForwardedFor', 'RealClientIP', 'Method', 'UriStem', 'UriQuery', 'HttpStatus', 'MatchedPatterns', 'UserAgent', 'LogFile', 'LineNumber') }
                           else         { @('TimestampUtc', 'ClientIP', 'Method', 'UriStem', 'UriQuery', 'HttpStatus', 'MatchedPatterns', 'UserAgent', 'LogFile', 'LineNumber') }
                $hitHdr = @{ TimestampUtc = 'Time (UTC)'; ClientIP = $(if ($hasFwd) { 'Connecting IP (proxy)' } else { 'Client IP' }); ForwardedFor = 'Forwarded-for header'; RealClientIP = 'Real client IP'
                             UriStem = 'URI stem'; UriQuery = 'Query'; HttpStatus = 'Status'; MatchedPatterns = 'Matched'; UserAgent = 'User agent'; LineNumber = 'Line' }
                [void]$sb.Append((New-HtmlTable -Rows $shown `
                    -Columns $hitCols `
                    -Headers $hitHdr `
                    -MaxLength @{ UriStem = 300; UriQuery = 300; UserAgent = 150 } `
                    -RowClass { if ("$($args[0].HttpStatus)" -like '2*') { 'ok2xx' } else { 'hit' } }))
            }
        } else {
            [void]$sb.Append('<p class="note">No matching log lines.</p>')
        }
        [void]$sb.Append('</div>')
    }

    if ($TempOn) {
        [void]$sb.Append('<div class="msec"><h3>Temp files (%SystemRoot%\Temp)</h3>')
        if ($M.TempSummary -and $M.TempSummary.Errors) { [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText ("Errors: " + $M.TempSummary.Errors)) + '</p>') }
        if ($M.Files.Count -gt 0) {
            $shown = @($M.Files | Select-Object -First $(if ($DetailLimit -gt 0) { $DetailLimit } else { 0 }))
            if ($M.Files.Count -gt $shown.Count) { [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText "Showing $($shown.Count) of $($M.Files.Count) files; the full list is in $TempCsvName.") + '</p>') }
            if ($shown.Count -gt 0) {
                [void]$sb.Append((New-HtmlTable -Rows $shown `
                    -Columns 'Path', 'Kind', 'Artifact', 'SizeKB', 'CreatedUtc', 'ModifiedUtc', 'SignatureStatus', 'Signer', 'Company', 'Product', 'FileVersion', 'Sha256' `
                    -Headers @{ Artifact = 'Known attack artifact'; SizeKB = 'Size (KB)'; CreatedUtc = 'Created (UTC)'; ModifiedUtc = 'Modified (UTC)'; SignatureStatus = 'Signature'; FileVersion = 'Version'; Sha256 = 'SHA-256' } `
                    -MaxLength @{ Path = 300; Signer = 80; Company = 80; Product = 80 } `
                    -RowClass { if ($args[0].Artifact -or $args[0].SignatureStatus -ne 'Valid') { 'ok2xx' } else { 'hit' } }))
            }
        } else {
            [void]$sb.Append('<p class="note">No new or modified program, script or web page files in the last ' + $Days + ' day(s).</p>')
        }
        [void]$sb.Append('</div>')

        [void]$sb.Append('<div class="msec"><h3>Hunt findings</h3>')
        if ($M.Findings.Count -gt 0) {
            [void]$sb.Append('<p class="note">Findings with the same check and subject are grouped. A finding is a reason to look, not proof of compromise.</p>')
            [void]$sb.Append((New-HtmlTable -Rows (Group-Findings $M.Findings) -Columns 'Severity', 'Check', 'Subject', 'Count', 'First', 'Last', 'Detail' `
                -Headers @{ Count = 'Times seen'; First = 'First seen (UTC)'; Last = 'Last seen (UTC)' } -MaxLength @{ Subject = 300; Detail = 500 } `
                -RowClass { if ($args[0].Severity -eq 'High') { 'ok2xx' } elseif ($args[0].Severity -eq 'Medium') { 'hit' } }))
        } else {
            [void]$sb.Append('<p class="note">No findings.</p>')
        }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append('</div></div>')
    return $sb.ToString()
}

# ---------- Tab 1: Patch status (the legend, unreachable and no-IIS cards come from New-PatchTailHtml) ----------
function New-PatchTabHtml {
    param([object[]]$Report, [object[]]$Unreachable, [string]$Mode, [switch]$Live, [switch]$AllowPatch)

    $Report      = @($Report | Where-Object { $_ })
    $Unreachable = @($Unreachable | Where-Object { $_ })
    $iisHosts    = @($Report | Where-Object { $_.OverallStatus -ne 'IIS NOT INSTALLED' })
    $h = New-Object System.Collections.Generic.List[string]
    if ($Mode -eq 'Local' -and $Report.Count -gt 0) {
        $r = $Report[0]
        $cls = Get-StatusClass $r.OverallStatus
        if ($r.OverallStatus -eq 'IIS NOT INSTALLED') { $cls = 'good' }
        $h.Add('<div class="card"><div class="banner bg-' + $cls + '">' + (ConvertTo-HtmlText $r.ComputerName) + ' : ' + (ConvertTo-HtmlText $r.OverallStatus) + '</div>')
        $h.Add('<div class="advice">' + (ConvertTo-HtmlText $StatusAdvice[$r.OverallStatus]) + '</div></div>')
        if ($Live) { $h.Add('<div class="card"><h2>Actions</h2>' + (Get-ActionHtml $r ([bool]$AllowPatch)) + '</div>') }
    }
    else {
        $tiles = @(
            @{ L='VULNERABLE';        C='bad' }
            @{ L='RESTART REQUIRED';  C='warn' }
            @{ L='REVIEW';            C='review' }
            @{ L='OK';                C='good' }
            @{ L='IIS NOT INSTALLED'; C='neutral' }
        )
        $h.Add('<div class="card"><h2>Summary</h2><div class="tiles">')
        foreach ($t in $tiles) {
            $n = @($Report | Where-Object { $_.OverallStatus -eq $t.L }).Count
            $src = if ($t.L -eq 'IIS NOT INSTALLED') { 'noiis' } else { 'hosts' }
            $h.Add('<div class="tile bg-' + $t.C + '" data-status="' + $t.L + '" data-src="' + $src + '" data-total="' + $n + '"><div class="n">' + $n + '</div><div class="l">' + $t.L + '</div><div class="of"></div></div>')
        }
        $h.Add('<div class="tile bg-neutral" data-status="COULD NOT BE CHECKED" data-src="unreach" data-total="' + $Unreachable.Count + '"><div class="n">' + $Unreachable.Count + '</div><div class="l">COULD NOT BE CHECKED</div><div class="of"></div></div>')
        $h.Add('</div><div class="filternote" id="patchnote"></div></div>')
    }

    # --- Main results
    if ($Mode -eq 'Local' -and $Report.Count -gt 0) {
        $r = $Report[0]
        $h.Add('<div class="card"><h2>Details</h2><table class="data kv"><tbody>')
        foreach ($p in $r.PSObject.Properties) {
            if ($r.OverallStatus -eq 'IIS NOT INSTALLED' -and $null -eq $p.Value) { continue }
            $val = if ($p.Name -like '*Status') { Get-Badge $p.Value }
                   elseif ($p.Name -match '(^|_)(KB|KBs|KBsNeeded|KBsFound|HotpatchKB)$') { ConvertTo-KbLinks $p.Value }
                   else { ConvertTo-HtmlText $p.Value }
            $h.Add('<tr><th>' + (ConvertTo-HtmlText $p.Name) + '</th><td>' + $val + '</td></tr>')
        }
        $h.Add('</tbody></table></div>')
    }
    else {
        $h.Add('<div class="card"><h2>Computers with IIS (' + $iisHosts.Count + ')</h2>')
        if ($iisHosts.Count -eq 0) {
            $h.Add('<p>No computers with IIS were found among those checked.</p>')
        } else {
            $actHead = if ($Live) { '<th>Actions</th>' } else { '' }
            $selHead = if ($Live) { '<th class="nosort"><input type="checkbox" id="selall" onclick="selectAllShown(this.checked)" title="Select or clear all computers shown"></th>' } else { '' }
            if ($Live) {
                $bulkInstall = if ($AllowPatch) { ' <button type="button" class="actbtn bulkbtn patch" onclick="bulk(''patch'')">Install updates on selected</button>' +
                                                  ' <button type="button" class="actbtn bulkbtn reboot" onclick="bulk(''reboot'')">Restart selected</button>' } else { '' }
                $selNeed = if ($AllowPatch) { ' <button type="button" class="actbtn bulkbtn" onclick="selectNeedingRestart()">Select computers needing a restart</button>' } else { '' }
                $h.Add('<div class="bulkbar"><b id="selcount">0 selected</b> ' +
                       '<button type="button" class="actbtn bulkbtn" onclick="bulk(''refresh'')">Refresh selected</button>' + $bulkInstall +
                       ' <button type="button" class="actbtn bulkbtn" onclick="selectNeeding()">Select computers needing updates</button>' + $selNeed +
                       ' <button type="button" class="actbtn bulkbtn" onclick="selectAllShown(false)">Clear selection</button>' +
                       '<span class="small">Only computers that are ticked and shown (not hidden by a filter) are used.</span></div>')
            }
            $h.Add('<table class="data" id="hosts" data-title="Computers with IIS"><thead><tr>' + $selHead + '<th>Computer</th><th>Overall</th><th>OS</th><th>Version</th><th>Build</th><th>IIS</th><th>W3SVC</th><th>ASP.NET</th><th>.NET 4</th><th>IIS2Bleed<br>(Windows CU)</th><th>NemesIIS<br>(.NET Framework)</th><th>Pending restart</th><th>Last boot</th>' + $actHead + '</tr></thead><tbody>')
            foreach ($r in $iisHosts) { $h.Add((Get-PatchRowHtml $r ([bool]$Live) ([bool]$AllowPatch))) }
            $h.Add('</tbody></table>')
        }
        $h.Add('</div>')
    }

    # --- Required updates, grouped by OS and installed .NET versions so each link matches the computer
    $isNeed = '^(VULNERABLE|REVIEW)'
    $needFix = @($iisHosts | Where-Object {
        ($_.IIS2Bleed_KB -and $_.IIS2Bleed_Status -match $isNeed) -or $_.NemesIIS_KBsNeeded })
    if ($needFix.Count -gt 0) {
        $h.Add('<div class="card"><h2>Updates to install (Microsoft Update Catalog)</h2>')
        $h.Add('<p class="foot">Only the updates each computer is missing are listed, matched to its OS and the .NET Framework versions installed on it. Each link opens the Microsoft Update Catalog search for that KB; download the row for the OS and architecture (x64 or ARM64) shown. Install step 1, then step 2, and restart once at the end.</p>')
        $h.Add('<table class="data"><thead><tr><th>Operating system</th><th>.NET Framework installed</th><th>Computers</th><th>Step 1: .NET Framework update<br>(NemesIIS)</th><th>Step 2: Windows cumulative update<br>(IIS2Bleed)</th><th>Restart</th></tr></thead><tbody>')
        $groups = $needFix | Group-Object { '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.OSName, $_.OSVersion, (($_.OSBuild -split '\.')[0]),
                    $_.DotNetFrameworks, $_.NemesIIS_KBsNeeded, $(if ($_.IIS2Bleed_Status -match $isNeed) { $_.IIS2Bleed_KB } else { '' }) } | Sort-Object Name
        foreach ($g in $groups) {
            $s = $g.Group[0]
            $needBleed = [bool]($s.IIS2Bleed_KB -and $s.IIS2Bleed_Status -match $isNeed)
            $nemesCell = if ($s.NemesIIS_KBsNeeded) { ConvertTo-KbLinks $s.NemesIIS_KBsNeeded } else { 'Not needed' }
            $bleedCell = if ($needBleed) { ConvertTo-KbLinks $s.IIS2Bleed_KB } else { 'Not needed' }
            if ($needBleed -and $s.IIS2Bleed_HotpatchKB) {
                $bleedCell += '<span class="small">Hotpatch-enrolled computers: ' + (ConvertTo-KbLinks $s.IIS2Bleed_HotpatchKB) + ' instead (no restart)</span>'
            }
            $restart = if ($needBleed) { 'Once, after both updates. The cumulative update always requires it.' }
                       else            { 'Only if the .NET update reports files in use. Run <code>iisreset /stop</code> before installing to avoid it, then <code>iisreset /start</code>.' }
            $os = '<b>' + (ConvertTo-HtmlText $s.OSName) + '</b><span class="small">Version ' + (ConvertTo-HtmlText $s.OSVersion) + ', build ' + (ConvertTo-HtmlText (($s.OSBuild -split '\.')[0])) + '</span>'
            $names = (@($g.Group | ForEach-Object { ConvertTo-HtmlText $_.ComputerName }) -join ', ')
            $h.Add('<tr><td>' + $os + '</td><td>' + (ConvertTo-HtmlText $s.DotNetFrameworks) + '</td><td>' + $names + '</td><td>' + $nemesCell + '</td><td>' + $bleedCell + '</td><td>' + $restart + '</td></tr>')
        }
        $h.Add('</tbody></table>')
        $h.Add('<p class="foot">Installing from an elevated prompt with <code>wusa.exe &lt;file&gt;.msu /quiet /norestart</code> lets you install both updates and restart once. Check the KB article for prerequisites, such as a required servicing stack update.' + $(if ($Live -and $AllowPatch) { ' The <b>Install updates</b> button in the table above does this remotely         (see the note at the bottom of the page).' } else { '' }) + '</p></div>')
    }

    return ($h -join "`r`n")
}

        # ---------- Bottom of the Patch status tab: computers that could not be checked, computers without IIS, legend ----------
function New-PatchTailHtml {
    param([object[]]$Report, [object[]]$Unreachable, [string]$Mode, [switch]$Live)

    $Report      = @($Report | Where-Object { $_ })
    $Unreachable = @($Unreachable | Where-Object { $_ })
    $noIIS       = @($Report | Where-Object { $_.OverallStatus -eq 'IIS NOT INSTALLED' })
    $h = New-Object System.Collections.Generic.List[string]

    # --- Computers that could not be checked
    if ($Unreachable.Count -gt 0) {
        $h.Add('<div class="card"><h2>Could not be checked (' + $Unreachable.Count + ')</h2>')
        $uHead = if ($Live) { '<th>Actions</th>' } else { '' }
        $h.Add('<table class="data" id="unreach" data-title="Could not be checked"><thead><tr><th>Computer</th><th>Reason</th>' + $uHead + '</tr></thead><tbody>')
        foreach ($u in $Unreachable) {
            $uAct = if ($Live) { '<td><button type="button" class="actbtn" data-act="refresh" data-c="' + (ConvertTo-HtmlText $u.ComputerName) + '" onclick="act(this)">Retry</button></td>' } else { '' }
            $h.Add('<tr><td>' + (ConvertTo-HtmlText $u.ComputerName) + '</td><td>' + (ConvertTo-HtmlText $u.Reason) + '</td>' + $uAct + '</tr>')
        }
        $h.Add('</tbody></table>')
        $h.Add('<p class="foot">Common causes: the computer is off; PowerShell Remoting (WinRM) is not enabled; a firewall blocks TCP port 5985; the account is not an administrator on the computer; the name is not in DNS.</p></div>')
    }

    # --- Computers without IIS (collapsed)
    if ($Mode -ne 'Local' -and $noIIS.Count -gt 0) {
        $h.Add('<div class="card"><details><summary><b>Computers without IIS (' + $noIIS.Count + ')</b> - click to show or hide</summary>')
        $h.Add('<table class="data" id="noiis" data-title="Computers without IIS"><thead><tr><th>Computer</th><th>OS</th><th>Version</th><th>Build</th></tr></thead><tbody>')
        foreach ($r in $noIIS) {
            $h.Add('<tr><td>' + (ConvertTo-HtmlText $r.ComputerName) + '</td><td>' + (ConvertTo-HtmlText $r.OSName) + '</td><td>' + (ConvertTo-HtmlText $r.OSVersion) + '</td><td>' + (ConvertTo-HtmlText $r.OSBuild) + '</td></tr>')
        }
        $h.Add('</tbody></table></details></div>')
    }

    # --- Legend and notes
    $h.Add('<div class="card"><h2>What the statuses mean</h2><table class="legend">')
    foreach ($k in $StatusAdvice.Keys) { $h.Add('<tr><td>' + (Get-Badge $k) + '</td><td>' + (ConvertTo-HtmlText $StatusAdvice[$k]) + '</td></tr>') }
    $h.Add('</table>')
    $h.Add('<p class="foot">NemesIIS is fixed by the December 8, 2026 .NET Framework security update. IIS2Bleed is fixed by the December 8, 2026 Windows cumulative update (HTTP.sys). Both are needed. A stopped IIS service does not make a computer safe from IIS2Bleed.<br>')
    $h.Add('Fixed build and KB numbers come from public security advisories dated 2026-12-09; confirm them against the Microsoft Security Update Guide. Patching does not invalidate machine keys that may already have leaked: rotate explicit machineKey values and web.config secrets on servers that were reachable over HTTP/2 or HTTP/3 before patching.</p></div>')

    return ($h -join "`r`n")
}

# ---------- All-computers log scan summary ----------
function New-LogSummaryHtml {
    param([hashtable]$L, [int]$Days, [string[]]$LogPath, [string[]]$Pattern, [int]$MaxHitsPerServer, [datetime]$RunStart)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table class="meta">')
    [void]$sb.Append('<tr><td>Window</td><td>Log files written since ' + (ConvertTo-HtmlText ($RunStart.AddDays(-$Days).ToString('yyyy-MM-dd HH:mm'))) + ' (last ' + $Days + ' day(s))</td></tr>')
    $logScope = 'Auto-discovered from applicationHost.config + %SystemDrive%\inetpub\logs\LogFiles'
    if ($LogPath) { $logScope = 'Override: ' + ($LogPath -join '; ') }
    [void]$sb.Append('<tr><td>Log folders</td><td>' + (ConvertTo-HtmlText $logScope) + '</td></tr>')
    [void]$sb.Append('<tr><td>Times</td><td>IIS log times are UTC and are shown as logged.</td></tr>')
    [void]$sb.Append('</table>')

    [void]$sb.Append('<div class="verdict ' + $L.VerdictClass + '">' + (ConvertTo-HtmlText $L.VerdictText) + '</div>')

    [void]$sb.Append('<div class="kpis">')
    $kpis = [ordered]@{
        'Servers targeted'          = $L.Summaries.Count
        'IIS servers scanned'       = $L.Scanned.Count
        'Servers with matches'      = $L.WithHits.Count
        'Matching log lines'        = $L.TotalHits
        'Matches with 2xx response' = $L.Success2xx.Count
        'Unreachable'               = $L.Unreach.Count
        'Errors / partial'          = $L.Problems.Count
        'Log files scanned'         = $L.Files
        'MB of logs scanned'        = $L.MB
    }
    foreach ($k in $kpis.Keys) {
        [void]$sb.Append('<div class="kpi"><div class="v">' + (ConvertTo-HtmlText $kpis[$k]) + '</div><div class="l">' + (ConvertTo-HtmlText $k) + '</div></div>')
    }
    [void]$sb.Append('</div>')

    if ($L.TruncSrv.Count -gt 0) {
        [void]$sb.Append('<p class="note"><b>Note:</b> ' + (ConvertTo-HtmlText ("Returned hits were capped at $MaxHitsPerServer per server on: " + (($L.TruncSrv | ForEach-Object { $_.Target }) -join ', ') + '. Hit totals are exact; pattern and IP breakdowns cover returned hits only. Re-run with -MaxHitsPerServer 0 for everything.')) + '</p>')
    }

    # Servers that could not be fully scanned (unreachable computers are listed at the bottom of the page)
    $notFull = @($L.Problems)
    if ($notFull.Count -gt 0) {
        [void]$sb.Append('<h3>Servers not fully scanned</h3>')
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($s in $notFull) {
            $rows.Add(@{ Class = 'err'; Cells = @((Get-ServerListHtml @($s.Target)), (ConvertTo-HtmlText $s.Status), (ConvertTo-HtmlText $s.Errors 400)) })
        }
        [void]$sb.Append((New-XTable -Id 'logprob' -Title 'Servers not fully scanned' -Headers 'Computer', 'Status', 'Errors' -Rows $rows.ToArray()))
    }

    # Pattern breakdown
    [void]$sb.Append('<h3>Matches by pattern</h3>')
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($p in $L.ByPattern) {
        $rows.Add(@{ Class = $(if ($p.Hits -gt 0) { 'hit' } else { '' })
                     Cells = @(('<code>' + (ConvertTo-HtmlText $p.Pattern) + '</code>'), $p.Hits, $p.Success2xx, $p.Servers, (Get-ServerListHtml $p.Targets), $p.ClientIPs) })
    }
    [void]$sb.Append((New-XTable -Id 'logpat' -Title 'Matches by pattern' -Headers 'Pattern (regex)', 'Hits', '2xx responses', 'Servers', 'Which servers', 'Client IPs' -Rows $rows.ToArray()))
    [void]$sb.Append('<p class="note">A single log line can match more than one pattern. The log lines themselves are in each computer''s section below.</p>')

    if ($L.Hits.Count -gt 0) {
        $fwdCount = @($L.Hits | Where-Object { $_.ForwardedFor }).Count
        [void]$sb.Append('<h3>Top client IPs</h3>')
        if ($fwdCount -gt 0) {
            [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText "$fwdCount of $($L.Hits.Count) matches carry a forwarded-for header. For those, the client is taken from that header (the address added by your own proxy: the last non-private address, since clients can forge the rest) and the connecting proxy is shown under 'Via'. The header is only as trustworthy as the proxy that sets it.") + '</p>')
        } else {
            $private = @($L.Hits | Where-Object { $_.ClientIP -and (Test-PrivateIp ([string]$_.ClientIP)) }).Count
            if ($private -gt 0 -and ($private * 2) -ge $L.Hits.Count) {
                [void]$sb.Append('<p class="warnnote"><b>Most of these addresses are private (internal).</b> If the servers sit behind a load balancer, reverse proxy or WAF, they show that device, not the real client. Make IIS log the forwarded-for header (IIS Manager, site, Logging, Select Fields, Add Field: Source Type "Request Header", Source "X-Forwarded-For") or look at the proxy''s own logs, then run the scan again: the real client address is then used here.</p>')
            }
        }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($ip in $L.ByIp) {
            $rows.Add(@{ Class = $(if ($ip.Success2xx -gt 0) { 'ok2xx' } else { 'hit' })
                         Cells = @((ConvertTo-HtmlText $ip.ClientIP), (ConvertTo-HtmlText $ip.Via), $ip.Hits, $ip.Success2xx, (ConvertTo-HtmlText $ip.FirstSeenUtc), (ConvertTo-HtmlText $ip.LastSeenUtc),
                                   @($ip.Targets).Count, (Get-ServerListHtml $ip.Targets), (ConvertTo-HtmlText $ip.Patterns 300)) })
        }
        [void]$sb.Append((New-XTable -Id 'logip' -Title 'Top client IPs' -Headers 'Client IP', 'Via (proxy)', 'Hits', '2xx responses', 'First seen (UTC)', 'Last seen (UTC)', 'Servers', 'Which servers', 'Patterns' -Rows $rows.ToArray()))
    }

    [void]$sb.Append('<h3>Patterns searched</h3><p class="note">')
    [void]$sb.Append((($Pattern | ForEach-Object { '<code>' + (ConvertTo-HtmlText $_) + '</code>' }) -join ' '))
    [void]$sb.Append('</p><p class="note">Case-insensitive regular expressions, matched against each full log line.</p>')
    return $sb.ToString()
}

# ---------- Tab 3: Executable files in %SystemRoot%\Temp ----------
function Get-TempModel {
    param([object[]]$Records, [object[]]$Unreachable)
    $sums = New-Object System.Collections.Generic.List[object]
    foreach ($s in @($Records | Where-Object { $_.RecordType -eq 'TempSummary' })) { $sums.Add($s) }
    foreach ($u in @($Unreachable | Where-Object { $_ })) {
        $sums.Add([pscustomobject]@{ RecordType = 'TempSummary'; Target = $u.ComputerName; ComputerName = $u.ComputerName; Status = 'Unreachable'
                                     Folder = ''; FilesFound = 0; Unsigned = 0; Truncated = $false; Errors = $u.Reason })
    }
    $files = @($Records | Where-Object { $_.RecordType -eq 'TempFile' } |
               Sort-Object @{ Expression = { if ($_.Artifact) { 0 } else { 1 } } },
                           @{ Expression = { if ($_.SignatureStatus -eq 'Valid') { 1 } else { 0 } } },
                           @{ Expression = { $_.ModifiedUtc }; Descending = $true })
    $m = @{}
    $m.Summaries = @($sums | Sort-Object @{ Expression = { [int]$_.Unsigned }; Descending = $true }, @{ Expression = { [int]$_.FilesFound }; Descending = $true }, Target)
    $m.Files     = $files
    $m.Unsigned  = @($files | Where-Object { $_.SignatureStatus -ne 'Valid' -or $_.Artifact })
    $m.Valid     = $files.Count - $m.Unsigned.Count
    $m.WithFiles = @($files | ForEach-Object { $_.Target } | Sort-Object -Unique).Count
    $m.Problems  = @($m.Summaries | Where-Object { $_.Status -ne 'Scanned' -or $_.Errors })
    if ($m.Summaries.Count -eq 0) {
        $m.VerdictClass = 'neutral'; $m.VerdictText = 'No IIS computers were found to check.'; $m.TabText = 'No IIS found'; $m.TabClass = 'neutral'
    }
    elseif ($m.Unsigned.Count -gt 0) {
        $m.VerdictClass = 'bad'
        $m.VerdictText  = "$($m.Unsigned.Count) new or modified file(s) without a valid signature (and $($m.Valid) validly signed) in %SystemRoot%\Temp on $($m.WithFiles) computer(s). They are programs, scripts or web pages. Review them below."
        $m.TabText = "$($m.Unsigned.Count) unsigned"; $m.TabClass = 'bad'
    }
    elseif ($files.Count -gt 0) {
        $m.VerdictClass = 'warn'
        $m.VerdictText  = "$($files.Count) new or modified program, script or web page file(s) found in %SystemRoot%\Temp on $($m.WithFiles) computer(s); all have a valid signature. Check that they are expected."
        $m.TabText = "$($files.Count) file(s)"; $m.TabClass = 'warn'
    }
    elseif ($m.Problems.Count -gt 0) {
        $m.VerdictClass = 'warn'
        $m.VerdictText  = "No new or modified program, script or web page files found on the computers that were checked, but $($m.Problems.Count) computer(s) could not be fully checked."
        $m.TabText = 'Incomplete'; $m.TabClass = 'warn'
    }
    else {
        $m.VerdictClass = 'good'
        $m.VerdictText  = "No new or modified program, script or web page files found in %SystemRoot%\Temp on $($m.Summaries.Count) IIS computer(s)."
        $m.TabText = 'None found'; $m.TabClass = 'good'
    }
    return $m
}

function New-TempSummaryHtml {
    param($Model, [int]$Days, [int]$HtmlDetailLimit, [string]$CsvName)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table class="meta">')
    [void]$sb.Append('<tr><td>Folder</td><td>%SystemRoot%\Temp (normally C:\Windows\Temp), including sub-folders</td></tr>')
    [void]$sb.Append('<tr><td>What is listed</td><td>Programs and libraries (.exe .dll .scr .com .sys .cpl .ocx .msi .msp), script files (.bat .cmd .ps1 .psm1 .vbs .js .wsf .hta .py .pl .rb .sh .jar and similar), web pages and server-side scripts (.asp .aspx .ashx .asmx .ascx .asax .master .cshtml .vbhtml .svc .php .jsp .cfm .htm .html .shtml and similar), and any file that starts with the program header "MZ", whatever its name or extension. Web pages cannot be signed, so they always count as unsigned.</td></tr>')
    [void]$sb.Append('<tr><td>Time frame</td><td>Only files created or modified in the last ' + $Days + ' day(s) are examined and listed (the same time frame as the log scan, set with -Days). Older files in the folder are ignored. Times are UTC.</td></tr>')
    [void]$sb.Append('<tr><td>Checked computers</td><td>Only computers with IIS installed.</td></tr>')
    [void]$sb.Append('</table>')
    [void]$sb.Append('<div class="verdict ' + $Model.VerdictClass + '">' + (ConvertTo-HtmlText $Model.VerdictText) + '</div>')

    $groups = @(foreach ($g in @($Model.Files | Group-Object { $p = [string]$_.Path; $p.Substring($p.LastIndexOf('\') + 1).ToLower() })) {
        $f = @($g.Group)
        $p = [string]$f[0].Path
        $art = $f | Where-Object { $_.Artifact } | Select-Object -First 1
        [pscustomobject]@{
            Name       = $p.Substring($p.LastIndexOf('\') + 1)
            Kinds      = (@($f | ForEach-Object { $_.Kind } | Sort-Object -Unique) -join ', ')
            Signatures = (@($f | ForEach-Object { $_.SignatureStatus } | Sort-Object -Unique) -join ', ')
            Signers    = (@($f | Where-Object { $_.Signer } | ForEach-Object { $_.Signer } | Sort-Object -Unique | Select-Object -First 2) -join '; ')
            Targets    = @($f | ForEach-Object { $_.Target } | Sort-Object -Unique)
            Files      = $f.Count
            Versions   = @($f | Where-Object { $_.Sha256 } | ForEach-Object { $_.Sha256 } | Sort-Object -Unique).Count
            Artifact   = $(if ($art) { [string]$art.Artifact } else { '' })
            Bad        = @($f | Where-Object { $_.SignatureStatus -ne 'Valid' -or $_.Artifact }).Count
            Example    = $p
        }
    })
    $groups = @($groups | Sort-Object @{ Expression = { if ($_.Artifact) { 0 } else { 1 } } }, @{ Expression = { if ($_.Bad -gt 0) { 0 } else { 1 } } },
                                      @{ Expression = { $_.Targets.Count }; Descending = $true }, @{ Expression = { $_.Files }; Descending = $true }, Name)

    [void]$sb.Append('<div class="kpis">')
    $kpis = @(
        @{ L = 'Computers checked';             V = $Model.Summaries.Count }
        @{ L = 'Files found';                   V = $Model.Files.Count }
        @{ L = 'Different file names';          V = $groups.Count }
        @{ L = 'Unsigned or invalid signature'; V = $Model.Unsigned.Count }
        @{ L = 'Validly signed';                V = $Model.Valid }
        @{ L = 'Computers with files';          V = $Model.WithFiles }
    )
    foreach ($k in $kpis) { [void]$sb.Append('<div class="kpi"><div class="v">' + $k.V + '</div><div class="l">' + (ConvertTo-HtmlText $k.L) + '</div></div>') }
    [void]$sb.Append('</div>')

    if ($groups.Count -gt 0) {
        $shown = @($groups | Select-Object -First $(if ($HtmlDetailLimit -gt 0) { $HtmlDetailLimit } else { 0 }))
        [void]$sb.Append('<h3>Files across all computers</h3>')
        $note = 'Files with the same name are grouped, so you can see how many computers have each one. Known attack artifacts and unsigned files are first (bold red). Each computer''s own files, with paths, dates and SHA-256, are in its section below. Look up a file by its SHA-256 in a reputation service before deleting or trusting it.'
        if ($groups.Count -gt $shown.Count) { $note += " Showing $($shown.Count) of $($groups.Count) file names; the full list is in $CsvName." }
        [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText $note) + '</p>')
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($g in $shown) {
            $example = $g.Example
            if ($g.Files -gt 1) { $example += "  (+$($g.Files - 1) more)" }
            $rows.Add(@{ Class = $(if ($g.Artifact -or $g.Bad -gt 0) { 'ok2xx' } else { 'hit' })
                         Cells = @(('<b>' + (ConvertTo-HtmlText $g.Name) + '</b>'), (ConvertTo-HtmlText $g.Kinds), (ConvertTo-HtmlText $g.Signatures), (ConvertTo-HtmlText $g.Signers 80),
                                   $g.Targets.Count, (Get-ServerListHtml $g.Targets), $g.Files, $g.Versions, (ConvertTo-HtmlText $g.Artifact), (ConvertTo-HtmlText $example 260)) })
        }
        [void]$sb.Append((New-XTable -Id 'tmpx' -Title 'Temp files across all computers' `
            -Headers 'File name', 'Kind', 'Signature', 'Signer', 'Servers', 'Which servers', 'Files', 'Different versions', 'Known attack artifact', 'Example location' -Rows $rows.ToArray()))
    }
    return $sb.ToString()
}

# ---------- Tab 4: Hunt (other indicators from NemesIIS / IIS2Bleed reporting) ----------
function Get-HuntModel {
    param([object[]]$Records, [object[]]$Computers)
    $order = @{ 'High' = 0; 'Medium' = 1; 'Info' = 2 }
    $f = @($Records | Where-Object { $_.RecordType -eq 'Finding' } |
           Sort-Object @{ Expression = { $order["$($_.Severity)"] } }, Target, Check, Subject)
    $m = @{}
    $m.Findings   = $f
    $m.Checked    = @($Computers).Count
    $m.High       = @($f | Where-Object { $_.Severity -eq 'High' }).Count
    $m.Medium     = @($f | Where-Object { $_.Severity -eq 'Medium' }).Count
    $m.Info       = @($f | Where-Object { $_.Severity -eq 'Info' }).Count
    $m.WithIssues = @($f | Where-Object { $_.Severity -ne 'Info' } | ForEach-Object { $_.Target } | Sort-Object -Unique).Count
    if ($m.Checked -eq 0) {
        $m.VerdictClass = 'neutral'; $m.VerdictText = 'No IIS computers were found to check.'; $m.TabText = 'No IIS found'; $m.TabClass = 'neutral'
    }
    elseif ($m.High -gt 0) {
        $m.VerdictClass = 'bad'
        $m.VerdictText  = "$($m.High) high and $($m.Medium) medium finding(s) on $($m.WithIssues) computer(s). Review the high findings first."
        $m.TabText = "$($m.High) high"; $m.TabClass = 'bad'
    }
    elseif ($m.Medium -gt 0) {
        $m.VerdictClass = 'warn'
        $m.VerdictText  = "$($m.Medium) medium finding(s) on $($m.WithIssues) computer(s) (nothing rated high). Check that they are expected."
        $m.TabText = "$($m.Medium) to review"; $m.TabClass = 'warn'
    }
    else {
        $m.VerdictClass = 'good'
        $m.VerdictText  = "Nothing suspicious found on $($m.Checked) IIS computer(s). Information items only."
        $m.TabText = 'Nothing found'; $m.TabClass = 'good'
    }
    return $m
}

function New-HuntSummaryHtml {
    param($Model, [string]$SinceText, [int]$HtmlDetailLimit, [string]$CsvName)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table class="meta">')
    [void]$sb.Append('<tr><td>Disclosure date used</td><td>' + (ConvertTo-HtmlText $SinceText) + ' (change it with -SinceDate). Files, tasks and events dated before it are ignored where a date applies.</td></tr>')
    [void]$sb.Append('<tr><td>Checks</td><td>Explicit ASP.NET machineKey entries (values are never read into the report); HTTP/2 and HTTP/3 status (IIS2Bleed); script files created or changed in the web roots since the disclosure date, with web shell content markers; child processes of w3wp.exe now and in the Security (4688) and Sysmon (1) logs; processes running from Temp or Public; scheduled tasks that run from Temp, Public or ProgramData or use encoded commands; Defender exclusions; new local accounts and administrator group changes; IIS modules and ISAPI filters that are not signed by Microsoft; programs and scripts dropped in C:\Users\Public and C:\ProgramData.</td></tr>')
    [void]$sb.Append('<tr><td>Not covered</td><td>Outbound network requests (for example to cloud metadata addresses) and memory-only attacks cannot be seen from files and logs. Use EDR or network logs for those, and rotate machine keys and secrets on any server that was exposed while unpatched.</td></tr>')
    [void]$sb.Append('</table>')
    [void]$sb.Append('<div class="verdict ' + $Model.VerdictClass + '">' + (ConvertTo-HtmlText $Model.VerdictText) + '</div>')

    $groups = @(Group-Findings $Model.Findings)
    [void]$sb.Append('<div class="kpis">')
    $kpis = @(
        @{ L = 'Computers checked';             V = $Model.Checked }
        @{ L = 'High';                          V = $Model.High }
        @{ L = 'Medium';                        V = $Model.Medium }
        @{ L = 'Information';                   V = $Model.Info }
        @{ L = 'Different findings';            V = $groups.Count }
        @{ L = 'Computers with high or medium'; V = $Model.WithIssues }
    )
    foreach ($k in $kpis) { [void]$sb.Append('<div class="kpi"><div class="v">' + $k.V + '</div><div class="l">' + (ConvertTo-HtmlText $k.L) + '</div></div>') }
    [void]$sb.Append('</div>')

    if ($groups.Count -gt 0) {
        $shown = @($groups | Select-Object -First $(if ($HtmlDetailLimit -gt 0) { $HtmlDetailLimit } else { 0 }))
        [void]$sb.Append('<h3>Findings across all computers</h3>')
        $note = 'Findings with the same check and subject are grouped, so you can see how many computers show each one. High first (bold red), then medium. A finding is a reason to look, not proof of compromise: for example php-cgi.exe and dotnet.exe are normal children of w3wp.exe on servers that run PHP or ASP.NET Core. Each computer''s own findings are in its section below.'
        if ($groups.Count -gt $shown.Count) { $note += " Showing $($shown.Count) of $($groups.Count); the full list is in $CsvName." }
        [void]$sb.Append('<p class="note">' + (ConvertTo-HtmlText $note) + '</p>')
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($g in $shown) {
            $rows.Add(@{ Class = $(if ($g.Severity -eq 'High') { 'ok2xx' } elseif ($g.Severity -eq 'Medium') { 'hit' } else { '' })
                         Cells = @((ConvertTo-HtmlText $g.Severity), (ConvertTo-HtmlText $g.Check), (ConvertTo-HtmlText $g.Subject 300), $g.Targets.Count, (Get-ServerListHtml $g.Targets),
                                   $g.Count, (ConvertTo-HtmlText $g.First), (ConvertTo-HtmlText $g.Last), (ConvertTo-HtmlText $g.Detail 400)) })
        }
        [void]$sb.Append((New-XTable -Id 'huntx' -Title 'Hunt findings across all computers' `
            -Headers 'Severity', 'Check', 'Subject', 'Servers', 'Which servers', 'Times seen', 'First seen (UTC)', 'Last seen (UTC)', 'Example detail' -Rows $rows.ToArray()))
    }
    return $sb.ToString()
}

# ---------- The whole page: two tabs. Patch status, and Scanning (log scan + temp files + hunt) ----------
function New-CombinedReportHtml {
    param([string]$Title, [System.Collections.Specialized.OrderedDictionary]$Info, [object[]]$Overview,
          [string]$PatchHtml, [string]$PatchTabText, [string]$PatchTabClass,
          [string]$ScanTabText, [string]$ScanTabClass, [object[]]$Sections, [string]$MachinesHtml, [int]$MachineCount,
          [switch]$Live, [string]$Token, [switch]$AllowPatch)

    $css = @'
<style>
body{font-family:"Segoe UI",Arial,sans-serif;margin:24px;color:#222;background:#f4f6f8}
h1{font-size:24px;margin:0 0 4px 0} h2{font-size:17px;margin:0 0 12px 0}
.sub{color:#555;margin-bottom:16px}
.card{background:#fff;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.18);padding:16px 18px;margin-bottom:16px}
table.info td,table.overview td{padding:3px 16px 3px 0;font-size:14px;vertical-align:top}
table.overview a{color:#1565c0;cursor:pointer;text-decoration:underline}
.tabs{margin:8px 0 0 0;border-bottom:3px solid #263238}
.tab{display:inline-block;background:#e4e7eb;border:1px solid #c5ccd3;border-bottom:none;padding:10px 18px;margin-right:4px;font-size:15px;font-weight:600;cursor:pointer;border-radius:6px 6px 0 0;color:#263238;font-family:inherit}
.tab.active{background:#263238;color:#fff;border-color:#263238}
.tabcount{display:inline-block;margin-left:8px;padding:1px 9px;border-radius:10px;font-size:12px}
.tabpane{padding-top:16px}
.filternote{display:none;background:#fff8e1;border-left:4px solid #f9a825;padding:8px 12px;margin:8px 0;font-size:13px;color:#4e3b00;clear:both}
.filternote a{color:#1565c0;cursor:pointer;margin-left:6px}
.tiles{overflow:hidden}
.tile{float:left;min-width:140px;margin:0 10px 10px 0;padding:10px 14px;border-radius:6px;color:#fff}
.tile .n{font-size:28px;font-weight:bold} .tile .l{font-size:12px;letter-spacing:.5px}
.banner{padding:16px 18px;border-radius:6px;color:#fff;font-size:22px;font-weight:bold;margin-bottom:8px}
.advice{font-size:14px;margin-top:6px}
.bg-bad{background:#c62828}.bg-warn{background:#ef6c00}.bg-review{background:#f9a825;color:#222}.bg-good{background:#2e7d32}.bg-neutral{background:#607d8b}
table.data{border-collapse:collapse;width:100%;font-size:13px}
table.data th{background:#263238;color:#fff;text-align:left;padding:7px 8px;vertical-align:bottom}
table.data td{border-bottom:1px solid #ddd;padding:7px 8px;vertical-align:top}
table.data tbody tr:nth-child(even) td{background:#fafafa}
table.kv th{background:#eceff1;color:#222;width:230px;font-weight:600;border-bottom:1px solid #ddd}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;font-weight:bold;font-size:12px}
.b-bad{background:#ffcdd2;color:#b71c1c}.b-warn{background:#ffe0b2;color:#bf360c}.b-review{background:#fff59d;color:#5d4037}.b-good{background:#c8e6c9;color:#1b5e20}.b-neutral{background:#eceff1;color:#37474f}
.small{display:block;font-size:11px;color:#555;margin-top:3px}
table.legend td{padding:4px 12px 4px 0;font-size:13px;vertical-align:top}
input.filter{padding:6px 8px;width:320px;margin-bottom:10px;font-size:13px}
.tblbar{margin:6px 0 4px 0}.tblbar input.filter{margin-bottom:0}
.tblcount{margin-left:12px;font-size:12px;color:#666}
th.sortable{cursor:pointer;white-space:nowrap}
th.sortable:hover{background:#37474f !important}
th[data-dir=asc]:after{content:" \25B2";font-size:10px}
th[data-dir=desc]:after{content:" \25BC";font-size:10px}
tr.fltrow th{background:#37474f !important;padding:3px 4px !important;font-weight:normal}
tr.fltrow input{width:100%;min-width:50px;box-sizing:border-box;font-size:11px;padding:3px 4px;border:1px solid #90a4ae;border-radius:3px}
summary{cursor:pointer;margin-bottom:10px}
.foot{font-size:12px;color:#666}
.actbtn{padding:3px 9px;font-size:12px;cursor:pointer;margin:1px 2px 1px 0}
.actbtn.patch{background:#c62828;color:#fff;border:1px solid #8e0000}
.actbtn.reboot{background:#6a1b9a;color:#fff;border:1px solid #4a148c}
.actbtn:disabled,.stopbtn:disabled{opacity:.5;cursor:default}
.actbar{display:none;position:fixed;left:0;right:0;bottom:0;padding:12px 18px;color:#fff;font-size:14px;z-index:99}
.actbar.busy{background:#1565c0}.actbar.ok{background:#2e7d32}.actbar.err{background:#c62828}
.srvbar{float:right;font-size:12px;color:#555}
.bulkbar{margin:0 0 8px 0;padding:8px 10px;background:#eceff1;border-radius:6px;font-size:13px}
.bulkbar .small{display:inline;margin-left:10px}
input.selbox,#selall{width:16px;height:16px;cursor:pointer}
/* ---- All-computers sections and the per-computer sections ---- */
.xsec>summary,details.card>summary{cursor:pointer;margin:0;list-style:none}
.xsec>summary h2,details.card>summary h2{display:inline;margin:0}
.xsec[open]>summary,details.card[open]>summary{margin-bottom:10px}
.xsec h3,.subsec h3{font-size:15px;margin:22px 0 6px 0;border-bottom:2px solid #d9e2ec;padding-bottom:4px}
.xsec table.xs,.xsec table.meta,details.card table.xs{border-collapse:collapse;width:100%;background:#fff;font-size:12px;margin-bottom:8px}
.xsec th,details.card table.xs th{background:#263238;color:#fff;text-align:left;padding:6px 8px}
.xsec td,details.card table.xs td{border-bottom:1px solid #e4e7eb;padding:5px 8px;vertical-align:top;word-break:break-word}
.xsec table.meta{width:auto;background:none;font-size:13px;color:#52606d}
.xsec table.meta td{border:none;background:none;padding:2px 14px 2px 0;word-break:normal}
.xsec tr.hit td,.mbody tr.hit td{background:#fff5f5}
.xsec tr.ok2xx td,.mbody tr.ok2xx td{background:#fde8e8;font-weight:600}
.xsec tr.err td{background:#fffbea}
details.svl{display:inline}
details.svl summary{display:inline;cursor:pointer;color:#1565c0;margin:0}
.xsec td a,.mbody a{color:#1565c0}
.toolbar{position:sticky;top:0;z-index:50;background:#f4f6f8;padding:8px 0;margin:0 0 8px 0}
.toolbar .box{background:#fff;border-radius:6px;box-shadow:0 1px 3px rgba(0,0,0,.18);padding:10px 14px}
.toolbar input#gsearch{width:min(560px,70%);padding:8px 10px;font-size:14px;border:1px solid #90a4ae;border-radius:4px}
.toolbar button{padding:7px 12px;font-size:13px;cursor:pointer;margin-left:6px}
#gcount{margin-left:12px;font-size:13px;color:#37474f}
.searchnote{display:none;background:#fff8e1;border-left:4px solid #f9a825;padding:8px 12px;margin:8px 0;font-size:13px;color:#4e3b00;clear:both}
.mach{border:1px solid #cfd8dc;border-radius:6px;margin:0 0 6px 0;background:#fff}
.mach.open{border-color:#263238;box-shadow:0 1px 4px rgba(0,0,0,.2)}
.mhead{padding:8px 12px;cursor:pointer;display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px}
.mhead:hover{background:#f0f4f7}
.mach.open>.mhead{background:#eceff1;border-bottom:1px solid #cfd8dc}
.caret{display:inline-block;width:14px;color:#546e7a;transition:transform .12s}
.mach.open .caret{transform:rotate(90deg)}
.mname{font-size:15px;min-width:110px}
.msub{font-size:12px;color:#607d8b}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin-left:auto}
.chip{display:inline-block;padding:2px 9px;border-radius:10px;font-weight:600;font-size:12px}
.mact{white-space:nowrap}
.mbody{padding:4px 16px 14px 16px}
.msec{margin:12px 0}
.msec h3{font-size:14px;margin:0 0 6px 0;border-bottom:1px solid #d9e2ec;padding-bottom:3px}
.mbody table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:6px}
.mbody th{background:#263238;color:#fff;text-align:left;padding:5px 8px}
.mbody td{border-bottom:1px solid #e4e7eb;padding:4px 8px;vertical-align:top;word-break:break-all}
.mbody table.kv th{background:#eceff1;color:#222;width:260px}
.sh{display:none}
.fab{position:fixed;right:16px;bottom:64px;z-index:90;display:flex;flex-direction:column;gap:6px}
.fab button{padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer;border:none;border-radius:20px;background:#263238;color:#fff;box-shadow:0 2px 6px rgba(0,0,0,.35)}
.fab button:hover{background:#37474f}
.subsec{margin-top:12px}
.verdict{padding:12px 16px;border-radius:6px;font-weight:600;margin:12px 0}
.verdict.bad{background:#fde8e8;color:#9b1c1c;border-left:6px solid #e02424}
.verdict.warn{background:#fdf6b2;color:#723b13;border-left:6px solid #c27803}
.verdict.good{background:#def7ec;color:#03543f;border-left:6px solid #0e9f6e}
.verdict.neutral{background:#eceff1;color:#37474f;border-left:6px solid #607d8b}
.kpis{overflow:hidden;margin:12px 0}
.kpi{float:left;background:#fff;border:1px solid #d9e2ec;border-radius:6px;padding:10px 16px;min-width:130px;margin:0 12px 12px 0}
.kpi .v{font-size:24px;font-weight:700}.kpi .l{font-size:12px;color:#52606d}
.tile .of{font-size:11px;opacity:.9;min-height:13px}
.note{font-size:12px;color:#52606d}
.warnnote{font-size:13px;background:#fff8e1;border-left:4px solid #f9a825;padding:8px 12px;margin:8px 0;color:#4e3b00}
code{background:#eef2f6;padding:1px 4px;border-radius:3px}
@media print{body{background:#fff;margin:0}.card{box-shadow:none;border:1px solid #ccc}input.filter,.tblbar,.tblcount,tr.fltrow,.toolbar,.fab,.tabs,.actbtn,.actbar,.srvbar,.bulkbar,.selbox,#selall{display:none}.tabpane{display:block !important;page-break-before:always}.mbody{display:block !important}}
</style>
'@
    $js = @'
<script>
function initTable(t){
if(t._hdr)return;
if(/(^|\s)(kv|legend|meta|info|overview)(\s|$)/.test(t.className))return;
if(!t.tHead||!t.tBodies.length||t.tBodies[0].rows.length<2||t.tBodies[0].querySelector('td[colspan]'))return;
var hr=t.tHead.rows[t.tHead.rows.length-1],n=hr.cells.length;
var bar=document.createElement('div');bar.className='tblbar';
var s=document.createElement('input');s.type='text';s.className='filter tblsearch';s.placeholder='Search all columns (-word excludes)...';s.title='Every word must match. Put - in front of a word to exclude rows containing it (-php-cgi). Use "quotes" for a phrase.';
var cnt=document.createElement('span');cnt.className='tblcount';
bar.appendChild(s);bar.appendChild(cnt);t.parentNode.insertBefore(bar,t);
var fr=document.createElement('tr');fr.className='fltrow';t._inputs=[];
for(var c=0;c<n;c++){
if(/(^|\s)nosort(\s|$)/.test(hr.cells[c].className)){fr.appendChild(document.createElement('th'));t._inputs.push({value:''});continue;}
var th=document.createElement('th'),inp=document.createElement('input');
inp.type='text';inp.placeholder='Filter';inp.title='Rows whose cell contains all these words. -word excludes rows whose cell contains it. "quotes" for a phrase.';inp.onkeyup=inp.oninput=(function(tb){return function(){applyFilters(tb);};})(t);
th.appendChild(inp);fr.appendChild(th);t._inputs.push(inp);
hr.cells[c].className=(hr.cells[c].className+' sortable').replace(/^\s+/,'');
hr.cells[c].title='Click to sort';
hr.cells[c].onclick=(function(tb,col){return function(){sortTable(tb,col,this);};})(t,c);
}
t.tHead.appendChild(fr);
s.onkeyup=s.oninput=(function(tb){return function(){applyFilters(tb);};})(t);
t._search=s;t._count=cnt;t._hdr=hr;applyFilters(t);
}
function initTables(root){var tbls=root.querySelectorAll('table');for(var i=0;i<tbls.length;i++)initTable(tbls[i]);}
function incOk(text,ts){for(var i=0;i<ts.length;i++){if(!ts[i].x&&text.indexOf(ts[i].t)<0)return false;}return true;}
function excHit(text,ts){for(var i=0;i<ts.length;i++){if(ts[i].x&&text.indexOf(ts[i].t)>=0)return true;}return false;}
function hasAll(text,ts){return incOk(text,ts)&&!excHit(text,ts);}
function terms(s){var out=[],re=/(-?)"([^"]*)"|(-?)(\S+)/g,m,t;s=s.toLowerCase();while((m=re.exec(s))){t=(m[2]!==undefined)?m[2]:m[4];if(t==='')continue;out.push({t:t,x:!!(m[1]||m[3])});}return out;}
function showTab(n){var t=['patch','scan'];for(var i=0;i<t.length;i++){var el=document.getElementById('tab-'+t[i]);if(!el)continue;el.style.display=(t[i]==n)?'block':'none';document.getElementById('btn-'+t[i]).className='tab'+((t[i]==n)?' active':'');}var fb=document.getElementById('fabscan');if(fb)fb.style.display=(n=='scan')?'flex':'none';try{history.replaceState(null,'','#'+n);}catch(e){}return false;}
function headText(c){return c.innerHTML.replace(/<br\s*\/?>/gi,' ').replace(/<[^>]+>/g,'').replace(/\s+/g,' ').replace(/^ | $/g,'');}
function colIndex(t,name){var c=t._hdr.cells;for(var i=0;i<c.length;i++){if(headText(c[i])===name)return i;}return -1;}
function activeFilters(t){
var out=[],q=t._search.value,i;
if(q)out.push('search "'+q+'"');
for(i=0;i<t._inputs.length;i++){if(t._inputs[i].value)out.push(headText(t._hdr.cells[i])+' contains "'+t._inputs[i].value+'"');}
return out;
}
function filterLabel(ids){
var parts=[];
for(var i=0;i<ids.length;i++){
var t=document.getElementById(ids[i]);
if(!t||!t._search)continue;
var f=activeFilters(t);
if(f.length)parts.push((t.getAttribute('data-title')||ids[i])+' ['+f.join('; ')+'] showing '+visRows(t).length+' of '+t.tBodies[0].rows.length+' rows');
}
return parts.join(' | ');
}
function clearFilters(ids){
for(var i=0;i<ids.length;i++){
var t=document.getElementById(ids[i]);
if(!t||!t._search)continue;
t._search.value='';
for(var c=0;c<t._inputs.length;c++)t._inputs[c].value='';
applyFilters(t);
}
return false;
}
function setNote(id,label,ids,extra){
var n=document.getElementById(id);
if(!n)return;
if(!label){n.style.display='none';n.innerHTML='';return;}
n.style.display='block';
n.innerHTML='';
var b=document.createElement('b');b.appendChild(document.createTextNode('These totals are based on the filter: '));
n.appendChild(b);
n.appendChild(document.createTextNode(label+(extra?' '+extra:'')+' '));
var a=document.createElement('a');a.href='#';a.appendChild(document.createTextNode('Clear filters'));
a.onclick=function(){return clearFilters(ids);};
n.appendChild(a);
}
function updateTotals(){
var ids,label,i,tiles=document.querySelectorAll('.tile[data-status]');
if(!tiles.length)return;
ids=['hosts','noiis','unreach'];label=filterLabel(ids);
var hosts=document.getElementById('hosts'),counts={};
if(hosts&&hosts._hdr){var oc=colIndex(hosts,'Overall'),vr=visRows(hosts);for(i=0;i<vr.length;i++){var s=cellText(vr[i].cells[oc]).replace(/^\s+|\s+$/g,'');counts[s]=(counts[s]||0)+1;}}
for(i=0;i<tiles.length;i++){
var tile=tiles[i],src=document.getElementById(tile.getAttribute('data-src')),total=parseInt(tile.getAttribute('data-total'),10),val=total,live=src&&src._hdr;
if(live&&label){val=(tile.getAttribute('data-src')==='hosts')?(counts[tile.getAttribute('data-status')]||0):visRows(src).length;}
tile.querySelector('.n').textContent=val;
tile.querySelector('.of').textContent=(live&&label)?'of '+total:'';
}
setNote('patchnote',label,ids,'');
}
function cellText(c){return c?(c.textContent||c.innerText||''):'';}
function applyFilters(t){
var ts=terms(t._search.value),vals=[],rows=t.tBodies[0].rows,shown=0,c,r;
for(c=0;c<t._inputs.length;c++)vals.push(terms(t._inputs[c].value));
for(r=0;r<rows.length;r++){
var row=rows[r],ok=true;
if(ts.length&&!hasAll(cellText(row).toLowerCase(),ts))ok=false;
if(ok){for(c=0;c<vals.length;c++){if(vals[c].length&&!hasAll(cellText(row.cells[c]).toLowerCase(),vals[c])){ok=false;break;}}}
row.style.display=ok?'':'none';if(ok)shown++;
}
t._count.textContent='Showing '+shown+' of '+rows.length;
updateTotals();
if(typeof updateSel==='function')updateSel();
}
function visRows(t){var r=[],rows=t.tBodies[0].rows;for(var i=0;i<rows.length;i++){if(rows[i].style.display!=='none')r.push(rows[i]);}return r;}
function upTo(el,cls){while(el){if(el.className&&(' '+el.className+' ').indexOf(' '+cls+' ')>=0)return el;el=el.parentNode;}return null;}
function setOpen(m,on){
var b=m.querySelector('.mbody');
m.className=m.className.replace(/\s*\bopen\b/g,'')+(on?' open':'');
b.style.display=on?'block':'none';
if(on&&!m._init){m._init=1;initTables(b);}
}
function toggleM(m){setOpen(m,m.className.indexOf(' open')<0);}
function headClick(e,h){var t=e.target||e.srcElement;while(t&&t!==h){if(/^(BUTTON|INPUT|A|LABEL|SELECT|TEXTAREA)$/.test(t.tagName))return;t=t.parentNode;}toggleM(h.parentNode);}
function machines(){return document.querySelectorAll('.mach');}
function expandAll(){var m=machines(),i,d=document.querySelectorAll('#tab-scan details.xsec');for(i=0;i<d.length;i++)d[i].open=true;for(i=0;i<m.length;i++){if(m[i].style.display!=='none')setOpen(m[i],true);}return false;}
function collapseAll(){var m=machines(),i,d=document.querySelectorAll('#tab-scan details.xsec');for(i=0;i<m.length;i++)setOpen(m[i],false);for(i=0;i<d.length;i++)d[i].open=false;return false;}
function jumpTo(id){var e=document.getElementById(id);if(!e)return true;var p=upTo(e,'tabpane');if(p)showTab(p.id.replace('tab-',''));if(e.tagName==='DETAILS')e.open=true;e.scrollIntoView();return false;}
function gotoM(id){
var e=document.getElementById(id);if(!e)return true;
showTab('scan');
if(e.style.display==='none'){clearSearch();}
setOpen(e,true);e.scrollIntoView();return false;
}
var gTimer=null;
function gsearchSoon(){if(gTimer)clearTimeout(gTimer);gTimer=setTimeout(gsearch,200);}
function clearSearch(){var s=document.getElementById('gsearch');if(s)s.value='';gsearch();return false;}
function rowText(r){if(r._t===undefined)r._t=(r.textContent||r.innerText||'').toLowerCase();return r._t;}
function gsearch(){
var s=document.getElementById('gsearch');if(!s)return;
if(gTimer){clearTimeout(gTimer);gTimer=null;}
var q=s.value,ts=terms(q),hasT=ts.length>0,i,j,k,xt=document.querySelectorAll('table.xs'),ms=machines(),found=0,opened=0;
for(i=0;i<xt.length;i++){if(xt[i]._search){xt[i]._search.value=q;applyFilters(xt[i]);}}
for(i=0;i<ms.length;i++){
var m=ms[i],head=m.querySelector('.mhead').textContent.toLowerCase();
if(hasT&&excHit(head,ts)){m.style.display='none';continue;}
var headInc=!hasT||incOk(head,ts),secs=m.querySelectorAll('.msec'),any=!hasT,total=0;
for(j=0;j<secs.length;j++){
var rows=secs[j].querySelectorAll('tbody tr'),hits=0;
total+=rows.length;
for(k=0;k<rows.length;k++){
var rt=hasT?rowText(rows[k]):'',ok=!hasT||((headInc||incOk(rt,ts))&&!excHit(rt,ts));
rows[k].className=rows[k].className.replace(/\s*\bsh\b/g,'')+(ok?'':' sh');
if(ok)hits++;
}
secs[j].style.display=(!hasT||hits>0||(rows.length===0&&headInc))?'':'none';
if(hits>0)any=true;
}
if(hasT&&total===0&&headInc)any=true;
m.style.display=any?'':'none';
if(any)found++;
if(hasT&&any&&found<=25){setOpen(m,true);opened++;}
}
var cnt=document.getElementById('gcount'),note=document.getElementById('searchnote');
if(cnt)cnt.textContent=hasT?(found+' of '+ms.length+' computers match'):'';
if(note){
if(hasT){note.style.display='block';note.innerHTML='';
var b=document.createElement('b');b.appendChild(document.createTextNode('Showing results for the search: '));note.appendChild(b);
note.appendChild(document.createTextNode('"'+q+'". The all-computers tables and the computer sections below show only matching rows. '+(found>25?'Only the first 25 matching computers were opened; use Expand all to open the rest.':'')));
}else{note.style.display='none';note.innerHTML='';}
}
}
function sortTable(t,col,th){
var asc=th.getAttribute('data-dir')!=='asc',cells=t._hdr.cells,rows=t.tBodies[0].rows,arr=[],i,num=/^-?\d+(\.\d+)?$/;
for(i=0;i<cells.length;i++)cells[i].removeAttribute('data-dir');
th.setAttribute('data-dir',asc?'asc':'desc');
for(i=0;i<rows.length;i++)arr.push({r:rows[i],i:i,k:cellText(rows[i].cells[col]).replace(/^\s+|\s+$/g,'').toLowerCase()});
arr.sort(function(a,b){
var x=a.k,y=b.k,d;
if(num.test(x)&&num.test(y))d=parseFloat(x)-parseFloat(y);else d=x<y?-1:(x>y?1:0);
if(d===0)return a.i-b.i;
return asc?d:-d;
});
for(i=0;i<arr.length;i++)t.tBodies[0].appendChild(arr[i].r);
}
window.onload=function(){
var t=document.querySelectorAll('.tabpane table'),i;
for(i=0;i<t.length;i++){if(!upTo(t[i],'mach'))initTable(t[i]);}
var op=document.querySelectorAll('.mach.open');for(i=0;i<op.length;i++){op[i]._init=1;initTables(op[i].querySelector('.mbody'));}
var hh=location.hash.replace('#','');if(hh==='scan')showTab('scan');else showTab('patch');
};
</script>
'@
    $liveJs = @'
<script>
var TOKEN='__TOKEN__';
function bar(msg,cls){var b=document.getElementById('actbar');b.style.display='block';b.className='actbar '+(cls||'');b.textContent=msg;}
function setBusy(on){var b=document.querySelectorAll('.actbtn,.stopbtn,.selbox,#selall');for(var i=0;i<b.length;i++)b[i].disabled=on;}
function api(path,body){return fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Token':TOKEN},body:JSON.stringify(body||{})}).then(function(r){return r.json();});}
var wasActive=false,pollTimer=null;
function esc(s){var d=document.createElement('div');d.appendChild(document.createTextNode(s==null?'':String(s)));return d.innerHTML;}
function badgeClass(o){return {queued:'neutral',running:'review',success:'good',refreshed:'good',restart:'warn',warning:'warn',failed:'bad'}[o]||'neutral';}
function badgeText(o){return {queued:'Waiting',running:'Working',success:'Succeeded',refreshed:'Refreshed',restart:'Succeeded - restart needed',warning:'Check needed',failed:'Failed'}[o]||o;}
function loadActivity(){
if(pollTimer){clearTimeout(pollTimer);pollTimer=null;}
api('/api/activity',{}).then(function(j){
var card=document.getElementById('activity'),items=j.items||[];
if(card){
if(!items.length){card.style.display='none';}
else{
card.style.display='block';
var h='<table class="data"><thead><tr><th>Computer</th><th>Action</th><th>Result</th><th>Details</th><th>Time</th></tr></thead><tbody>';
for(var i=0;i<items.length;i++){var it=items[i];
h+='<tr><td><b>'+esc(it.computer)+'</b></td><td>'+esc(it.action)+'</td><td><span class="badge b-'+badgeClass(it.outcome)+'">'+esc(badgeText(it.outcome))+'</span></td><td>'+esc(it.message)+'</td><td>'+esc(it.elapsed)+'</td></tr>';}
document.getElementById('actbody').innerHTML=h+'</tbody></table>';
document.getElementById('acttitle').textContent='Activity: '+j.active+' running or waiting, '+j.succeeded+' succeeded, '+j.failed+' failed or need checking';
}
}
if(j.active>0){wasActive=true;bar('Working on '+j.active+' action(s). Progress is in the Activity list at the top of the page.','busy');pollTimer=setTimeout(loadActivity,2000);}
else if(wasActive){wasActive=false;bar('All actions finished'+(j.failed?' ('+j.failed+' failed or need checking, see Activity)':'')+'. Updating the status...',j.failed?'err':'ok');setTimeout(function(){location.reload();},2000);}
}).catch(function(e){bar('Lost contact with the script ('+e+'). It may have been stopped.','err');});
}
function clearActivity(){api('/api/clearactivity',{}).then(loadActivity);return false;}
var prevLoad=window.onload;window.onload=function(){if(prevLoad)prevLoad();loadActivity();};
function act(btn){
var kind=btn.getAttribute('data-act'),name=btn.getAttribute('data-c');
if(kind==='patch'&&!confirm('Install on '+name+':\n\n'+btn.getAttribute('data-kbs')+'\n\nThe updates are downloaded and installed on that computer (see the notes at the bottom of the page for how). The computer is NOT restarted automatically. Continue?'))return;
if(kind==='reboot'&&!confirm('Restart '+name+'?\n\nThe computer is restarted after a 30 second warning. Websites and services on it are unavailable until it is back, and anyone signed in is disconnected. The page waits for it to come back and checks its status again.\n\nContinue?'))return;
bar((kind==='patch'?'Installing on ':(kind==='reboot'?'Restarting ':'Refreshing '))+name+': starting...','busy');
api('/api/'+kind,{computer:name}).then(function(j){
if(j.error){bar(j.error,'err');return;}
wasActive=true;loadActivity();
}).catch(function(e){bar('Request failed: '+e,'err');});
}
function stopServer(){if(!confirm('Stop the script\'s local web page? Refresh, Install updates and Restart will stop working.'))return;api('/api/quit',{}).then(function(){bar('The script has stopped. You can close this page.','ok');setBusy(true);}).catch(function(){});}
function shownBoxes(){
var b=document.querySelectorAll('.selbox'),o=[];
for(var i=0;i<b.length;i++){var row=b[i].parentNode.parentNode;if(row.style.display!=='none')o.push(b[i]);}
return o;
}
function checkedShown(){var s=shownBoxes(),o=[];for(var i=0;i<s.length;i++){if(s[i].checked)o.push(s[i]);}return o;}
function updateSel(){
var c=document.getElementById('selcount');if(!c)return;
var all=document.querySelectorAll('.selbox'),shown=shownBoxes(),n=checkedShown().length,hidden=0,i;
for(i=0;i<all.length;i++){if(all[i].checked)hidden++;}
hidden-=n;
c.textContent=n+' selected'+(hidden>0?' ('+hidden+' ticked but hidden by a filter, not included)':'');
var sa=document.getElementById('selall');if(sa)sa.checked=(shown.length>0&&n===shown.length);
}
function selectAllShown(on){var s=shownBoxes();for(var i=0;i<s.length;i++)s[i].checked=on;updateSel();}
function selectNeeding(){var s=shownBoxes();for(var i=0;i<s.length;i++)s[i].checked=!!s[i].getAttribute('data-kbs');updateSel();}
function selectNeedingRestart(){var s=shownBoxes();for(var i=0;i<s.length;i++)s[i].checked=!!s[i].getAttribute('data-reboot');updateSel();}
function bulk(kind){
var sel=checkedShown(),names=[],lines=[],i;
for(i=0;i<sel.length;i++){
var nm=sel[i].getAttribute('data-c'),kb=sel[i].getAttribute('data-kbs');
if(kind==='patch'&&!kb)continue;
if(kind==='reboot'&&!sel[i].getAttribute('data-reboot'))continue;
names.push(nm);lines.push(nm+(kind==='patch'&&kb?': '+kb:''));
}
if(!names.length){bar(kind==='patch'?'None of the selected computers has updates to install.':(kind==='reboot'?'None of the selected computers needs a restart.':'Select at least one computer first.'),'err');return;}
var label=(kind==='patch'?'Installing on ':(kind==='reboot'?'Restarting ':'Refreshing '))+names.length+' computer(s)';
if(kind==='patch'&&!confirm('Install updates on '+names.length+' computer(s):\n\n'+lines.slice(0,25).join('\n')+(lines.length>25?'\n... and '+(lines.length-25)+' more':'')+'\n\nThe updates are downloaded and installed on each computer (see the notes at the bottom of the page for how). The computers are NOT restarted automatically. Continue?'))return;
if(kind==='reboot'&&!confirm('Restart '+names.length+' computer(s):\n\n'+lines.slice(0,25).join('\n')+(lines.length>25?'\n... and '+(lines.length-25)+' more':'')+'\n\nEach computer is restarted after a 30 second warning. Websites and services on them are unavailable until they are back, and anyone signed in is disconnected. The page waits for each one to come back and checks its status again.\n\nContinue?'))return;
bar(label+': starting...','busy');
api('/api/bulk',{action:kind,computers:names}).then(function(j){
if(j.error){bar(j.error,'err');return;}
if(j.skipped&&j.skipped.length)bar(label+': started '+j.started+', skipped '+j.skipped.length+' ('+j.skipped[0].computer+': '+j.skipped[0].reason+')','busy');
wasActive=true;loadActivity();
}).catch(function(e){bar('Request failed: '+e,'err');});
}
</script>
'@
    if ($Live) { $js += "`r`n" + $liveJs.Replace('__TOKEN__', $Token) }

    $h = New-Object System.Collections.Generic.List[string]
    $h.Add('<!DOCTYPE html>')
    $h.Add('<!-- saved from url=(0014)about:internet -->')
    $h.Add('<html lang="en"><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">')
    $h.Add('<title>' + (ConvertTo-HtmlText $Title) + '</title>')
    $h.Add($css)
    $h.Add($js)
    $h.Add('</head><body>')
    if ($Live) { $h.Add('<div class="srvbar">Live mode: this page talks to the script on this computer. <button type="button" class="stopbtn" onclick="stopServer()">Stop server</button></div>') }
    $h.Add('<h1>' + (ConvertTo-HtmlText $Title) + '</h1>')
    $h.Add('<div class="sub">Patch status for NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) &middot; Scanning: IIS log scan, temp files and hunt checks</div>')

    # Run information + one-line result for each check
    $h.Add('<div class="card"><table class="info">')
    foreach ($k in $Info.Keys) { $h.Add('<tr><td><b>' + (ConvertTo-HtmlText $k) + '</b></td><td>' + (ConvertTo-HtmlText $Info[$k]) + '</td></tr>') }
    $h.Add('</table><hr style="border:none;border-top:1px solid #ddd;margin:12px 0">')
    $h.Add('<table class="overview">')
    foreach ($o in $Overview) {
        $h.Add('<tr><td><b>' + (ConvertTo-HtmlText $o.Name) + '</b></td><td><span class="badge b-' + $o.Class + '">' + (ConvertTo-HtmlText $o.Text) + '</span> ' + (ConvertTo-HtmlText $o.Summary) +
               ' <a href="#' + $o.Target + '" onclick="return jumpTo(''' + $o.Target + ''')">View</a></td></tr>')
    }
    $h.Add('</table></div>')

    if ($Live) {
        $h.Add('<div id="activity" class="card" style="display:none"><h2 id="acttitle">Activity</h2><div id="actbody"></div>' +
               '<p class="foot">Updated live while actions run. The page reloads by itself when everything has finished, so the status below is current. <a href="#" onclick="return clearActivity()">Clear finished</a></p></div>')
    }

    # Tabs
    $h.Add('<div class="tabs">')
    $h.Add('<button type="button" id="btn-patch" class="tab active" onclick="showTab(''patch'')">Patch status<span class="tabcount b-' + $PatchTabClass + '">' + (ConvertTo-HtmlText $PatchTabText) + '</span></button>')
    $h.Add('<button type="button" id="btn-scan" class="tab" onclick="showTab(''scan'')">Scanning<span class="tabcount b-' + $ScanTabClass + '">' + (ConvertTo-HtmlText $ScanTabText) + '</span></button>')
    $h.Add('</div>')

    $h.Add('<div id="tab-patch" class="tabpane">')
    $h.Add($PatchHtml)
    $h.Add('</div>')

    # Scanning tab: search, the all-computers summaries, then one collapsible section per computer
    $h.Add('<div id="tab-scan" class="tabpane" style="display:none">')
    $h.Add('<div class="toolbar"><div class="box"><input type="text" id="gsearch" oninput="gsearchSoon()" placeholder="Search all computers: words must all match; -word excludes (e.g.  php-cgi  -where.exe  -ISWEB1)" title="Separate words with spaces: every word must match. Put - in front of a word to hide rows (and computers) containing it, for example -php-cgi. Use quotes for a phrase, for example &quot;end sub&quot; or -&quot;Program Files&quot;.">' +
           '<button type="button" onclick="return clearSearch()">Clear</button><span id="gcount"></span>' +
           '<div class="searchnote" id="searchnote"></div></div></div>')
    foreach ($s in $Sections) {
        $h.Add('<details class="card xsec" id="' + $s.Id + '" open><summary><h2>' + (ConvertTo-HtmlText $s.Title) + ' <span class="badge b-' + $s.Class + '">' + (ConvertTo-HtmlText $s.Text) + '</span></h2></summary>' + $s.Html + '</details>')
    }
    if ($MachineCount -gt 0) {
        $h.Add('<div class="card" id="machines"><h2>Scan results by computer (' + $MachineCount + ')</h2>')
        $h.Add('<p class="foot">Worst first. Click a computer to open its log lines, temp files and findings. Use the search box above to find the same pattern across computers.</p>')
        $h.Add($MachinesHtml)
        $h.Add('</div>')
    }
    $h.Add('</div>')

    if ($Live) {
        $h.Add('<div class="card"><h2>About the Refresh and Install updates buttons</h2><p class="foot">' +
               '<b>Refresh</b> re-checks the patch status, the temp folder and the hunt findings of one computer and reloads this page. The log scan results are from the original scan. ' +
               $(if ($AllowPatch) { '<b>Install updates</b> installs the missing KBs (.NET first, then the Windows update) and then re-checks the status. ' +
                   $(if ($InstallMethod -eq 'WindowsUpdate') { 'It first asks Windows Update (or WSUS) on the computer for each KB; a KB that is not offered is downloaded from the Microsoft Update Catalog by this computer instead. ' }
                     else { 'This computer downloads each update from the Microsoft Update Catalog, matched to the target computer''s OS version and architecture (checked against the catalog digest and the Microsoft signature), copies it to the target, and installs it there; if that fails, Windows Update on the target is tried. The target needs no internet access. ' }) +
                   'Installs run through a one-time task that runs as SYSTEM and cleans up after itself. Computers are never restarted automatically: restart them yourself afterwards, or use the <b>Restart</b> button that appears for computers that need one (it restarts the computer after a 30 second warning, waits for it to come back, and checks its status again; it is never shown for the computer running this report). ' } else { 'Installing updates and restarting computers are turned off (-NoPatch). ' }) +
               'This page is only reachable from this computer and only while the script is running.</p></div>')
    }
    $h.Add('<p class="foot" style="text-align:center;margin:18px 0">IIS Security Check v' + $ScriptVersion + ' by Matt Moore &middot; MIT License</p>')
    $h.Add('<div class="fab"><button type="button" onclick="window.scrollTo(0,0);return false;" title="Back to the top of the page">&#9650; Top</button>' +
           '<div id="fabscan" style="display:none;flex-direction:column;gap:6px"><button type="button" onclick="return expandAll()" title="Open every computer and section on the Scanning tab">Expand all</button>' +
           '<button type="button" onclick="return collapseAll()" title="Close every computer and section on the Scanning tab">Collapse all</button></div></div>')
    if ($Live) { $h.Add('<div id="actbar" class="actbar"></div>') }
    $h.Add('</body></html>')
    return ($h -join "`r`n")
}

function Open-HtmlReport([string]$Path) {
    # 1. Microsoft Edge (preferred)
    $edgePaths = @()
    $appPath = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe' -ErrorAction SilentlyContinue).'(default)'
    if ($appPath) { $edgePaths += $appPath }
    $edgePaths += "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $edgePaths += "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
    $edge = $edgePaths | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if ($edge) {
        try { Start-Process -FilePath $edge -ArgumentList ('"' + $Path + '"') -ErrorAction Stop; return 'Microsoft Edge' } catch {}
    }
    # 2. Internet Explorer
    $ie = @("$env:ProgramFiles\Internet Explorer\iexplore.exe", "${env:ProgramFiles(x86)}\Internet Explorer\iexplore.exe") |
          Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($ie) {
        try { Start-Process -FilePath $ie -ArgumentList ('"' + $Path + '"') -ErrorAction Stop; return 'Internet Explorer' } catch {}
    }
    # 3. Whatever opens .html files (or links) on this computer
    try { Start-Process -FilePath $Path -ErrorAction Stop; return 'the default browser' } catch { return $null }
}

$localNames = @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1', '::1')
try { $localNames += [System.Net.Dns]::GetHostEntry([string]::Empty).HostName } catch {}
function Test-IsLocal([string]$Name) { ($Name -in $localNames) -or (($Name -split '\.')[0] -eq $env:COMPUTERNAME) }
#endregion

#region ---- Report model and page --------------------------------------------
function Get-PatchModel {
    param($State)
    $order  = @{ 'VULNERABLE'=0; 'RESTART REQUIRED'=1; 'REVIEW'=2; 'OK'=3; 'IIS NOT INSTALLED'=4 }
    $report = @($State.Raw.GetEnumerator() | ForEach-Object {
                    $stamp = if ($_.Value.CheckedAtText) { $_.Value.CheckedAtText } else { $State.CheckedAt }
                    $row = Get-VulnStatus $_.Value $stamp
                    $row | Add-Member -NotePropertyName Target -NotePropertyValue ([string]$_.Key) -Force
                    $row } |
                Sort-Object @{ e = { $order[$_.OverallStatus] } }, ComputerName)
    $unreachable = @($State.Unreach.Values)
    $iisHosts = @($report | Where-Object { $_.OverallStatus -ne 'IIS NOT INSTALLED' })
    $cnt = @{}
    foreach ($k in $order.Keys) { $cnt[$k] = @($report | Where-Object { $_.OverallStatus -eq $k }).Count }

    if     ($cnt['VULNERABLE'] -gt 0)       { $tabText = "$($cnt['VULNERABLE']) vulnerable";        $tabClass = 'bad' }
    elseif ($cnt['RESTART REQUIRED'] -gt 0) { $tabText = "$($cnt['RESTART REQUIRED']) need restart"; $tabClass = 'warn' }
    elseif ($cnt['REVIEW'] -gt 0)           { $tabText = "$($cnt['REVIEW']) to review";             $tabClass = 'review' }
    elseif ($iisHosts.Count -eq 0)          { $tabText = 'No IIS found';                             $tabClass = 'neutral' }
    else                                    { $tabText = 'All patched';                              $tabClass = 'good' }
    $summary = "$($iisHosts.Count) computer(s) with IIS: $($cnt['VULNERABLE']) vulnerable, $($cnt['RESTART REQUIRED']) restart required, $($cnt['REVIEW']) to review, $($cnt['OK']) OK."
    if ($unreachable.Count -gt 0) { $summary += " $($unreachable.Count) computer(s) could not be checked." }

    return @{ Report = $report; Unreachable = $unreachable; IisHosts = $iisHosts; Counts = $cnt
              TabText = $tabText; TabClass = $tabClass; Summary = $summary }
}

function Get-AllTempRecords($State) {
    $acc = New-Object System.Collections.Generic.List[object]
    foreach ($l in $State.TempRecords.Values) { foreach ($r in $l) { $acc.Add($r) } }
    return $acc.ToArray()
}

function New-ReportPage {
    param($State, [bool]$Live = $false, [string]$Token = '')
    $P = Get-PatchModel $State
    $info = [ordered]@{}
    foreach ($k in $State.Info.Keys) { $info[$k] = $State.Info[$k] }
    $info['Computers checked'] = $P.Report.Count
    if ($State.Mode -ne 'Local') { $info['Could not be checked'] = $P.Unreachable.Count }
    $allowPatch = $Live -and [bool]$State.AllowPatch
    $logOn      = (-not $State.LogSkipped) -and [bool]$State.L
    $tempOn     = [bool]$State.TempEnabled

    # The temp files and hunt results are rebuilt from the current per-computer data, so a Refresh updates them.
    $trecs = @(); $tm = $null; $hm = $null
    if ($tempOn) {
        $trecs = @(Get-AllTempRecords $State)
        $tm = Get-TempModel -Records $trecs -Unreachable @($State.Unreach.Values)
        $iisNames = @($State.Raw.Values | Where-Object { $_.IISInstalled } | ForEach-Object { $_.ComputerName })
        $hm = Get-HuntModel -Records $trecs -Computers $iisNames
    }
    $machines  = @(Get-MachineViews -State $State -P $P -TempRecords $trecs)
    $patchHtml = (New-PatchTabHtml -Report $P.Report -Unreachable $P.Unreachable -Mode $State.Mode -Live:$Live -AllowPatch:$allowPatch) + "`r`n" +
                 (New-PatchTailHtml -Report $P.Report -Unreachable $P.Unreachable -Mode $State.Mode -Live:$Live)

    $skipped = { param($t) '<div class="verdict neutral">' + $t + '</div>' }
    if ($logOn) {
        $logHtml = New-LogSummaryHtml -L $State.L -Days $State.Days -LogPath $State.LogPath -Pattern $State.Pattern -MaxHitsPerServer $State.MaxHits -RunStart $State.RunStart
    } else {
        $logHtml = & $skipped 'The log scan was skipped (-SkipLogScan). Run the script without -SkipLogScan to scan the IIS logs.'
    }
    if ($tempOn) {
        $tempHtml = New-TempSummaryHtml -Model $tm -Days $State.Days -HtmlDetailLimit $State.HtmlDetailLimit -CsvName $State.TempCsvName
        $huntHtml = New-HuntSummaryHtml -Model $hm -SinceText $State.SinceDate -HtmlDetailLimit $State.HtmlDetailLimit -CsvName $State.HuntCsvName
        $tempText = $tm.TabText; $tempClass = $tm.TabClass; $tempSummary = $tm.VerdictText
        $huntText = $hm.TabText; $huntClass = $hm.TabClass; $huntSummary = $hm.VerdictText
    } else {
        $tempHtml = & $skipped 'The temp files check was skipped (it is part of the log scan: -SkipLogScan).'
        $huntHtml = & $skipped 'The hunt checks were skipped (they are part of the log scan: -SkipLogScan).'
        $tempText = $State.TempTabText; $tempClass = $State.TempTabClass; $tempSummary = $State.TempSummary
        $huntText = $State.HuntTabText; $huntClass = $State.HuntTabClass; $huntSummary = $State.HuntSummary
    }

    $overview = @(
        @{ Name = 'Patch status'; Text = $P.TabText;        Class = $P.TabClass;        Summary = $P.Summary;        Target = 'tab-patch' }
        @{ Name = 'Log scan';     Text = $State.LogTabText; Class = $State.LogTabClass; Summary = $State.LogSummary; Target = 'sec-log' }
        @{ Name = 'Temp files';   Text = $tempText;         Class = $tempClass;         Summary = $tempSummary;      Target = 'sec-temp' }
        @{ Name = 'Hunt';         Text = $huntText;         Class = $huntClass;         Summary = $huntSummary;      Target = 'sec-hunt' }
    )
    $sections = @(
        @{ Id = 'sec-log';   Title = 'Log scan - all computers';   Text = $State.LogTabText; Class = $State.LogTabClass; Html = $logHtml }
        @{ Id = 'sec-temp';  Title = 'Temp files - all computers'; Text = $tempText;         Class = $tempClass;         Html = $tempHtml }
        @{ Id = 'sec-hunt';  Title = 'Hunt - all computers';       Text = $huntText;         Class = $huntClass;         Html = $huntHtml }
    )

    # Scanning tab badge: every scan that found something, worst colour wins
    $scanParts = @(@{ T = $State.LogTabText; C = $State.LogTabClass }, @{ T = $tempText; C = $tempClass }, @{ T = $huntText; C = $huntClass })
    $flag = @($scanParts | Where-Object { $_.C -in 'bad', 'warn' })
    if     ($flag.Count -gt 0)                                  { $scanText = (@($flag | ForEach-Object { $_.T }) -join ', '); $scanClass = if (@($flag | Where-Object { $_.C -eq 'bad' }).Count -gt 0) { 'bad' } else { 'warn' } }
    elseif (@($scanParts | Where-Object { $_.C -eq 'neutral' }).Count -eq 3) { $scanText = 'Skipped'; $scanClass = 'neutral' }
    else                                                        { $scanText = 'Nothing found'; $scanClass = 'good' }

    $mh = New-Object System.Text.StringBuilder
    foreach ($m in $machines) {
        [void]$mh.Append((New-MachineSectionHtml -M $m -LogOn $logOn -TempOn $tempOn -Days $State.Days `
                          -DetailLimit $State.HtmlDetailLimit -HitsCsvName $State.HitsCsvName -TempCsvName $State.TempCsvName -Open ($machines.Count -eq 1)))
    }
    return (New-CombinedReportHtml -Title $State.Title -Info $info -Overview $overview `
                -PatchHtml $patchHtml -PatchTabText $P.TabText -PatchTabClass $P.TabClass `
                -ScanTabText $scanText -ScanTabClass $scanClass -Sections $sections -MachinesHtml $mh.ToString() -MachineCount $machines.Count `
                -Live:$Live -Token $Token -AllowPatch:$allowPatch)
}
#endregion

#region ---- Live report web page (Refresh and Install updates) ---------------
# Runs on the remote computer (or locally). Finds the requested KBs through the Windows Update Agent
# (Windows Update or the computer's WSUS server) and installs them. The Windows Update Agent refuses
# download/install requests from a remote session, so the work is done by a one-time task running as
# SYSTEM. The computer is never restarted.
$PatchBlock = {
    param([string[]]$Requirements)
    $ErrorActionPreference = 'Stop'
    foreach ($q in $Requirements) {
        if ($q -notmatch '^KB\d{6,8}(\|KB\d{6,8})*$') { throw "Invalid update request: $q" }
    }

    $dir = Join-Path $env:ProgramData 'IIS_Security_Check'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    # Only SYSTEM and Administrators may touch this folder, because a SYSTEM task runs a script from it.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $who = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    (New-Object System.IO.DirectoryInfo($dir)).SetAccessControl($acl)

    $id         = [guid]::NewGuid().ToString('N')
    $scriptPath = Join-Path $dir "patch_$id.ps1"
    $resultPath = Join-Path $dir "patch_$id.json"
    $reqText    = ($Requirements | ForEach-Object { "'$_'" }) -join ','

    $inner = @'
$ErrorActionPreference = 'Stop'
$out = '__OUT__'
function Set-Stage($text) { try { Set-Content -LiteralPath ($out + '.stage') -Value $text -Encoding UTF8 } catch {} }
$res = [ordered]@{ Error = $null; RebootRequired = $false; Items = @() }
try {
    $reqs = @(__REQS__)
    Set-Stage 'searching for updates'
    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $offered  = $searcher.Search('IsInstalled=0 and IsHidden=0')
    foreach ($req in $reqs) {
        $alts = $req -split '\|'
        $match = $null; $matchKb = $null
        foreach ($u in $offered.Updates) {
            foreach ($k in $u.KBArticleIDs) {
                if ($alts -contains "KB$k") { $match = $u; $matchKb = "KB$k"; break }
            }
            if ($match) { break }
        }
        if (-not $match) {
            $res.Items += [ordered]@{ Request = $req; Kb = $null; Installed = $false; Reboot = $false; Retryable = $true
                Result = 'Not offered by this computer''s update source (Windows Update or WSUS).' }
            continue
        }
        try {
            if (-not $match.EulaAccepted) { $match.AcceptEula() }
            $coll = New-Object -ComObject Microsoft.Update.UpdateColl
            [void]$coll.Add($match)
            Set-Stage "$matchKb downloading"
            $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
            $d = $dl.Download()
            if ($d.ResultCode -ne 2 -and $d.ResultCode -ne 3) { throw ('Download failed (result code {0}).' -f $d.ResultCode) }
            Set-Stage "$matchKb installing"
            $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
            $ir = $inst.Install()
            $ok = ($ir.ResultCode -eq 2 -or $ir.ResultCode -eq 3)
            if ($ir.RebootRequired) { $res.RebootRequired = $true }
            $text = if ($ok) { 'Installed (Windows Update)' } else { 'Install failed (result code {0}, HRESULT 0x{1:X8}).' -f $ir.ResultCode, $ir.HResult }
            $res.Items += [ordered]@{ Request = $req; Kb = $matchKb; Installed = $ok; Reboot = [bool]$ir.RebootRequired; Result = $text }
        } catch {
            $res.Items += [ordered]@{ Request = $req; Kb = $matchKb; Installed = $false; Reboot = $false; Result = $_.Exception.Message }
        }
    }
} catch { $res.Error = $_.Exception.Message }
$tmp = $out + '.tmp'
($res | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $tmp -Encoding UTF8
Move-Item -LiteralPath $tmp -Destination $out -Force
'@
    $inner = $inner.Replace('__REQS__', $reqText).Replace('__OUT__', $resultPath)
    Set-Content -LiteralPath $scriptPath -Value $inner -Encoding UTF8

    $taskName  = "IIS_Security_Check_$id"
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '"')
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName
        $started  = Get-Date
        $deadline = $started.AddMinutes(120)
        $stagePath = $resultPath + '.stage'
        Write-Progress -Activity 'Installing updates' -Status 'starting the install task'
        while (-not (Test-Path -LiteralPath $resultPath)) {
            if ((Get-Date) -gt $deadline) { throw 'Timed out waiting for the install to finish.' }
            Start-Sleep -Seconds 5
            if (Test-Path -LiteralPath $stagePath) {
                $stage = (Get-Content -LiteralPath $stagePath -Raw -ErrorAction SilentlyContinue)
                if ($stage) { Write-Progress -Activity 'Installing updates' -Status $stage.Trim() }
            }
            if (((Get-Date) - $started).TotalSeconds -gt 60 -and -not (Test-Path -LiteralPath $resultPath)) {
                $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if ($t -and $t.State -eq 'Ready') { Start-Sleep -Seconds 3; if (-not (Test-Path -LiteralPath $resultPath)) { throw 'The install task ended without a result.' } }
            }
        }
        Start-Sleep -Milliseconds 500
        $res = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
        $archName = $(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE })
        $arch = switch ($archName) { 'AMD64' { 'x64' } 'ARM64' { 'ARM64' } default { 'x86' } }
        return [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Error = $res.Error; RebootRequired = [bool]$res.RebootRequired; Arch = $arch; Items = @($res.Items) }
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $scriptPath, $resultPath, ($resultPath + '.stage'), ($resultPath + '.tmp') -Force -ErrorAction SilentlyContinue
    }
}

# ---- Microsoft Update Catalog download (runs on THIS computer, in a local job) ----
# Functions kept in a script block so the same text can be loaded inside the job.
$CatalogFunctions = {
    function Get-CatalogRows {
        param([string]$Html)
        foreach ($m in [regex]::Matches($Html, "<a id='([0-9a-fA-F\-]{36})_link'[^>]*>\s*(.*?)\s*</a>", 'Singleline')) {
            [pscustomobject]@{ Id = $m.Groups[1].Value; Title = [System.Net.WebUtility]::HtmlDecode(($m.Groups[2].Value -replace '\s+', ' ').Trim()) }
        }
    }

    # Picks the catalog entry for this KB that matches the computer's architecture and OS.
    function Select-CatalogUpdate {
        param($Rows, [string]$Kb, [string]$Arch, [bool]$IsServer, [string]$OSVersion)
        $c = @($Rows | Where-Object { $_.Title -match [regex]::Escape("($Kb)") })
        if ($c.Count -eq 0) { throw "The Microsoft Update Catalog lists no update for $Kb." }
        $archPattern = switch ($Arch) { 'x64' { 'x64' } 'ARM64' { 'arm64' } default { 'x86' } }
        $c = @($c | Where-Object { $_.Title -match $archPattern })
        if ($c.Count -eq 0) { throw "The Microsoft Update Catalog has no $Arch package for $Kb." }
        $scored = @(foreach ($r in $c) {
            $s = 0
            if ($IsServer) { if ($r.Title -match 'server') { $s += 4 } else { $s -= 4 } }
            elseif ($r.Title -match 'server') { $s -= 4 }
            if ($OSVersion -and $OSVersion -ne 'N/A' -and $r.Title -match [regex]::Escape($OSVersion)) { $s += 2 }
            [pscustomobject]@{ Row = $r; Score = $s }
        })
        $top  = ($scored | Measure-Object -Property Score -Maximum).Maximum
        $best = @($scored | Where-Object { $_.Score -eq $top })
        if ($best.Count -gt 1) {
            throw ("Several catalog entries match $Kb for this computer, so none was chosen: " + ((@($best | Select-Object -First 3) | ForEach-Object { $_.Row.Title }) -join ' / '))
        }
        return $best[0].Row
    }

    function Get-CatalogFiles {
        param([string]$Id)
        if ($Id -notmatch '^[0-9a-fA-F\-]{36}$') { throw 'Unexpected catalog update id.' }
        $json = '[{"size":0,"languages":"","uidInfo":"' + $Id + '","updateID":"' + $Id + '"}]'
        $r = Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body @{ updateIDs = $json } -UseBasicParsing -TimeoutSec 60
        $c = $r.Content
        $files = @()
        foreach ($m in [regex]::Matches($c, "downloadInformation\[0\]\.files\[(\d+)\]\.url = '([^']+)'")) {
            $i = $m.Groups[1].Value
            $files += [pscustomobject]@{
                Url    = $m.Groups[2].Value
                Digest = [regex]::Match($c, "downloadInformation\[0\]\.files\[$i\]\.digest = '([^']*)'").Groups[1].Value
                Sha256 = [regex]::Match($c, "downloadInformation\[0\]\.files\[$i\]\.sha256 = '([^']*)'").Groups[1].Value
            }
        }
        if ($files.Count -eq 0) { throw 'The catalog returned no download address.' }
        return $files
    }

    # True when the file matches the catalog's digest (when given) and carries a valid Microsoft signature.
    function Test-CatalogFile {
        param([string]$Path, $File)
        if (-not (Test-Path -LiteralPath $Path)) { return $false }
        foreach ($pair in @(@('SHA1', $File.Digest, 28), @('SHA256', $File.Sha256, 44))) {
            if ($pair[1] -and $pair[1].Length -eq $pair[2]) {
                $fs = [System.IO.File]::OpenRead($Path)
                try { $hash = [Convert]::ToBase64String([System.Security.Cryptography.HashAlgorithm]::Create($pair[0]).ComputeHash($fs)) } finally { $fs.Dispose() }
                if ($hash -ne $pair[1]) { return $false }
            }
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
        return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
    }

    function Save-CatalogFile {
        param($File, [string]$CacheDir)
        $uri = [System.Uri]$File.Url
        if ($uri.Scheme -ne 'https' -or $uri.Host -notmatch '(^|\.)(windowsupdate\.com|microsoft\.com)$') { throw "Unexpected download address: $($uri.Host)" }
        $name = [System.IO.Path]::GetFileName($uri.AbsolutePath)
        if ($name -notmatch '^[A-Za-z0-9._\-]{1,150}\.(msu|cab)$') { throw "Unexpected package file name: $name" }
        if (-not (Test-Path -LiteralPath $CacheDir)) { New-Item -Path $CacheDir -ItemType Directory -Force | Out-Null }
        $path = Join-Path $CacheDir $name
        # One download per file even when several computers need it at the same time.
        $mutex = [System.Threading.Mutex]::new($false, ('IISSecurityCheck_' + ($name -replace '[^A-Za-z0-9]', '_')))
        $got = $false
        try {
            try { $got = $mutex.WaitOne([TimeSpan]::FromMinutes(45)) } catch [System.Threading.AbandonedMutexException] { $got = $true }
            if (-not $got) { throw "Timed out waiting for another download of $name." }
            if (-not (Test-CatalogFile $path $File)) {
                $part = $path + '.part'
                Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
                $pp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
                try { Invoke-WebRequest -Uri $File.Url -OutFile $part -UseBasicParsing -TimeoutSec 3600 } finally { $ProgressPreference = $pp }
                Move-Item -LiteralPath $part -Destination $path -Force
                if (-not (Test-CatalogFile $path $File)) {
                    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                    throw "The downloaded file $name failed the digest or Microsoft signature check and was deleted."
                }
            }
        }
        finally { if ($got) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
        return $path
    }

    # Finds, downloads and verifies the package(s) for one KB. Returns objects with Kb, Name, Path, Title.
    function Get-CatalogPackage {
        param([string]$Kb, [string]$Arch, [bool]$IsServer, [string]$OSVersion, [string]$CacheDir)
        if ($Kb -notmatch '^KB\d{6,8}$') { throw "Invalid KB: $Kb" }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $pp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
        try {
            $r    = Invoke-WebRequest -Uri ('https://www.catalog.update.microsoft.com/Search.aspx?q=' + $Kb) -UseBasicParsing -TimeoutSec 60
            $pick = Select-CatalogUpdate -Rows @(Get-CatalogRows $r.Content) -Kb $Kb -Arch $Arch -IsServer $IsServer -OSVersion $OSVersion
            $files = @(Get-CatalogFiles $pick.Id)
        }
        finally { $ProgressPreference = $pp }
        foreach ($f in $files) {
            $path = Save-CatalogFile $f $CacheDir
            [pscustomobject]@{ Kb = $Kb; Name = (Split-Path $path -Leaf); Path = $path; Title = $pick.Title }
        }
    }
}

# Runs on the target (or locally): creates the locked-down staging folder and returns its path.
$DirPrepareBlock = {
    $dir = Join-Path $env:ProgramData 'IIS_Security_Check'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $who = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    (New-Object System.IO.DirectoryInfo($dir)).SetAccessControl($acl)
    return $dir
}

# Runs on the target (or locally): installs package files already copied into the staging folder,
# through a one-time SYSTEM task (wusa.exe for .msu, dism.exe for .cab). Pairs look like 'KB123456=file.msu'.
$FileInstallBlock = {
    param([string[]]$Pairs)
    $ErrorActionPreference = 'Stop'
    foreach ($p in $Pairs) {
        if ($p -notmatch '^KB\d{6,8}=[A-Za-z0-9._\-]{1,150}\.(msu|cab)$') { throw "Invalid package: $p" }
    }
    $dir        = Join-Path $env:ProgramData 'IIS_Security_Check'
    $id         = [guid]::NewGuid().ToString('N')
    $scriptPath = Join-Path $dir "pkg_$id.ps1"
    $resultPath = Join-Path $dir "pkg_$id.json"
    $pairText   = ($Pairs | ForEach-Object { "'$_'" }) -join ','

    $inner = @'
$ErrorActionPreference = 'Stop'
$out = '__OUT__'
$dir = '__DIR__'
function Set-Stage($text) { try { Set-Content -LiteralPath ($out + '.stage') -Value $text -Encoding UTF8 } catch {} }
$res = [ordered]@{ Error = $null; RebootRequired = $false; Items = @() }
try {
    foreach ($pair in @(__PAIRS__)) {
        $kb, $name = $pair -split '=', 2
        $file = Join-Path $dir $name
        try {
            if (-not (Test-Path -LiteralPath $file)) { throw 'The package file is missing on the computer.' }
            $sig = Get-AuthenticodeSignature -LiteralPath $file
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'The package does not have a valid Microsoft signature.' }
            Set-Stage "$kb installing"
            if ($name -like '*.msu') {
                $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wusa.exe') -ArgumentList ('"' + $file + '"'), '/quiet', '/norestart' -Wait -PassThru
            } else {
                $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\dism.exe') -ArgumentList '/online', '/add-package', ('/packagepath:"' + $file + '"'), '/norestart', '/quiet' -Wait -PassThru
            }
            $code = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$p.ExitCode), 0)
            $ok = $false; $reboot = $false; $retry = $false
            switch ($code) {
                0          { $ok = $true; $text = 'Installed (Microsoft Update Catalog)' }
                3010       { $ok = $true; $reboot = $true; $text = 'Installed (Microsoft Update Catalog), restart required' }
                2359302    { $ok = $true; $text = 'Already installed' }
                2149842967 { $retry = $true; $text = 'The package does not apply to this computer (0x80240017).' }
                default    { $text = ('Install failed (exit code 0x{0:X8}).' -f $code) }
            }
            if ($reboot) { $res.RebootRequired = $true }
            $res.Items += [ordered]@{ Request = $kb; Kb = $kb; Installed = $ok; Reboot = $reboot; Retryable = $retry; Result = $text }
        } catch {
            $res.Items += [ordered]@{ Request = $kb; Kb = $kb; Installed = $false; Reboot = $false; Retryable = $false; Result = $_.Exception.Message }
        }
    }
} catch { $res.Error = $_.Exception.Message }
$tmp = $out + '.tmp'
($res | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $tmp -Encoding UTF8
Move-Item -LiteralPath $tmp -Destination $out -Force
'@
    $inner = $inner.Replace('__PAIRS__', $pairText).Replace('__OUT__', $resultPath).Replace('__DIR__', $dir)
    Set-Content -LiteralPath $scriptPath -Value $inner -Encoding UTF8

    $taskName  = "IIS_Security_Check_$id"
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '"')
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName
        $started   = Get-Date
        $stagePath = $resultPath + '.stage'
        Write-Progress -Activity 'Installing packages' -Status 'starting the install task'
        while (-not (Test-Path -LiteralPath $resultPath)) {
            if (((Get-Date) - $started).TotalMinutes -gt 120) { throw 'Timed out waiting for the install to finish.' }
            Start-Sleep -Seconds 5
            if (Test-Path -LiteralPath $stagePath) {
                $stage = Get-Content -LiteralPath $stagePath -Raw -ErrorAction SilentlyContinue
                if ($stage) { Write-Progress -Activity 'Installing packages' -Status $stage.Trim() }
            }
            if (((Get-Date) - $started).TotalSeconds -gt 60 -and -not (Test-Path -LiteralPath $resultPath)) {
                $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if ($t -and $t.State -eq 'Ready') { Start-Sleep -Seconds 3; if (-not (Test-Path -LiteralPath $resultPath)) { throw 'The install task ended without a result.' } }
            }
        }
        Start-Sleep -Milliseconds 500
        $res = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
        return [pscustomobject]@{ Error = $res.Error; RebootRequired = [bool]$res.RebootRequired; Items = @($res.Items) }
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        $names = @($Pairs | ForEach-Object { Join-Path $dir (($_ -split '=', 2)[1]) })
        Remove-Item -LiteralPath (@($scriptPath, $resultPath, ($resultPath + '.stage'), ($resultPath + '.tmp')) + $names) -Force -ErrorAction SilentlyContinue
    }
}

# Local job: downloads the packages for the requested KBs from the Microsoft Update Catalog (matched to the
# target's architecture and OS), copies them to the target and installs them there.
$CatalogInstallBlock = {
    param([string]$Target, [bool]$IsLocal, $Account, [string[]]$Requests, [string]$Arch, [bool]$IsServer, [string]$OSVersion,
          [string]$CacheDir, [string]$FunctionsText, [string]$PrepareText, [string]$InstallText)
    $ErrorActionPreference = 'Stop'
    . ([scriptblock]::Create($FunctionsText))

    $items = @(); $pkgs = @()
    foreach ($req in $Requests) {
        $kb = ($req -split '\|')[0]
        try {
            Write-Progress -Activity 'Catalog install' -Status "$kb finding and downloading from the Microsoft Update Catalog"
            foreach ($p in @(Get-CatalogPackage -Kb $kb -Arch $Arch -IsServer $IsServer -OSVersion $OSVersion -CacheDir $CacheDir)) { $pkgs += $p }
        } catch {
            $items += [pscustomobject]@{ Request = $req; Kb = $kb; Installed = $false; Reboot = $false; Retryable = $true; Result = "Catalog download failed: $($_.Exception.Message)" }
        }
    }
    if ($pkgs.Count -eq 0) { return [pscustomobject]@{ Error = $null; RebootRequired = $false; Items = $items } }

    $pairs = @($pkgs | ForEach-Object { "$($_.Kb)=$($_.Name)" })
    $reqOf = @{}; foreach ($req in $Requests) { $reqOf[($req -split '\|')[0]] = $req }
    $installed = $null; $err = $null
    $session = $null
    try {
        if ($IsLocal) {
            $dir = & ([scriptblock]::Create($PrepareText))
            foreach ($p in $pkgs) { Write-Progress -Activity 'Catalog install' -Status "$($p.Kb) staging"; Copy-Item -LiteralPath $p.Path -Destination $dir -Force }
            $job = Start-Job -ScriptBlock ([scriptblock]::Create($InstallText)) -ArgumentList (, [string[]]$pairs)
        }
        else {
            $sp = @{ ComputerName = $Target; SessionOption = (New-PSSessionOption -OpenTimeout 30000) }
            if ($Account) { $sp.Credential = $Account }
            Write-Progress -Activity 'Catalog install' -Status "connecting to $Target"
            $session = New-PSSession @sp
            $dir = Invoke-Command -Session $session -ScriptBlock ([scriptblock]::Create($PrepareText))
            foreach ($p in $pkgs) {
                Write-Progress -Activity 'Catalog install' -Status "$($p.Kb) copying to $Target"
                Copy-Item -LiteralPath $p.Path -Destination $dir -ToSession $session -Force
            }
            $job = Invoke-Command -Session $session -ScriptBlock ([scriptblock]::Create($InstallText)) -ArgumentList (, [string[]]$pairs) -AsJob
        }
        while (-not (Wait-Job -Job $job -Timeout 5)) {
            $child = @($job.ChildJobs) | Select-Object -First 1
            if ($child -and $child.Progress.Count -gt 0) { Write-Progress -Activity 'Catalog install' -Status $child.Progress[$child.Progress.Count - 1].StatusDescription }
        }
        $installed = @(Receive-Job -Job $job -ErrorAction Stop) | Where-Object { $_ -and $_.PSObject.Properties['Items'] } | Select-Object -First 1
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    catch { $err = $_.Exception.Message }
    finally {
        if ($session) {
            $pkgNames = [string[]]@($pkgs | ForEach-Object { $_.Name })
            try { Invoke-Command -Session $session -ScriptBlock { $dir = Join-Path ([Environment]::GetEnvironmentVariable('ProgramData')) 'IIS_Security_Check'; foreach ($name in $using:pkgNames) { Remove-Item -LiteralPath (Join-Path $dir $name) -Force -ErrorAction SilentlyContinue } } } catch {}
            Remove-PSSession $session -ErrorAction SilentlyContinue
        }
    }

    $reboot = $false
    if ($installed) {
        $reboot = [bool]$installed.RebootRequired
        foreach ($i in @($installed.Items)) {
            $items += [pscustomobject]@{ Request = $(if ($reqOf[$i.Kb]) { $reqOf[$i.Kb] } else { $i.Kb }); Kb = $i.Kb; Installed = [bool]$i.Installed
                                          Reboot = [bool]$i.Reboot; Retryable = [bool]$i.Retryable; Result = $i.Result }
        }
        if ($installed.Error) { $err = $installed.Error }
    }
    elseif ($err) {
        foreach ($p in $pkgs) { $items += [pscustomobject]@{ Request = $reqOf[$p.Kb]; Kb = $p.Kb; Installed = $false; Reboot = $false; Retryable = $false; Result = "Could not install: $err" } }
    }
    return [pscustomobject]@{ Error = $err; RebootRequired = $reboot; Items = $items }
}

# Runs in a local job. Restarts a remote computer (30 second warning, so it can be cancelled with "shutdown /a"),
# then waits until its boot time changes, i.e. it has really restarted and is reachable again.
$RebootBlock = {
    param([string]$Target, $Account, [int]$TimeoutMinutes, [int]$DelaySeconds)
    $ErrorActionPreference = 'Stop'
    $ic = @{ ComputerName = $Target; SessionOption = (New-PSSessionOption -OpenTimeout 30000) }
    if ($Account) { $ic.Credential = $Account }
    function Get-BootTicks {
        try { Invoke-Command @ic -ErrorAction Stop -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks } } catch { $null }
    }
    Write-Progress -Activity 'Restart' -Status 'reading the current boot time'
    $before = Get-BootTicks
    if (-not $before) { return [pscustomobject]@{ Restarted = $false; Detail = 'Could not reach the computer to read its boot time.' } }
    Write-Progress -Activity 'Restart' -Status 'sending the restart command'
    try {
        $code = Invoke-Command @ic -ErrorAction Stop -ArgumentList $DelaySeconds -ScriptBlock {
            param($d)
            & "$env:SystemRoot\System32\shutdown.exe" /r /t $d /c 'IIS Security Check: restarting to finish installing security updates' 2>&1 | Out-Null
            $LASTEXITCODE
        }
    }
    catch { return [pscustomobject]@{ Restarted = $false; Detail = "The restart command failed: $($_.Exception.Message)" } }
    if ("$code" -ne '0') { return [pscustomobject]@{ Restarted = $false; Detail = "shutdown.exe returned $code. The computer was not restarted." } }
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 10
        $now = Get-BootTicks
        if ($null -eq $now) { Write-Progress -Activity 'Restart' -Status 'restarting, waiting for it to come back'; continue }
        if ([int64]$now -gt [int64]$before) { return [pscustomobject]@{ Restarted = $true; Detail = 'it restarted and is reachable again' } }
        Write-Progress -Activity 'Restart' -Status 'restart sent, waiting for the shutdown'
    }
    return [pscustomobject]@{ Restarted = $false; Detail = "The computer did not restart and come back within $TimeoutMinutes minutes (the restart may have been cancelled)." }
}

function Get-PatchResultText($Res) {
    if (-not $Res) { return 'No result was returned.' }
    if ($Res.Error) { return "Install error: $($Res.Error)" }
    $parts = foreach ($i in @($Res.Items)) {
        $name = if ($i.Kb) { $i.Kb } else { "$($i.Request)" -replace '\|', ' or ' }
        "$name - $($i.Result)"
    }
    $t = ($parts -join '; ').TrimEnd('.') + '.'
    if ($Res.RebootRequired) { $t += ' A restart is required.' }
    return $t
}

function Get-JobFailureReason($Job, $Errs) {
    $r = $null
    if ($Job.JobStateInfo.Reason) { $r = $Job.JobStateInfo.Reason.Message }
    if (-not $r) { foreach ($c in $Job.ChildJobs) { if ($c.JobStateInfo.Reason) { $r = $c.JobStateInfo.Reason.Message; break } } }
    if (-not $r -and $Errs) { $r = (@($Errs) | Select-Object -First 1).Exception.Message }
    if ($r) { $r = (($r -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1).Trim() }
    return $r
}

function Start-RemoteJob {
    param($State, [string]$Target, [scriptblock]$Block, [object[]]$Arguments)
    if (Test-IsLocal $Target) { return (Start-Job -ScriptBlock $Block -ArgumentList $Arguments) }
    $p = @{ ComputerName = $Target; ScriptBlock = $Block; ArgumentList = $Arguments; AsJob = $true
            SessionOption = (New-PSSessionOption -OpenTimeout 30000) }
    if ($State.Cred) { $p.Credential = $State.Cred }
    return (Invoke-Command @p)
}

function Start-StatusJob($State, [string]$Target) {
    # Re-checks the patch status and, when the original scan included the log scan, the temp folder too.
    return (Start-RemoteJob -State $State -Target $Target -Block $RemoteBlock `
                -Arguments @($State.Days, $State.Pattern, $State.LogPath, $State.MaxHits, $true, (-not [bool]$State.TempEnabled), [string]$State.SinceDate))
}

function Resolve-Target($State, [string]$Name) {
    if (-not $Name -or $Name.Length -gt 255) { return $null }
    foreach ($kv in $State.Raw.GetEnumerator()) {
        if ($kv.Key -eq $Name -or $kv.Value.ComputerName -eq $Name) { return [string]$kv.Key }
    }
    foreach ($k in $State.Unreach.Keys) { if ($k -eq $Name) { return [string]$k } }
    return $null
}

function Test-JobRunning($State, [string]$Target) {
    foreach ($rec in $State.Jobs.Values) { if ($rec.Target -eq $Target -and $rec.State -in 'running', 'queued') { return $true } }
    return $false
}

# Creates a queued action for one computer. Returns @{ Rec = ... } or @{ Error = '...' }.
function New-ServerAction {
    param($State, [string]$Kind, [string]$Name)
    $target = Resolve-Target $State $Name
    if (-not $target) { return @{ Error = 'That computer is not part of this report.' } }
    if (Test-JobRunning $State $target) { return @{ Error = 'Another action is already running on that computer.' } }
    $rec = @{ Id = ([guid]::NewGuid().ToString('N')).Substring(0, 12); Kind = $Kind; Target = $target; State = 'queued'; Outcome = 'queued'
              Message = 'waiting for a free slot'; Phase = 'recheck'; PhaseStart = Get-Date; PatchText = $null; Job = $null; Plan = $null
              Queued = Get-Date; Started = $null; Finished = $null; ItemsFailed = 0; RebootRequired = $false
              Done = @(); Notes = @(); Fallback = $false; Reboot = $false
              Seq = [System.Diagnostics.Stopwatch]::GetTimestamp() }
    if ($Kind -eq 'patch') {
        if (-not $State.AllowPatch) { return @{ Error = 'Installing updates is turned off (-NoPatch).' } }
        $rawRec = $State.Raw[$target]
        if (-not $rawRec) { return @{ Error = 'That computer has no status yet. Use Retry first.' } }
        $plan = @(Get-PatchPlan (Get-VulnStatus $rawRec $State.CheckedAt))
        if ($plan.Count -eq 0) { return @{ Error = 'There is nothing to install on that computer.' } }
        $rec.Phase = $(if ($State.Method -eq 'WindowsUpdate') { 'wu' } else { 'cat' }); $rec.Plan = $plan
    }
    if ($Kind -eq 'reboot') {
        if (-not $State.AllowPatch) { return @{ Error = 'Restarting computers is turned off (-NoPatch).' } }
        if (Test-IsLocal $target) { return @{ Error = 'That is the computer running this report. Restart it yourself.' } }
        $rawRec = $State.Raw[$target]
        if (-not $rawRec) { return @{ Error = 'That computer has no status yet. Use Retry first.' } }
        if (-not (Test-NeedsRestart (Get-VulnStatus $rawRec $State.CheckedAt))) { return @{ Error = 'That computer does not need a restart.' } }
        $rec.Phase = 'reboot'
    }
    $State.Jobs[$rec.Id] = $rec
    return @{ Rec = $rec }
}

# Starts one install method for the requested KBs: 'cat' downloads them from the Microsoft Update Catalog on this
# computer (matched to the target's architecture and OS), copies them to the target and installs them there;
# 'wu' asks the target's own update source (Windows Update / WSUS) for them.
function Start-InstallPhase {
    param($State, $Rec, [string]$Phase, [string[]]$Requests)
    $Rec.Phase = $Phase; $Rec.PhaseStart = Get-Date
    $list = ($Requests | ForEach-Object { $_ -replace '\|', ' or ' }) -join ', '
    if ($Phase -eq 'wu') {
        Write-Host ("[{0:HH:mm:ss}] Installing on {1} through Windows Update: {2}" -f (Get-Date), $Rec.Target, $list) -ForegroundColor Cyan
        $Rec.Job = Start-RemoteJob -State $State -Target $Rec.Target -Block $PatchBlock -Arguments @(, [string[]]$Requests)
    }
    else {
        $raw   = $State.Raw[$Rec.Target]
        $arch  = $(if ($raw.Arch) { [string]$raw.Arch } else { 'x64' })
        $cache = $(if ($State.CacheDir) { [string]$State.CacheDir } else { Join-Path $env:TEMP 'IIS_Security_Check_Updates' })
        Write-Host ("[{0:HH:mm:ss}] Installing on {1} from the Microsoft Update Catalog ({2}): {3}" -f (Get-Date), $Rec.Target, $arch, $list) -ForegroundColor Cyan
        $Rec.Job = Start-Job -ScriptBlock $CatalogInstallBlock -ArgumentList @($Rec.Target, [bool](Test-IsLocal $Rec.Target), $State.Cred,
                       [string[]]$Requests, $arch, [bool]$raw.IsServer, [string]$raw.OSVersion, $cache,
                       $CatalogFunctions.ToString(), $DirPrepareBlock.ToString(), $FileInstallBlock.ToString())
    }
}

# Starts queued actions while fewer than MaxParallel are running.
function Start-QueuedActions {
    param($State)
    $max = $(if ($State.MaxParallel -gt 0) { [int]$State.MaxParallel } else { 5 })
    $running = @($State.Jobs.Values | Where-Object { $_.State -eq 'running' }).Count
    foreach ($rec in @($State.Jobs.Values | Where-Object { $_.State -eq 'queued' } | Sort-Object { $_.Seq })) {
        if ($running -ge $max) { break }
        try {
            if ($rec.Kind -eq 'patch') {
                Start-InstallPhase $State $rec $rec.Phase @($rec.Plan)
            }
            elseif ($rec.Kind -eq 'reboot') {
                Write-Host ("[{0:HH:mm:ss}] Restarting {1} (30 second warning)" -f (Get-Date), $rec.Target) -ForegroundColor Yellow
                $rec.Job = Start-Job -ScriptBlock $RebootBlock -ArgumentList @($rec.Target, $State.Cred, 20, 30)
            }
            else {
                Write-Host ("[{0:HH:mm:ss}] Refreshing {1}" -f (Get-Date), $rec.Target) -ForegroundColor Cyan
                $rec.Job = Start-StatusJob $State $rec.Target
            }
            $rec.State = 'running'; $rec.Outcome = 'running'; $rec.Started = Get-Date; $rec.PhaseStart = Get-Date; $running++
        }
        catch {
            Set-ServerJobResult $rec 'failed' "Could not start: $($_.Exception.Message)"
            Write-Host ("[{0:HH:mm:ss}] {1}: {2}" -f (Get-Date), $rec.Target, $rec.Message) -ForegroundColor Red
        }
    }
}

function Set-ServerJobResult {
    # Records the final outcome of an action: success, restart, warning, failed or refreshed.
    param($Rec, [string]$Outcome, [string]$Message)
    $Rec.Outcome = $Outcome
    $Rec.State   = $(if ($Outcome -in 'success', 'restart', 'refreshed') { 'done' } else { 'error' })
    $Rec.Message = $Message
    $Rec.Finished = Get-Date
}

function Complete-ServerJob {
    param($State, $Rec)
    $job = $Rec.Job; $errs = @()
    $out = @(Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable errs)
    $reason = Get-JobFailureReason $job $errs
    Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    $Rec.Job = $null
    $stamp = '[{0:HH:mm:ss}]' -f (Get-Date)

    if ($Rec.Phase -eq 'reboot') {
        $res = $out | Where-Object { $_ -and $_.PSObject.Properties['Restarted'] } | Select-Object -First 1
        if (-not $res -or -not $res.Restarted) {
            $msg = $(if ($res) { [string]$res.Detail } elseif ($reason) { "Restart did not run: $reason" } else { 'No result was returned.' })
            Set-ServerJobResult $Rec 'failed' $msg
            Write-Host "$stamp Restart of $($Rec.Target): FAILED - $msg" -ForegroundColor Red
            return
        }
        $Rec.PatchText = "Restarted: $($res.Detail)."
        Write-Host "$stamp Restart of $($Rec.Target): $($Rec.PatchText)" -ForegroundColor Cyan
        $Rec.Phase = 'recheck'; $Rec.PhaseStart = Get-Date; $Rec.Message = 'Checking the status again...'
        $Rec.Job = Start-StatusJob $State $Rec.Target
        return
    }

    if ($Rec.Phase -in 'wu', 'cat') {
        $res = $out | Where-Object { $_ -and $_.PSObject.Properties['Items'] } | Select-Object -First 1
        if (-not $res) {
            $msg = (@($Rec.Notes) + $(if ($reason) { "Install did not run: $reason" } else { 'No result was returned.' })) -join ' '
            Set-ServerJobResult $Rec 'failed' $msg
            Write-Host "$stamp Install on $($Rec.Target): FAILED - $msg" -ForegroundColor Red
            return
        }
        $items = @($res.Items)
        $Rec.Done = @($Rec.Done) + @($items | Where-Object { -not $_.Retryable })
        $retry = @($items | Where-Object { $_.Retryable })
        if ($res.RebootRequired) { $Rec.Reboot = $true }

        if ($retry.Count -gt 0 -and -not $Rec.Fallback -and -not $res.Error) {
            # The first method could not do these KBs: try the other method once.
            $Rec.Fallback = $true
            $Rec.Notes += ((@($retry | ForEach-Object { "$("$($_.Request)" -replace '\|', ' or '): $("$($_.Result)".TrimEnd('.'))" }) -join '; ') + '. Trying the other method.')
            Write-Host "$stamp Install on $($Rec.Target): $($Rec.Notes[-1])" -ForegroundColor Yellow
            Start-InstallPhase $State $Rec $(if ($Rec.Phase -eq 'cat') { 'wu' } else { 'cat' }) @($retry | ForEach-Object { "$($_.Request)" })
            return
        }

        $Rec.Done = @($Rec.Done) + $retry
        $merged = [pscustomobject]@{ Items = @($Rec.Done); Error = $res.Error; RebootRequired = $Rec.Reboot }
        $Rec.ItemsFailed = @($Rec.Done | Where-Object { -not $_.Installed }).Count
        if ($res.Error) { $Rec.ItemsFailed = [Math]::Max(1, $Rec.ItemsFailed) }
        $Rec.RebootRequired = $Rec.Reboot
        $Rec.PatchText = (@($Rec.Notes) + (Get-PatchResultText $merged) | Where-Object { $_ }) -join ' '
        Write-Host "$stamp Install on $($Rec.Target): $($Rec.PatchText)" -ForegroundColor Cyan
        $Rec.Phase = 'recheck'; $Rec.PhaseStart = Get-Date; $Rec.Message = 'Checking the status again...'
        $Rec.Job = Start-StatusJob $State $Rec.Target
        return
    }

    $vuln = $out | Where-Object { $_ -and $_.RecordType -eq 'Vuln' } | Select-Object -First 1
    if ($vuln) {
        $vuln | Add-Member -NotePropertyName Target -NotePropertyValue $Rec.Target -Force
        $vuln | Add-Member -NotePropertyName CheckedAtText -NotePropertyValue (Get-Date).ToString('yyyy-MM-dd HH:mm') -Force
        $State.Raw[$Rec.Target] = $vuln
        if ($State.Unreach.Contains($Rec.Target)) { $State.Unreach.Remove($Rec.Target) }
        $State.Dirty = $true
        $now = (Get-VulnStatus $vuln $State.CheckedAt).OverallStatus
        $statusText = "Status is now $now."

        if ($State.TempEnabled) {
            # The temp folder was re-checked together with the status: replace this computer's rows in the Temp files table.
            $trecs = @($out | Where-Object { $_ -and $_.RecordType -in 'TempFile', 'TempSummary', 'Finding' })
            foreach ($tr in $trecs) { $tr | Add-Member -NotePropertyName Target -NotePropertyValue $Rec.Target -Force }
            if ($State.TempRecords.Contains($Rec.Target)) { $State.TempRecords.Remove($Rec.Target) }
            if ($vuln.IISInstalled -and $trecs.Count -gt 0) {
                $list = New-Object System.Collections.Generic.List[object]
                foreach ($tr in $trecs) { $list.Add($tr) }
                $State.TempRecords[$Rec.Target] = $list
                $ts = $trecs | Where-Object { $_.RecordType -eq 'TempSummary' } | Select-Object -First 1
                if ($ts) { $statusText += " Temp folder: $($ts.FilesFound) file(s) found, $($ts.Unsigned) unsigned." }
            }
        }

        if ($Rec.Kind -eq 'reboot') {
            if ($now -eq 'OK') { Set-ServerJobResult $Rec 'success' ((@($Rec.PatchText, $statusText) | Where-Object { $_ }) -join ' ') }
            else               { Set-ServerJobResult $Rec 'warning' ((@($Rec.PatchText, $statusText, 'The status is not OK after the restart; check the updates.') | Where-Object { $_ }) -join ' ') }
        }
        elseif ($Rec.Kind -ne 'patch') {
            Set-ServerJobResult $Rec 'refreshed' $statusText
        }
        elseif ($now -eq 'OK') {
            Set-ServerJobResult $Rec 'success' ((@($Rec.PatchText, $statusText) | Where-Object { $_ }) -join ' ')
        }
        elseif ($Rec.ItemsFailed -eq 0 -and $Rec.RebootRequired) {
            Set-ServerJobResult $Rec 'restart' ((@($Rec.PatchText, $statusText, 'Restart the computer to finish.') | Where-Object { $_ }) -join ' ')
        }
        elseif ($now -eq 'RESTART REQUIRED') {
            Set-ServerJobResult $Rec 'restart' ((@($Rec.PatchText, $statusText, 'Restart the computer to finish.') | Where-Object { $_ }) -join ' ')
        }
        elseif ($Rec.ItemsFailed -eq 0) {
            Set-ServerJobResult $Rec 'warning' ((@($Rec.PatchText, $statusText, 'The installs reported success but the status has not changed; a restart may be needed.') | Where-Object { $_ }) -join ' ')
        }
        else {
            Set-ServerJobResult $Rec 'failed' ((@($Rec.PatchText, $statusText) | Where-Object { $_ }) -join ' ')
        }
        $color = switch ($Rec.Outcome) { 'success' { 'Green' } 'refreshed' { 'Cyan' } 'restart' { 'Yellow' } default { 'Red' } }
        Write-Host "$stamp $($Rec.Target): $($Rec.Outcome.ToUpper()) - $($Rec.Message)" -ForegroundColor $color
    }
    else {
        $why = $(if ($reason) { $reason } else { 'No response' })
        if (-not $State.Raw.Contains($Rec.Target)) {
            $State.Unreach[$Rec.Target] = [pscustomobject]@{ ComputerName = $Rec.Target; Reason = $why }
            $State.Dirty = $true
        }
        Set-ServerJobResult $Rec 'failed' ((@($Rec.PatchText, "Could not check the status: $why") | Where-Object { $_ }) -join ' ')
        Write-Host "$stamp $($Rec.Target): FAILED - $($Rec.Message)" -ForegroundColor Red
    }
}

function Update-ServerJobs {
    param($State)
    foreach ($rec in @($State.Jobs.Values)) {
        if ($rec.State -ne 'running' -or -not $rec.Job) { continue }
        if ($rec.Job.State -in 'Completed', 'Failed', 'Stopped') { Complete-ServerJob $State $rec; $State.StateSaved = $false; continue }
        $e = (Get-Date) - $rec.PhaseStart
        $t = '{0}m {1:00}s' -f [int][math]::Floor($e.TotalMinutes), $e.Seconds
        $stage = $null
        try {
            $child = @($rec.Job.ChildJobs) | Select-Object -First 1
            if ($child -and $child.Progress.Count -gt 0) { $stage = $child.Progress[$child.Progress.Count - 1].StatusDescription }
        } catch {}
        $rec.Message = $(switch ($rec.Phase) {
            'reboot' { "restarting$(if ($stage) { ' - ' + $stage }) ($t)" }
            'wu'    { "installing through Windows Update$(if ($stage) { ' - ' + $stage }) ($t)" }
            'cat'   { "installing from the Microsoft Update Catalog$(if ($stage) { ' - ' + $stage }) ($t)" }
            default { "checking the status ($t)" } })
    }
    Start-QueuedActions $State
    # Keep the saved scan data current once the running actions have finished (so -Resume shows the latest status even if the window is closed).
    if ($State.Dirty -and $State.Paths -and -not $State.StateSaved -and
        @($State.Jobs.Values | Where-Object { $_.State -in 'running', 'queued' }).Count -eq 0) {
        [void](Save-ScanState $State); $State.StateSaved = $true
    }
}

function Send-Response($Ctx, [int]$Code, [string]$Type, [string]$Body) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $r = $Ctx.Response
    $r.StatusCode = $Code; $r.ContentType = $Type; $r.ContentLength64 = $bytes.Length
    $r.Headers.Add('Cache-Control', 'no-store')
    $r.Headers.Add('X-Content-Type-Options', 'nosniff')
    $r.Headers.Add('X-Frame-Options', 'DENY')
    $r.Headers.Add('Referrer-Policy', 'no-referrer')
    $r.Headers.Add('Content-Security-Policy', "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    $r.OutputStream.Write($bytes, 0, $bytes.Length)
    $r.OutputStream.Close()
}
function Send-Json($Ctx, [int]$Code, $Object) {
    Send-Response $Ctx $Code 'application/json; charset=utf-8' ($Object | ConvertTo-Json -Compress -Depth 4)
}

# Returns $true when the server should stop.
function Invoke-ServerRequest {
    param($Ctx, $State, [string]$Token, [int]$Port)
    $req = $Ctx.Request
    try {
        # Only this computer, only by its literal loopback address (blocks other computers and DNS rebinding).
        if (-not ([System.Net.IPAddress]::IsLoopback($req.RemoteEndPoint.Address) -and [System.Net.IPAddress]::IsLoopback($req.LocalEndPoint.Address)) -or
            $req.Headers['Host'] -ne "127.0.0.1:$Port") {
            Send-Json $Ctx 403 @{ error = 'Forbidden.' }; return $false
        }
        $path = $req.Url.AbsolutePath

        if ($req.HttpMethod -eq 'GET' -and $path -eq '/') {
            if ($req.QueryString['t'] -cne $Token) { Send-Response $Ctx 403 'text/plain; charset=utf-8' 'Forbidden. Use the link the script printed.'; return $false }
            Send-Response $Ctx 200 'text/html; charset=utf-8' (New-ReportPage -State $State -Live $true -Token $Token)
            return $false
        }

        if ($req.HttpMethod -eq 'POST' -and $path -like '/api/*') {
            $origin = $req.Headers['Origin']
            if ($req.Headers['X-Token'] -cne $Token -or ($origin -and $origin -ne "http://127.0.0.1:$Port")) {
                Send-Json $Ctx 403 @{ error = 'Forbidden.' }; return $false
            }
            if ("$($req.ContentType)" -notlike 'application/json*') { Send-Json $Ctx 415 @{ error = 'Unsupported content type.' }; return $false }
            if ($req.ContentLength64 -gt 4096) { Send-Json $Ctx 413 @{ error = 'Request too large.' }; return $false }
            $reader = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
            $raw = $reader.ReadToEnd()
            try { $data = $raw | ConvertFrom-Json } catch { Send-Json $Ctx 400 @{ error = 'Bad request.' }; return $false }

            switch ($path) {
                '/api/job' {
                    $rec = $State.Jobs["$($data.id)"]
                    if (-not $rec) { Send-Json $Ctx 404 @{ state = 'error'; message = 'Unknown job.' }; return $false }
                    $jobState = $(if ($rec.State -eq 'queued') { 'running' } else { $rec.State })
                    Send-Json $Ctx 200 @{ state = $jobState; message = $rec.Message }
                    return $false
                }
                '/api/quit' {
                    Send-Json $Ctx 200 @{ ok = $true }
                    return $true
                }
                { $_ -in '/api/refresh', '/api/patch', '/api/reboot' } {
                    $kind = $path.Substring(5)
                    $res  = New-ServerAction $State $kind ([string]$data.computer)
                    if ($res.Error) { Send-Json $Ctx 200 @{ error = $res.Error }; return $false }
                    Send-Json $Ctx 200 @{ id = $res.Rec.Id }
                    return $false
                }
                '/api/bulk' {
                    $kind = [string]$data.action
                    if ($kind -notin 'refresh', 'patch', 'reboot') { Send-Json $Ctx 200 @{ error = 'Unknown action.' }; return $false }
                    $names = @($data.computers | Where-Object { $_ -is [string] } | Select-Object -Unique -First 500)
                    if ($names.Count -eq 0) { Send-Json $Ctx 200 @{ error = 'No computers were selected.' }; return $false }
                    $ids = @(); $skipped = @()
                    foreach ($n in $names) {
                        $res = New-ServerAction $State $kind $n
                        if ($res.Error) { $skipped += @{ computer = $n; reason = $res.Error } } else { $ids += $res.Rec.Id }
                    }
                    if ($ids.Count -eq 0) { Send-Json $Ctx 200 @{ error = "Nothing was started. $($skipped[0].computer): $($skipped[0].reason)" }; return $false }
                    Write-Host ("[{0:HH:mm:ss}] {1} on {2} computer(s) queued" -f (Get-Date), $(switch ($kind) { 'patch' { 'Install' } 'reboot' { 'Restart' } default { 'Refresh' } }), $ids.Count) -ForegroundColor Cyan
                    Send-Json $Ctx 200 @{ started = $ids.Count; skipped = @($skipped) }
                    return $false
                }
                '/api/activity' {
                    $recs   = @($State.Jobs.Values | Sort-Object { $_.Seq } -Descending | Select-Object -First 200)
                    $now    = Get-Date
                    $items  = @(foreach ($r in $recs) {
                        $begin = $(if ($r.Started) { $r.Started } else { $r.Queued })
                        $end   = $(if ($r.Finished) { $r.Finished } else { $now })
                        $span  = $end - $begin
                        @{ id = $r.Id; computer = $r.Target; action = $(switch ($r.Kind) { 'patch' { 'Install updates' } 'reboot' { 'Restart' } default { 'Refresh' } })
                           state = $r.State; outcome = $r.Outcome; message = $r.Message
                           elapsed = ('{0}m {1:00}s' -f [int][math]::Floor($span.TotalMinutes), $span.Seconds) }
                    })
                    $active    = @($recs | Where-Object { $_.State -in 'queued', 'running' }).Count
                    $succeeded = @($recs | Where-Object { $_.Outcome -in 'success', 'restart', 'refreshed' }).Count
                    $failed    = @($recs | Where-Object { $_.Outcome -in 'failed', 'warning' }).Count
                    Send-Json $Ctx 200 @{ active = $active; succeeded = $succeeded; failed = $failed; items = $items }
                    return $false
                }
                '/api/clearactivity' {
                    foreach ($key in @($State.Jobs.Keys)) { if ($State.Jobs[$key].State -in 'done', 'error') { $State.Jobs.Remove($key) } }
                    Send-Json $Ctx 200 @{ ok = $true }
                    return $false
                }
                default { Send-Json $Ctx 404 @{ error = 'Not found.' }; return $false }
            }
        }
        Send-Response $Ctx 404 'text/plain; charset=utf-8' 'Not found.'
    }
    catch {
        try { Send-Json $Ctx 500 @{ error = 'Internal error.' } } catch {}
        Write-Host "Web page request failed: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    return $false
}

# Serves the live report on 127.0.0.1 until the page's Stop button, Ctrl+C, or the idle timeout.
# Returns $false if the server could not start.
function Invoke-ReportServer {
    param($State)
    $listener = $null; $port = 0
    foreach ($p in 8765..8795) {
        $l = New-Object System.Net.HttpListener
        $l.Prefixes.Add("http://127.0.0.1:$p/")
        try { $l.Start(); $listener = $l; $port = $p; break } catch { $l.Close() }
    }
    if (-not $listener) { return $false }

    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
    $token = ([BitConverter]::ToString($bytes) -replace '-', '').ToLower()
    $url = "http://127.0.0.1:$port/?t=$token"

    Write-Host ""
    Write-Host "Live report: $url" -ForegroundColor Green
    Write-Host "The Refresh, Install updates and Restart buttons work while this window stays open." -ForegroundColor Green
    Write-Host "Stop it with the Stop server button on the page, or press Ctrl+C (the Stop button in ISE)." -ForegroundColor Green
    $browser = Open-HtmlReport $url
    if ($browser) { Write-Host "Opened the report in $browser." -ForegroundColor Cyan }
    else { Write-Host "Could not open a browser. Open the link above in a browser on this computer." -ForegroundColor Yellow }

    $spin = @('|', '/', '-', '\'); $frame = 0; $stop = $false; $last = Get-Date
    try {
        while (-not $stop) {
            $ar = $listener.BeginGetContext($null, $null)
            while (-not $ar.AsyncWaitHandle.WaitOne(200)) {
                Update-ServerJobs $State
                $active = @($State.Jobs.Values | Where-Object { $_.State -in 'running', 'queued' })
                $frame = ($frame + 1) % $spin.Length
                $status = $(if ($active.Count -gt 0) { 'Working on: ' + (($active | ForEach-Object { $_.Target }) -join ', ') } else { 'Waiting for requests from the page' })
                Write-Progress -Id 2 -Activity ("Live report {0}" -f $spin[$frame]) -Status $status
                if ($State.IdleMinutes -gt 0 -and $active.Count -eq 0 -and ((Get-Date) - $last).TotalMinutes -ge $State.IdleMinutes) {
                    Write-Host "No activity for $($State.IdleMinutes) minute(s): stopping the web page." -ForegroundColor Yellow
                    $stop = $true; break
                }
            }
            if ($stop) { break }
            try { $ctx = $listener.EndGetContext($ar) } catch { continue }
            $last = Get-Date
            if (Invoke-ServerRequest -Ctx $ctx -State $State -Token $token -Port $port) { $stop = $true }
        }
    }
    finally {
        Write-Progress -Id 2 -Activity 'Live report' -Completed
        try { $listener.Stop(); $listener.Close() } catch {}
        foreach ($rec in @($State.Jobs.Values)) {
            if ($rec.Job -and $rec.State -eq 'running') { Stop-Job -Job $rec.Job -ErrorAction SilentlyContinue; Remove-Job -Job $rec.Job -Force -ErrorAction SilentlyContinue }
        }
    }
    Write-Host "The live report has stopped." -ForegroundColor Cyan
    return $true
}
#endregion

#region ---- Main ------------------------------------------------------------
$ScriptBoundParams = $PSBoundParameters   # options typed on the command line

# ---- Saved scans: the scan data is kept next to the report so the live page can be reopened later (-Resume) ----
function Get-ScanPaths([string]$Base) {
    return @{ Base = $Base; Html = $Base + '.html'; PatchCsv = $Base + '_PatchStatus.csv'; UnrCsv = $Base + '_Unreachable.csv'
              TempCsv = $Base + '_TempFiles.csv'; HuntCsv = $Base + '_Hunt.csv'; State = $Base + '_State.clixml' }
}

function Save-ScanState {
    # Saves everything the report page needs (never the credentials). Log lines are saved without their raw text.
    param($State)
    try {
        $copy = @{}
        foreach ($k in @($State.Keys)) { if ($k -notin 'Cred', 'Jobs', 'Paths') { $copy[$k] = $State[$k] } }
        $copy.CredUsed = [bool]$State.Cred
        if ($State.L) {
            $l2 = @{}
            foreach ($k in @($State.L.Keys)) { $l2[$k] = $State.L[$k] }
            $l2.Hits = @($State.L.Hits | Select-Object -Property * -ExcludeProperty RawLine)
            $l2.Success2xx = @($State.L.Success2xx | Select-Object -Property * -ExcludeProperty RawLine)
            $copy.L = $l2
        }
        [pscustomobject]@{ Kind = 'IISSecurityCheckState'; Version = 1; ScriptVersion = $ScriptVersion; State = $copy } |
            Export-Clixml -LiteralPath $State.Paths.State -Depth 6 -Encoding UTF8
        return $true
    }
    catch { Write-Host "Could not save the scan data for -Resume: $($_.Exception.Message)" -ForegroundColor Yellow; return $false }
}

function Import-ScanState {
    param([string]$Path)
    try { $o = Import-Clixml -LiteralPath $Path -ErrorAction Stop } catch { Write-Host "Could not read $Path : $($_.Exception.Message)" -ForegroundColor Red; return $null }
    if (-not $o -or $o.Kind -ne 'IISSecurityCheckState' -or -not $o.State) { Write-Host "$Path is not a saved scan of this script." -ForegroundColor Red; return $null }
    $s = $o.State
    $State = @{}
    foreach ($k in @($s.Keys)) { $State[$k] = $s[$k] }
    $raw = [ordered]@{};   foreach ($k in @($s.Raw.Keys))     { $raw[[string]$k] = $s.Raw[$k] }
    $unr = [ordered]@{};   foreach ($k in @($s.Unreach.Keys)) { $unr[[string]$k] = $s.Unreach[$k] }
    $tr  = [ordered]@{}
    foreach ($k in @($s.TempRecords.Keys)) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($r in @($s.TempRecords[$k])) { $list.Add($r) }
        $tr[[string]$k] = $list
    }
    $info = [ordered]@{}
    foreach ($k in 'Run at', 'Run from', 'Script version', 'Mode', 'Scope') { if ($s.Info.Contains($k)) { $info[$k] = $s.Info[$k] } }
    foreach ($k in @($s.Info.Keys)) { if (-not $info.Contains($k) -and $k -ne 'Reopened') { $info[$k] = $s.Info[$k] } }
    $State.Raw = $raw; $State.Unreach = $unr; $State.TempRecords = $tr; $State.Info = $info
    $State.Jobs = @{}; $State.Dirty = $false; $State.Cred = $null
    $State.Paths = Get-ScanPaths ($Path -replace '_State\.clixml$', '')
    return $State
}

function Get-SavedScans([string]$Folder) {
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Folder -Filter '*_State.clixml' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
}

function Resolve-ResumeFile([string]$From, [string]$Folder) {
    if (-not $From) { $f = Get-SavedScans $Folder | Select-Object -First 1; if ($f) { return $f.FullName } else { return $null } }
    if (Test-Path -LiteralPath $From -PathType Container) { $f = Get-SavedScans $From | Select-Object -First 1; if ($f) { return $f.FullName } else { return $null } }
    $p = $From
    if ($p -like '*.html') { $p = $p -replace '\.html$', '_State.clixml' }
    if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).Path }
    return $null
}

function Update-SavedOutputs {
    # Rewrites the saved report, the patch / unreachable / temp / hunt CSV files and the scan data from the current state.
    param($State)
    $paths = $State.Paths
    $pm = Get-PatchModel $State
    $pm.Report | Export-Csv -LiteralPath $paths.PatchCsv -NoTypeInformation -Encoding UTF8
    $unr = @($pm.Unreachable)
    if ($unr.Count -gt 0) { $unr | Export-Csv -LiteralPath $paths.UnrCsv -NoTypeInformation -Encoding UTF8 }
    elseif (Test-Path -LiteralPath $paths.UnrCsv) { Remove-Item -LiteralPath $paths.UnrCsv -Force }
    [System.IO.File]::WriteAllText($paths.Html, (New-ReportPage -State $State -Live $false), (New-Object System.Text.UTF8Encoding($true)))
    if ($State.TempEnabled) {
        $huntColumns = 'Target', 'ComputerName', 'Severity', 'Check', 'Subject', 'Detail', 'TimeUtc'
        $tempColumns = 'Target', 'ComputerName', 'Path', 'Kind', 'Artifact', 'SizeKB', 'CreatedUtc', 'ModifiedUtc', 'SignatureStatus', 'Signer', 'Company', 'Product', 'FileVersion', 'Sha256'
        $trecs = @(Get-AllTempRecords $State)
        $TM = Get-TempModel -Records $trecs -Unreachable @($State.Unreach.Values)
        $HM = Get-HuntModel -Records $trecs -Computers @($State.Raw.Values | Where-Object { $_.IISInstalled } | ForEach-Object { $_.ComputerName })
        if ($HM.Findings.Count -gt 0) { $HM.Findings | Select-Object $huntColumns | Protect-CsvRow | Export-Csv -LiteralPath $paths.HuntCsv -NoTypeInformation -Encoding UTF8 }
        else { Set-Content -LiteralPath $paths.HuntCsv -Value ('"' + ($huntColumns -join '","') + '"') -Encoding UTF8 }
        if ($TM.Files.Count -gt 0) { $TM.Files | Select-Object $tempColumns | Protect-CsvRow | Export-Csv -LiteralPath $paths.TempCsv -NoTypeInformation -Encoding UTF8 }
        else { Set-Content -LiteralPath $paths.TempCsv -Value ('"' + ($tempColumns -join '","') + '"') -Encoding UTF8 }
    }
    [void](Save-ScanState $State)
}

function Get-ScanExitCode {
    param($State)
    $P = Get-PatchModel $State
    $cnt = $P.Counts
    if ($State.L -and [int]$State.L.TotalHits -gt 0) { return 6 }
    if ($State.TempEnabled) {
        $trecs = @(Get-AllTempRecords $State)
        $TM = Get-TempModel -Records $trecs -Unreachable @($State.Unreach.Values)
        if ($TM.Unsigned.Count -gt 0) { return 7 }
        $HM = Get-HuntModel -Records $trecs -Computers @($State.Raw.Values | Where-Object { $_.IISInstalled } | ForEach-Object { $_.ComputerName })
        if ($HM.High -gt 0) { return 8 }
    }
    if     ($cnt['VULNERABLE'] -gt 0)       { return 1 }
    elseif ($cnt['RESTART REQUIRED'] -gt 0) { return 2 }
    elseif ($cnt['REVIEW'] -gt 0)           { return 3 }
    elseif ($State.Unreach.Count -gt 0)     { return 5 }
    else                                    { return 0 }
}

function Invoke-Resume {
    # Reopens the live report (Refresh / Install updates / Restart) from a saved scan.
    param([string]$StatePath, $Account)
    $State = Import-ScanState $StatePath
    if (-not $State) { return 4 }
    $State.Cred = $Account
    if (-not $State.Cred -and $State.CredUsed -and [Environment]::UserInteractive) {
        Write-Host "That scan used a different admin account for the target computers. Enter it again to use Refresh, Install updates and Restart." -ForegroundColor Yellow
        $State.Cred = Get-Credential -Message 'Admin account for the target computers'
    }
    $State.AllowPatch = (-not $NoPatch); $State.IdleMinutes = $ServerIdleMinutes; $State.MaxParallel = $MaxParallelActions
    $State.Method = $InstallMethod; $State.CacheDir = (Join-Path $OutputFolder 'Updates')
    $State.Info['Reopened'] = (Get-Date).ToString('yyyy-MM-dd HH:mm') + ' from the saved scan data (results are as of the original scan until you use Refresh)'

    $iis = @($State.Raw.Values | Where-Object { $_.IISInstalled }).Count
    Write-Host ""
    Write-Host "Reopening the scan from $($State.Info['Run at']): $($State.Raw.Count) computer(s) checked, $iis with IIS, $($State.Unreach.Count) not reachable." -ForegroundColor Cyan
    Write-Host "The results are as of that scan. Use Refresh on the page to check a computer again." -ForegroundColor Cyan

    $served = $false
    if (-not $StaticReport -and [Environment]::UserInteractive) { $served = Invoke-ReportServer -State $State }
    if ($served) {
        if ($State.Dirty) {
            Update-SavedOutputs $State
            Write-Host "Updated the saved report and CSV files with the latest status." -ForegroundColor Cyan
        }
    }
    else {
        if (-not $StaticReport) { Write-Host "Could not start the live report; opening the saved report instead." -ForegroundColor Yellow }
        $browser = Open-HtmlReport $State.Paths.Html
        if (-not $browser) { Write-Host "Could not open a browser. Open this file manually: $($State.Paths.Html)" -ForegroundColor Yellow }
    }
    return (Get-ScanExitCode $State)
}

function Show-RunMenu {
    # Asks how to run and returns the choices, or $null if the user quits.
    param([hashtable]$Bound)

    :menu while ($true) {
        $sel = @{ Mode = 'Local'; Names = @(); ListFile = ''; SearchBase = $SearchBase; ServersOnly = [bool]$ServersOnly
                  Days = $Days; SkipLogScan = $false; Credential = $Credential }

        Write-Host ""
        Write-Host "===== IIS Security Check v$ScriptVersion =====" -ForegroundColor Cyan
        Write-Host "How do you want to run it?"
        Write-Host "  1  This computer only (default)"
        Write-Host "  2  Specific servers (you type the names)"
        Write-Host "  3  Servers listed in a text file"
        Write-Host "  4  All Windows Servers in Active Directory"
        Write-Host "  5  All Windows computers in Active Directory (servers and workstations)"
        Write-Host "  6  Reopen a previous scan (the live page with Refresh / Install updates / Restart)"
        Write-Host "  Q  Quit"
        $choice = (Read-Host "Choose 1-6 or Q [1]").Trim()
        if (-not $choice) { $choice = '1' }
        if ($choice -match '^[qQ]') { return $null }
        if ($choice -notmatch '^[1-6]$') { Write-Host "Please type a number from 1 to 6, or Q." -ForegroundColor Yellow; continue menu }

        if ($choice -eq '6') {
            $saved = @(Get-SavedScans $OutputFolder | Select-Object -First 15)
            if ($saved.Count -eq 0) { Write-Host "No saved scans were found in $OutputFolder. Run a scan first (scans from before version 2.7 cannot be reopened)." -ForegroundColor Yellow; continue menu }
            Write-Host ""
            Write-Host "Saved scans (newest first):"
            for ($i = 0; $i -lt $saved.Count; $i++) {
                Write-Host ("  {0,2}  {1:yyyy-MM-dd HH:mm}  {2}" -f ($i + 1), $saved[$i].LastWriteTime, ($saved[$i].Name -replace '_State\.clixml$', ''))
            }
            $pick = (Read-Host "Choose 1-$($saved.Count) [1], or B to go back").Trim()
            if ($pick -match '^[bB]') { continue menu }
            $n = 1
            if ($pick -and -not ([int]::TryParse($pick, [ref]$n) -and $n -ge 1 -and $n -le $saved.Count)) { Write-Host "Please type a number from 1 to $($saved.Count)." -ForegroundColor Yellow; continue menu }
            return @{ ResumePath = $saved[$n - 1].FullName; Credential = $Credential }
        }

        switch ($choice) {
            '1' { $sel.Mode = 'Local'; $what = 'This computer' }
            '2' {
                $sel.Mode = 'List'
                $raw = Read-Host "Computer names, separated by commas (e.g. WEB01,WEB02)"
                $sel.Names = @($raw -split '[,;\s]+' | Where-Object { $_ })
                if ($sel.Names.Count -eq 0) { Write-Host "No names entered." -ForegroundColor Yellow; continue menu }
                $what = 'Named computers: ' + ($sel.Names -join ', ')
            }
            '3' {
                $sel.Mode = 'List'
                $path = (Read-Host "Full path of the text file (one computer name per line)").Trim().Trim('"').Trim("'")
                if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
                    Write-Host "File not found: $path"                     -ForegroundColor Yellow; continue menu
                }
                $sel.ListFile = $path
                $what = "Computers listed in $path"
            }
            { $_ -in '4','5' } {
                $sel.Mode = 'Domain'
                $sel.ServersOnly = ($choice -eq '4')
                if (-not $Bound.ContainsKey('SearchBase')) {
                    $sel.SearchBase = (Read-Host "Limit to one OU? Type its distinguished name, or press Enter for the whole domain").Trim()
                }
                $what = if ($sel.ServersOnly) { 'All Windows Servers in AD' } else { 'All Windows computers in AD' }
                if ($sel.SearchBase) { $what += " under $($sel.SearchBase)" }
            }
        }

        if (-not $Bound.ContainsKey('SkipLogScan')) {
            $a = (Read-Host "Scan the IIS logs and the Windows\Temp folder as well as checking patches? [Y/n]").Trim()
            $sel.SkipLogScan = ($a -match '^[nN]')
        } else { $sel.SkipLogScan = [bool]$SkipLogScan }

        if (-not $sel.SkipLogScan -and -not $Bound.ContainsKey('Days')) {
            while ($true) {
                $d = (Read-Host "How many days of logs to scan? [$Days]").Trim()
                if (-not $d) { break }
                $n = 0
                if ([int]::TryParse($d, [ref]$n) -and $n -ge 1 -and $n -le 3650) { $sel.Days = $n; break }
                Write-Host "Enter a whole number from 1 to 3650." -ForegroundColor Yellow
            }
        }

        if ($sel.Mode -ne 'Local' -and -not $Credential) {
            $a = (Read-Host "Use a different admin account for the target computers? [y/N]").Trim()
            if ($a -match '^[yY]') {
                $sel.Credential = Get-Credential -Message 'Admin account for the target computers'
            }
        }

        Write-Host ""
        Write-Host "About to run:" -ForegroundColor Cyan
        Write-Host "  Scope : $what"
        Write-Host ("  Checks: " + $(if ($sel.SkipLogScan) { 'patch status only' } else { "patch status, the last $($sel.Days) day(s) of IIS logs and the temp folder" }))
        $go = (Read-Host "Press Enter to start, or type N to go back to the menu").Trim()
        if ($go -match '^[nN]') { continue menu }
        return $sel
    }
}

function Invoke-Main {
    $runStart = Get-Date

    # --- Must be elevated
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                 [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host "This script must be run as administrator." -ForegroundColor Red
        Write-Host "Close this window, right-click Windows PowerShell ISE and choose 'Run as administrator'." -ForegroundColor Red
        return 4
    }

    # --- Reopen a previous scan (-Resume / -ResumeFrom): no new scan, just the live page again
    if ($Resume -or $ResumeFrom) {
        if ($NoBrowser) { Write-Host "-Resume opens the live report page, so it cannot be used with -NoBrowser." -ForegroundColor Red; return 4 }
        $rf = Resolve-ResumeFile $ResumeFrom $OutputFolder
        if (-not $rf) { Write-Host "No saved scan found$(if ($ResumeFrom) { ' for ' + $ResumeFrom } else { ' in ' + $OutputFolder }). Run a scan first (scans from before version 2.7 cannot be reopened)." -ForegroundColor Red; return 4 }
        return (Invoke-Resume -StatePath $rf -Account $Credential)
    }

    # --- Work out the mode
    $chosen = @()
    if ($Local)                              { $chosen += 'Local' }
    if ($ComputerName -or $ComputerListFile) { $chosen += 'List' }
    if ($Domain)                             { $chosen += 'Domain' }
    if ($chosen.Count -gt 1) {
        Write-Host "Choose only one mode: -Local, -ComputerName/-ComputerListFile, or -Domain." -ForegroundColor Red
        return 4
    }

    $names = @($ComputerName); $listFile = $ComputerListFile
    $sb = $SearchBase; $serversOnlyFlag = [bool]$ServersOnly; $cred = $Credential; $days = $Days

    if ($chosen.Count -eq 1) { $mode = $chosen[0] }
    elseif ($NoMenu -or $NoBrowser -or -not [Environment]::UserInteractive) {
        $mode = 'Local'
        Write-Host "No mode given and the menu is off - checking this computer." -ForegroundColor Cyan
    }
    else {
        $sel = Show-RunMenu -Bound $ScriptBoundParams
        if (-not $sel) { Write-Host 'Cancelled. Nothing was checked.' -ForegroundColor Yellow; return 0 }
        if ($sel.ResumePath) { return (Invoke-Resume -StatePath $sel.ResumePath -Account $sel.Credential) }
        $mode = $sel.Mode; $names = @($sel.Names); $listFile = $sel.ListFile
        $sb = $sel.SearchBase; $serversOnlyFlag = $sel.ServersOnly; $days = $sel.Days; $cred = $sel.Credential
        if ($sel.SkipLogScan) { $script:SkipLogScan = [switch]$true }
    }

    # --- Check the log patterns are valid regular expressions
    foreach ($p in $Pattern) {
        try { [void][regex]::new($p) }
        catch {
            Write-Host "Invalid regular expression in -Pattern: '$p'. $($_.Exception.Message)" -ForegroundColor Red
            return 4
        }
    }

    # --- Output folder
    try {
        if (-not (Test-Path $OutputFolder)) {
            New-Item -Path $OutputFolder -ItemType Directory -Force -ErrorAction Stop | Out-Null
            Write-Host "Created folder $OutputFolder" -ForegroundColor Cyan
        }
    } catch {
        Write-Host "Could not create $OutputFolder : $($_.Exception.Message)" -ForegroundColor Red
        return 4
    }
    $stamp     = $runStart.ToString('yyyyMMdd_HHmm')
    $checkedAt = $runStart.ToString('yyyy-MM-dd HH:mm')
    $label     = if ($mode -eq 'Local') { "Local_$env:COMPUTERNAME" } else { $mode }
    $basePath  = Join-Path $OutputFolder ('IIS_Security_{0}_{1}' -f $label, $stamp)

    # --- Build the target list
    $targets = @()
    $scopeText = ''
    if ($mode -eq 'Local') {
        $targets   = @($env:COMPUTERNAME)
        $scopeText = "This computer ($env:COMPUTERNAME)"
    }
    elseif ($mode -eq 'List') {
        if ($listFile) {
            if (-not (Test-Path $listFile)) {
                Write-Host "Server list file not found: $listFile" -ForegroundColor Red
                return 4
            }
            $names += Get-Content $listFile | Where-Object { $_ -notmatch '^\s*#' } | ForEach-Object { $_ -split '[,;\s]+' }
        }
        $targets = @($names | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
        if ($targets.Count -eq 0) {
            Write-Host "No computer names were given. Use -ComputerName or -ComputerListFile." -ForegroundColor Red
            return 4
        }
        $scopeText = 'Named computers: ' + ($targets -join ', ')
    }
    else {
        try { Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false }
        catch {
            Write-Host "The ActiveDirectory module is not installed on this computer. See REQUIREMENTS in the script help, or use LIST mode." -ForegroundColor Red
            return 4
        }
        $filter = if ($serversOnlyFlag) { "Enabled -eq 'True' -and OperatingSystem -like '*Server*'" }
                  else                  { "Enabled -eq 'True' -and OperatingSystem -like '*Windows*'" }
        $adParams = @{ Filter = $filter; Properties = 'OperatingSystem','LastLogonDate','DNSHostName'; ErrorAction = 'Stop' }
        if ($sb)   { $adParams.SearchBase = $sb }
        if ($cred) { $adParams.Credential = $cred }
        try { $computers = @(Get-ADComputer @adParams) }
        catch {
            Write-Host "Could not read computers from Active Directory: $($_.Exception.Message)" -ForegroundColor Red
            return 4
        }
        if ($StaleDays -gt 0) {
            $cutoff = (Get-Date).AddDays(-$StaleDays)
            $computers = @($computers | Where-Object { $_.LastLogonDate -ge $cutoff })
        }
        $targets = @($computers | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
        if ($targets.Count -eq 0) {
            Write-Host "No matching computers were found in Active Directory." -ForegroundColor Red
            return 4
        }
        $scopeText = if ($serversOnlyFlag) { 'All enabled Windows Server computers in AD' } else { 'All enabled Windows computers in AD' }
        if ($sb) { $scopeText += " under $sb" }
        if ($StaleDays -gt 0) { $scopeText += " (logged on within $StaleDays days)" }
    }

    # --- Run the checks (one connection per computer does both checks)
    $all         = New-Object System.Collections.Generic.List[object]
    $unreachable = @()
    $SkipTempScan = [bool]$SkipLogScan   # the temp folder check is part of the log scan
    $argList     = @($days, $Pattern, $LogPath, $MaxHitsPerServer, [bool]$SkipLogScan, [bool]$SkipTempScan, $SinceDate.ToString('yyyy-MM-dd'))
    $whatText    = if ($SkipLogScan) { 'patch status' } else { "patch status, the last $days day(s) of IIS logs and the temp folder" }

    if ($mode -eq 'Local') {
        $localTargets = @($env:COMPUTERNAME); $remoteTargets = @()
    } else {
        $localTargets  = @($targets | Where-Object { Test-IsLocal $_ })
        $remoteTargets = @($targets | Where-Object { -not (Test-IsLocal $_) })
    }

    $spin = @('|', '/', '-', '\')

    if ($localTargets.Count -gt 0) {
        Write-Host "Checking $env:COMPUTERNAME ($whatText)..." -ForegroundColor Cyan
        $ps = [System.Management.Automation.PowerShell]::Create()
        [void]$ps.AddScript($RemoteBlock.ToString())
        [void]$ps.AddParameter('Days', $days).AddParameter('Patterns', $Pattern).AddParameter('LogPathOverride', $LogPath)
        [void]$ps.AddParameter('MaxHits', $MaxHitsPerServer).AddParameter('SkipLogScan', [bool]$SkipLogScan).AddParameter('SkipTempScan', [bool]$SkipTempScan).AddParameter('SinceDateText', $SinceDate.ToString('yyyy-MM-dd'))
        $async = $ps.BeginInvoke(); $frame = 0
        try {
            while (-not $async.AsyncWaitHandle.WaitOne(150)) {
                $frame = ($frame + 1) % $spin.Length
                Write-Progress -Id 1 -Activity ("Checking {0} {1}" -f $env:COMPUTERNAME, $spin[$frame]) -Status $whatText
            }
            $localOut = @($ps.EndInvoke($async))
            if ($ps.HadErrors) { Write-Host "Errors while checking this computer: $(($ps.Streams.Error | Select-Object -First 1).Exception.Message)" -ForegroundColor Yellow }
        }
        finally { Write-Progress -Id 1 -Activity 'Checking' -Completed; $ps.Dispose() }
        foreach ($o in $localOut) {
            $o | Add-Member -NotePropertyName Target -NotePropertyValue $localTargets[0] -Force
            $all.Add($o)
        }
    }
    if ($remoteTargets.Count -gt 0) {
        Write-Host "Checking $($remoteTargets.Count) computer(s) ($whatText), up to $ThrottleLimit at a time." -ForegroundColor Cyan
        $remoteErrors = @()
        $icParams = @{
            ComputerName  = $remoteTargets
            ScriptBlock   = $RemoteBlock
            ArgumentList  = $argList
            ThrottleLimit = $ThrottleLimit
            SessionOption = (New-PSSessionOption -OpenTimeout 30000)
            AsJob         = $true
        }
        if ($cred) { $icParams.Credential = $cred }
        $job = Invoke-Command @icParams
        $total = $remoteTargets.Count; $frame = 0; $clock = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            while ($true) {
                $kids = @($job.ChildJobs)
                $done = @($kids | Where-Object { $_.State -notin 'Running', 'NotStarted', 'Blocked' }).Count
                if ($kids.Count -gt 0 -and $done -ge $kids.Count) { break }
                if ($kids.Count -eq 0 -and $job.State -notin 'Running', 'NotStarted') { break }
                $frame = ($frame + 1) % $spin.Length
                Write-Progress -Id 1 -Activity ("Checking computers {0}" -f $spin[$frame]) `
                    -Status ("{0} of {1} finished ({2:mm\:ss} elapsed)" -f $done, $total, $clock.Elapsed) `
                    -PercentComplete ([Math]::Min(99, [int](100 * $done / $total)))
                Start-Sleep -Milliseconds 150
            }
        }
        finally {
            Write-Progress -Id 1 -Activity 'Checking computers' -Completed
            if ($job.State -eq 'Running') { Stop-Job -Job $job }
        }
        $jobFailures = @{}
        foreach ($c in $job.ChildJobs) {
            if ($c.State -eq 'Failed' -and $c.JobStateInfo.Reason) { $jobFailures["$($c.Location)"] = $c.JobStateInfo.Reason.Message }
        }
        $results = @(Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable remoteErrors)
        Remove-Job -Job $job -Force
        foreach ($o in $results) {
            $o | Add-Member -NotePropertyName Target -NotePropertyValue $o.PSComputerName -Force
            $all.Add($o)
        }

        $responded = @($all | Where-Object { $_.RecordType -eq 'Vuln' } | ForEach-Object { $_.Target })
        $unreachable = @(foreach ($t in $remoteTargets) {
            if ($t -notin $responded) {
                $msg = 'No response'
                if ($jobFailures.ContainsKey($t)) {
                    $msg = (($jobFailures[$t] -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1).Trim()
                } else {
                    $e = $remoteErrors | Where-Object {
                            ("$($_.TargetObject)" -eq $t) -or ($_.OriginInfo -and $_.OriginInfo.PSComputerName -eq $t) -or
                            ($_.Exception.Message -match [regex]::Escape($t))
                         } | Select-Object -First 1
                    if ($e) { $msg = (($e.Exception.Message -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1).Trim() }
                }
                [pscustomobject]@{ ComputerName = $t; Reason = $msg }
            }
        })
    }

    # ===================== PATCH STATUS =====================
    $State = @{
        Mode = $mode; Raw = [ordered]@{}; Unreach = [ordered]@{}; CheckedAt = $checkedAt; Info = $null; Title = ''
        L = $null; LogSkipped = [bool]$SkipLogScan; LogTabText = ''; LogTabClass = ''; LogSummary = ''; HitsCsvName = ''; RunStart = $runStart
        TempTabText = ''; TempTabClass = ''; TempSummary = ''
        HuntTabText = ''; HuntTabClass = ''; HuntSummary = ''; HuntCsvName = ''
        TempEnabled = (-not $SkipTempScan); TempRecords = [ordered]@{}; HtmlDetailLimit = $HtmlDetailLimit; TempCsvName = ''; SinceDate = $SinceDate.ToString('yyyy-MM-dd')
        Cred = $cred; Days = $days; Pattern = $Pattern; LogPath = $LogPath; MaxHits = $MaxHitsPerServer
        AllowPatch = (-not $NoPatch); IdleMinutes = $ServerIdleMinutes; MaxParallel = $MaxParallelActions; Jobs = @{}; Dirty = $false
        Method = $InstallMethod; CacheDir = (Join-Path $OutputFolder 'Updates'); Paths = (Get-ScanPaths $basePath)
    }
    foreach ($v in @($all | Where-Object { $_.RecordType -eq 'Vuln' })) { $State.Raw[[string]$v.Target] = $v }
    foreach ($u in $unreachable) { $State.Unreach[[string]$u.ComputerName] = $u }
    foreach ($tr in @($all | Where-Object { $_.RecordType -in 'TempFile', 'TempSummary', 'Finding' })) {
        $tk = [string]$tr.Target
        if (-not $State.TempRecords.Contains($tk)) { $State.TempRecords[$tk] = New-Object System.Collections.Generic.List[object] }
        $State.TempRecords[$tk].Add($tr)
    }
    $P = Get-PatchModel $State
    $report = $P.Report; $iisHosts = $P.IisHosts
    $patchSummary = $P.Summary

    # ===================== TEMP EXECUTABLES =====================
    $TM = $null; $HM = $null
    if (-not $SkipTempScan) {
        $TM = Get-TempModel -Records $all.ToArray() -Unreachable $unreachable
        $HM = Get-HuntModel -Records $all.ToArray() -Computers @($State.Raw.Values | Where-Object { $_.IISInstalled } | ForEach-Object { $_.ComputerName })
    }

    # ===================== LOG SCAN =====================
    $L = @{}
    if (-not $SkipLogScan) {
        $sumList = New-Object System.Collections.Generic.List[object]
        foreach ($s in @($all | Where-Object { $_.RecordType -eq 'Summary' })) { $sumList.Add($s) }
        foreach ($u in $unreachable) {
            $sumList.Add([pscustomobject]@{
                RecordType = 'Summary'; Target = $u.ComputerName; ComputerName = $u.ComputerName; Status = 'Unreachable'
                IISVersion = $null; LogDirectories = $null; FilesScanned = 0; MBScanned = 0
                HitCount = 0; HitsReturned = 0; Truncated = $false; Errors = $u.Reason
            })
        }
        $statusOrder = @{ 'Scanned' = 1; 'Scanned (with errors)' = 1; 'Error' = 2; 'No log directory found' = 3; 'Unreachable' = 4; 'IIS not installed' = 5 }
        $L.Summaries = @($sumList |
            Sort-Object @{ Expression = { [int]$_.HitCount }; Descending = $true },
                        @{ Expression = { $o = $statusOrder[$_.Status]; if ($o) { $o } else { 9 } } },
                        Target)
        $L.Hits       = @($all | Where-Object { $_.RecordType -eq 'Hit' } | Sort-Object TimestampUtc -Descending)
        $L.Scanned    = @($L.Summaries | Where-Object { $_.Status -like 'Scanned*' })
        $L.Unreach    = @($L.Summaries | Where-Object { $_.Status -eq 'Unreachable' })
        $L.Problems   = @($L.Summaries | Where-Object { $_.Status -in @('Error', 'No log directory found', 'Scanned (with errors)') })
        $L.WithHits   = @($L.Summaries | Where-Object { [int]$_.HitCount -gt 0 })
        $L.TotalHits  = [int](($L.Summaries | Measure-Object -Property HitCount -Sum).Sum)
        $L.TruncSrv   = @($L.Summaries | Where-Object { $_.Truncated -eq $true })
        $L.Success2xx = @($L.Hits | Where-Object { "$($_.HttpStatus)" -like '2*' })
        $L.Files      = [int](($L.Summaries | Measure-Object -Property FilesScanned -Sum).Sum)
        $L.MB         = [math]::Round([double](($L.Summaries | Measure-Object -Property MBScanned -Sum).Sum), 1)

        $hitsAll = $L.Hits
        $L.ByPattern = @(foreach ($p in (@($Pattern) + $LogExtraLabels)) {
            $rows = @($hitsAll | Where-Object { ($_.MatchedPatterns -split '; ') -contains $p })
            [pscustomobject]@{
                Pattern    = $p
                Hits       = $rows.Count
                Success2xx = @($rows | Where-Object { "$($_.HttpStatus)" -like '2*' }).Count
                Targets    = @($rows | ForEach-Object { $_.Target } | Sort-Object -Unique)
                Servers    = @($rows | ForEach-Object { $_.Target } | Sort-Object -Unique).Count
                ClientIPs  = @($rows | ForEach-Object { Get-HitClient $_ } | Where-Object { $_ } | Sort-Object -Unique).Count
            }
        })
        $L.ByIp = @($hitsAll |
            Group-Object -Property { $c = Get-HitClient $_; if ($c) { $c } else { '(not logged)' } } |
            Sort-Object Count -Descending |
            Select-Object -First 25 |
            ForEach-Object {
                $times = @($_.Group | Where-Object { $_.TimestampUtc } | ForEach-Object { $_.TimestampUtc } | Sort-Object)
                $via   = @($_.Group | Where-Object { $_.ClientIP -and $_.ClientIP -ne $_.RealClientIP -and $_.RealClientIP } | ForEach-Object { $_.ClientIP } | Sort-Object -Unique)
                [pscustomobject]@{
                    ClientIP     = $_.Name
                    Via          = ($via -join ', ')
                    Hits         = $_.Count
                    Success2xx   = @($_.Group | Where-Object { "$($_.HttpStatus)" -like '2*' }).Count
                    FirstSeenUtc = $times | Select-Object -First 1
                    LastSeenUtc  = $times | Select-Object -Last 1
                    Targets      = @($_.Group | ForEach-Object { $_.Target } | Sort-Object -Unique)
                    Patterns     = (@($_.Group | ForEach-Object { $_.MatchedPatterns -split '; ' } | Sort-Object -Unique) -join '; ')
                }
            })

        if ($L.TotalHits -gt 0) {
            $L.VerdictClass = 'bad'
            $L.VerdictText  = "Suspicious patterns found: $($L.TotalHits) matching log line(s) on $($L.WithHits.Count) server(s)" +
                              $(if ($L.Success2xx.Count -gt 0) { ", including $($L.Success2xx.Count) that returned a 2xx (successful) response" } else { '' }) +
                              '. Review the detail below and the full CSV.'
            $logTabText = "$($L.TotalHits) match(es)"; $logTabClass = 'bad'
        }
        elseif ($L.Unreach.Count -gt 0 -or $L.Problems.Count -gt 0) {
            $L.VerdictClass = 'warn'
            $L.VerdictText  = "No matches on the servers that were scanned, but $($L.Unreach.Count + $L.Problems.Count) server(s) could not be fully scanned. See Server status."
            $logTabText = 'Incomplete'; $logTabClass = 'warn'
        }
        elseif ($L.Scanned.Count -eq 0) {
            $L.VerdictClass = 'neutral'
            $L.VerdictText  = 'No IIS servers were found to scan.'
            $logTabText = 'No IIS found'; $logTabClass = 'neutral'
        }
        else {
            $L.VerdictClass = 'good'
            $L.VerdictText  = "No matches found on $($L.Scanned.Count) IIS server(s) in the last $days day(s)."
            $logTabText = 'No matches'; $logTabClass = 'good'
        }
        $logSummary = $L.VerdictText
    }
    else {
        $logTabText = 'Skipped'; $logTabClass = 'neutral'
        $logSummary = 'The log scan was skipped (-SkipLogScan).'
    }

    # --- Show on screen
    Write-Host ""
    Write-Host "===== PATCH STATUS =====" -ForegroundColor Cyan
    if ($mode -eq 'Local') {
        $r = $report[0]
        $color = @{ 'VULNERABLE'='Red'; 'RESTART REQUIRED'='Yellow'; 'REVIEW'='Yellow'; 'OK'='Green'; 'IIS NOT INSTALLED'='Green' }[$r.OverallStatus]
        Write-Host "$($r.ComputerName) ($($r.OSName) $($r.OSVersion)) : $($r.OverallStatus)" -ForegroundColor $color
        if ($r.OverallStatus -ne 'IIS NOT INSTALLED') {
            $r | Select-Object OSBuild, IISVersion, W3SVC, IIS2Bleed_Status, NemesIIS_Status, PendingReboot | Format-List | Out-Host
        }
    }
    else {
        if ($iisHosts.Count -gt 0) {
            $iisHosts | Format-Table ComputerName, OverallStatus, OSName, OSVersion, OSBuild, IISVersion, IIS2Bleed_Status, NemesIIS_Status -AutoSize | Out-Host
        }
        Write-Host $patchSummary
    }
    Write-Host ""
    Write-Host "===== LOG SCAN =====" -ForegroundColor Cyan
    if (-not $SkipLogScan) {
        $logIis = @($L.Summaries | Where-Object { $_.Status -ne 'IIS not installed' })
        if ($logIis.Count -gt 0) {
            $logIis | Format-Table -AutoSize Target, Status, @{ n = 'Matches'; e = { $_.HitCount } }, FilesScanned, MBScanned | Out-Host
        }
        $lc = switch ($L.VerdictClass) { 'bad' { 'Red' } 'warn' { 'Yellow' } default { 'Green' } }
        Write-Host $L.VerdictText -ForegroundColor $lc
    } else {
        Write-Host $logSummary
    }

    Write-Host ""
    Write-Host "===== TEMP FILES (%SystemRoot%\Temp) =====" -ForegroundColor Cyan
    if ($TM) {
        $tmpShow = @($TM.Summaries | Where-Object { $_.Status -ne 'IIS not installed' })
        if ($tmpShow.Count -gt 0) {
            $tmpShow | Format-Table -AutoSize @{ n = 'Computer'; e = { $_.Target } }, Status, @{ n = 'Files found'; e = { $_.FilesFound } }, @{ n = 'Unsigned / invalid'; e = { $_.Unsigned } } | Out-Host
        }
        $tc = switch ($TM.VerdictClass) { 'bad' { 'Red' } 'warn' { 'Yellow' } default { 'Green' } }
        Write-Host $TM.VerdictText -ForegroundColor $tc
        foreach ($tf in @($TM.Unsigned | Select-Object -First 15)) { Write-Host ("  {0}: {1} [{2}] sha256 {3}" -f $tf.Target, $tf.Path, $tf.SignatureStatus, $tf.Sha256) -ForegroundColor Red }
        if ($TM.Unsigned.Count -gt 15) { Write-Host "  ... and $($TM.Unsigned.Count - 15) more (see the report and CSV)." -ForegroundColor Red }
    } else {
        Write-Host 'The temp files check was skipped.'
    }

    Write-Host ""
    Write-Host "===== HUNT (other NemesIIS / IIS2Bleed indicators) =====" -ForegroundColor Cyan
    if ($HM) {
        $hc = switch ($HM.VerdictClass) { 'bad' { 'Red' } 'warn' { 'Yellow' } default { 'Green' } }
        Write-Host $HM.VerdictText -ForegroundColor $hc
        foreach ($hf in @($HM.Findings | Where-Object { $_.Severity -eq 'High' } | Select-Object -First 15)) {
            Write-Host ("  {0}: {1}: {2}" -f $hf.Target, $hf.Check, $hf.Subject) -ForegroundColor Red
        }
        if ($HM.High -gt 15) { Write-Host "  ... and $($HM.High - 15) more high findings (see the report and CSV)." -ForegroundColor Red }
    } else {
        Write-Host 'The hunt checks were skipped.'
    }

    # --- Save CSV files
    $patchCsv   = $basePath + '_PatchStatus.csv'
    $hitsCsv    = $basePath + '_LogHits.csv'
    $serversCsv = $basePath + '_LogServers.csv'
    $unrCsv     = $basePath + '_Unreachable.csv'
    $tempCsv    = $basePath + '_TempFiles.csv'
    $huntCsv    = $basePath + '_Hunt.csv'
    $htmlPath   = $basePath + '.html'

    $report | Export-Csv $patchCsv -NoTypeInformation -Encoding UTF8
    if ($unreachable.Count -gt 0) { $unreachable | Export-Csv $unrCsv -NoTypeInformation -Encoding UTF8 }
    $huntColumns = 'Target', 'ComputerName', 'Severity', 'Check', 'Subject', 'Detail', 'TimeUtc'
    if ($HM) {
        if ($HM.Findings.Count -gt 0) {
            $HM.Findings | Select-Object $huntColumns | Protect-CsvRow | Export-Csv -LiteralPath $huntCsv -NoTypeInformation -Encoding UTF8
        } else {
            Set-Content -LiteralPath $huntCsv -Value ('"' + ($huntColumns -join '","') + '"') -Encoding UTF8
        }
    }
    if ($TM) {
        $tempColumns = 'Target', 'ComputerName', 'Path', 'Kind', 'Artifact', 'SizeKB', 'CreatedUtc', 'ModifiedUtc', 'SignatureStatus', 'Signer', 'Company', 'Product', 'FileVersion', 'Sha256'
        if ($TM.Files.Count -gt 0) {
            $TM.Files | Select-Object $tempColumns | Protect-CsvRow | Export-Csv -LiteralPath $tempCsv -NoTypeInformation -Encoding UTF8
        } else {
            Set-Content -LiteralPath $tempCsv -Value ('"' + ($tempColumns -join '","') + '"') -Encoding UTF8
        }
    }
    if (-not $SkipLogScan) {
        $hitColumns    = 'Target', 'ComputerName', 'TimestampUtc', 'ClientIP', 'ForwardedFor', 'RealClientIP', 'Method', 'UriStem', 'UriQuery', 'HttpStatus',
                         'Username', 'UserAgent', 'Referer', 'ServerIP', 'Port', 'HostHeader', 'SiteLogFolder',
                         'MatchedPatterns', 'LogFile', 'LineNumber', 'RawLine'
        $serverColumns = 'Target', 'ComputerName', 'Status', 'IISVersion', 'LogDirectories', 'FilesScanned', 'MBScanned',
                         'HitCount', 'HitsReturned', 'Truncated', 'Errors'
        if ($L.Hits.Count -gt 0) {
            $L.Hits | Select-Object $hitColumns | Protect-CsvRow | Export-Csv -LiteralPath $hitsCsv -NoTypeInformation -Encoding UTF8
        } else {
            Set-Content -LiteralPath $hitsCsv -Value ('"' + ($hitColumns -join '","') + '"') -Encoding UTF8
        }
        $L.Summaries | Select-Object $serverColumns | Protect-CsvRow | Export-Csv -LiteralPath $serversCsv -NoTypeInformation -Encoding UTF8
    }

    # --- Build the HTML report (one page: all-servers summary, then one collapsed section per computer)
    $duration = (Get-Date) - $runStart
    $State.Info = [ordered]@{
        'Run at'         = "$checkedAt (took $([int][math]::Floor($duration.TotalMinutes))m $($duration.Seconds)s)"
        'Run from'       = "$env:COMPUTERNAME as $env:USERDOMAIN\$env:USERNAME"
        'Script version' = $ScriptVersion
        'Mode'           = $mode
        'Scope'          = $scopeText
    }

    $State.Title       = if ($mode -eq 'Local') { "IIS Security Check - $env:COMPUTERNAME" } else { "IIS Security Check - $mode scan" }
    $State.L           = if ($SkipLogScan) { $null } else { $L }
    $State.HitsCsvName = Split-Path $hitsCsv -Leaf
    $State.LogTabText  = $logTabText
    $State.LogTabClass = $logTabClass
    $State.LogSummary  = $logSummary
    if ($TM) {
        $State.TempCsvName = Split-Path $tempCsv -Leaf
        $State.HuntCsvName = Split-Path $huntCsv -Leaf
    } else {
        $State.TempTabText  = 'Skipped'
        $State.TempTabClass = 'neutral'
        $State.TempSummary  = 'The temp files check was skipped.'
        $State.HuntTabText  = 'Skipped'
        $State.HuntTabClass = 'neutral'
        $State.HuntSummary  = 'The hunt checks were skipped.'
    }
    $html = New-ReportPage -State $State -Live $false
    [System.IO.File]::WriteAllText($htmlPath, $html, (New-Object System.Text.UTF8Encoding($true)))
    $stateSaved = Save-ScanState $State

    Write-Host "`nResults saved to $OutputFolder :" -ForegroundColor Cyan
    Write-Host "  $(Split-Path $htmlPath -Leaf)   (report)"
    Write-Host "  $(Split-Path $patchCsv -Leaf)"
    if ($TM) { Write-Host "  $(Split-Path $tempCsv -Leaf)"; Write-Host "  $(Split-Path $huntCsv -Leaf)" }
    if (-not $SkipLogScan) {
        Write-Host "  $(Split-Path $hitsCsv -Leaf)"
        Write-Host "  $(Split-Path $serversCsv -Leaf)"
    }
    if ($unreachable.Count -gt 0) { Write-Host "  $(Split-Path $unrCsv -Leaf)" -ForegroundColor Yellow }
    if ($stateSaved) { Write-Host "  $(Split-Path $State.Paths.State -Leaf)   (scan data: reopen the live page later with -Resume)" }

    if (-not $NoBrowser) {
        $served = $false
        if (-not $StaticReport -and [Environment]::UserInteractive) { $served = Invoke-ReportServer -State $State }
        if ($served) {
            if ($State.Dirty) {
                # Save the final state after Refresh / Install updates / Restart actions.
                Update-SavedOutputs $State
                Write-Host "Updated the saved report and $(Split-Path $patchCsv -Leaf) with the latest status." -ForegroundColor Cyan
            }
        }
        else {
            if (-not $StaticReport -and [Environment]::UserInteractive) { Write-Host "Could not start the live report (no free local port); opening the saved file instead." -ForegroundColor Yellow }
            $browser = Open-HtmlReport $htmlPath
            if ($browser) { Write-Host "Opened the report in $browser." -ForegroundColor Cyan }
            else { Write-Host "Could not open a browser. Open this file manually: $htmlPath" -ForegroundColor Yellow }
        }
    }

    # --- Exit code
    return (Get-ScanExitCode $State)
}
#endregion

$exitCode = Invoke-Main | Select-Object -Last 1
if (-not $psISE) { exit $exitCode }   # In ISE, do not exit (it could close the ISE window)
