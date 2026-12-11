# IIS_Security_Check
A single PowerShell script that checks Windows servers running Microsoft IIS for the December 2026 **NemesIIS (CVE-2026-142748)** and **IIS2Bleed (CVE-2026-145705)** fixes, and scans IIS logs, the Windows temp folder and other indicators for signs of compromise. It produces one HTML report with two tabs (Patch status and Scanning), plus CSV files
