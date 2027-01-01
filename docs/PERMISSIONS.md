# Permissions: what the security-baseline-scanner needs

The scanner reads the **local computer**. It needs no domain account and opens no
connection to any other computer. It only reads. Run it **elevated** (as local administrator); the table follows the code
and has not yet been verified on a live computer.

| Data | Source | Right needed | Without the right |
| --- | --- | --- | --- |
| Registry settings (most of the catalog) | `HKLM`, 64-bit view | read access; most policy keys are readable by every user | the value is "not assessable" with the key |
| User settings (`hive: User`) | `HKU\<SID>` of the user profiles that are **loaded** | administrator (to see other users' hives) | "not assessable". Profiles that are not loaded are never loaded by the scanner |
| Account policy, security options, user rights | `secedit.exe /export` into a temporary folder that only the current user and SYSTEM can open; deleted afterwards | administrator | "not assessable" for all settings of these kinds |
| Advanced audit policy | `AuditQuerySystemPolicy` (advapi32), with the security privilege enabled for the process | administrator | "not assessable" for the audit settings |
| Installed server roles (for the role variants of CIS) | existence of the service key (`W3SVC`, `vmms`, `adfssrv`, `WINS`, `CertSvc`) | read access | the role counts as not installed |
| Computer, operating system, domain membership | registry, `NetGetJoinInformation` | none | role and release are taken from the product type and build |

Without elevation the scanner still runs, says so in `metadata.elevated` and `collectionWarnings`, and reports what it could not read as
"not assessable" instead of guessing. When fewer than half of the settings could be read the file gets no grade and the exit code is 3.

What the scan leaves behind: a short-lived `secedit` process and a temporary folder (removed after the run; a warning names it if it cannot be
removed), and the findings file in the output folder (restricted to the current user). It starts no service, changes no registry value and no
policy. Security monitoring may log the `secedit` call and the registry reads: tell the SOC before the first run.
