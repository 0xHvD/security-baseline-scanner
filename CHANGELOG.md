# Changelog

All notable changes to the Security Scanner. The version is set in `Directory.Build.props`.

## Unreleased

### Export as a drop-down list

- The dashboard has one drop-down list for the export instead of one button per format.

### No leftovers of earlier versions

- The schema describes only the current findings file: the layouts 1.x and 3.x, the former tool names and the profiles Basic and Advanced are removed.
  The dashboard no longer reads the older storage keys of the manual review.

### New look of the dashboard

- Fir green, yellow and light blue surfaces with rounded corners replace the violet and magenta look, the black frames and the colour bar at the top.
- Severity has its own scale: critical (crimson), high (red), medium (orange), low (blue). Red and orange are only used for ratings.
- The ring of the index has the colour of the grade. Status marks are round. DM Mono is only used for ids and technical values.
- The kinds of implementation have new colours.

### Documentation

- All pages are in English. `docs/GPO-BASELINE.md` describes the fields of a catalog. Internal notes are no longer part of the repository.

### Head of the dashboard

- The name of the check stands only once in the head, when title and badge are the same. A click on it leads to the overview.

### Dashboard on narrow screens

- Wide tables scroll inside their box and long names break, so the page itself no longer runs over the edge of the screen.

### CIS Windows Server 2019 for domains

- New catalog `cis-server2019` (CIS Microsoft Windows Server 2019 Benchmark v5.0.1, 418 settings, two of them manual) for domain controllers and
  member servers. A server outside a domain still gets `cis-server2019-standalone`. Before, a member server got the stand-alone benchmark and a domain controller none.

### Defender on computers with Intune

- A computer that is enrolled in MDM gets the new catalog `cis-defender-intune` (CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.1,
  55 settings, one of them manual) in place of `cis-defender`. **Not tested on a live computer with Intune yet**.
- Every attack surface reduction rule from Intune is a setting of its own.
- On a computer with MDM the scanner reads a Defender setting at the place of the Group Policies and at the one of Intune, for every catalog. When the two differ or one
  cannot be read, the value that Defender itself reports (`MSFT_MpPreference`) decides. Without an answer a setting is "not assessable" when the result depends on it.

### Corrected CIS catalogs

- "Join Microsoft MAPS" of Windows 7 and 8.1 is also met by the value 0, as the benchmark says. Before, only a missing value was right.

- The remotely accessible registry paths (2.3.10.8 and 2.3.10.9 of the CIS benchmarks for Windows Server 2019, 2022 and 2025) expect the paths of
  the certification authority and of WINS only on a server with this role. Before, every server without them was reported as a deviation. A server that has both
  roles is still reported.
- The warning level of the security log (18.5.11, on clients 18.5.12) is now in the area "Event logs" with severity Medium (before: "System", Low).
- `extract_baseline_cis_pdf.py --ad-scope` makes the catalogs of the ad-security-scanner.

### Removed

- Code that nothing calls any more is removed (the Group Policy resolution and other parts that only the ad-security-scanner uses, unused parser helpers). The findings files and the dashboards do not change.

### Licenses

- New `THIRD-PARTY-LICENSES.md` with the attributions and terms of the catalogs (non-commercial use only) and requests to the
  owners of the rights.

### Dashboard only

- A run writes the dashboard as HTML (`.html`), its content in a machine-readable form (`.md`) and the findings file (`.json`).
  **The report (`-Report.html`) and the technical appendix (`-Appendix.html`, `-Anhang.html`) are removed.** The findings file keeps its format.
- `--customer` and `--author` are shown in the dashboard. `--no-report` writes the findings file only, as before.
- **New file names:** `security-baseline_<computer>_<os>_<yyyyMMdd-HHmm>` with `.json`, `.html` and `.md`, in local time. `--output name` writes `name.json`, `name.html` and `name.md`.
- A run refuses an `--output` that would overwrite one of its input files.

### Start and documentation

- The interactive start shows the name of the scanner as a large logo. The console is switched to UTF-8 for it, so frames and umlauts no longer depend on the
  code page; the variable `ADSECSCAN_ASCII` gives a plain heading.
- New `HOW-TO.md`: every option with examples, all baseline ids, the exit codes and typical tasks. The `README.md` is rewritten.
- `data/sample-exceptions.json` names a setting of `cis-server2022`; its former ids did not exist in this scanner.

### New name: security-baseline-scanner

- The scanner is now called `security-baseline-scanner` (before: Baseline-Security Scanner): the program, the file names, `metadata.tool.name` and `reportContent.filePrefix`.
  `metadata.tool.product` is now `Security Scanner`.
- The report, the appendix and the dashboard have no logo, company or contact data any more. The namespace of the XML exports starts with `urn:ad-security-scanner:`.

### Report, appendix and dashboard; a scanner of its own

- Every scan now writes the report, the technical appendix and the dashboard (HTML) next to the findings file. New options `--customer`, `--author`
  and `--no-report`. A document that cannot be written leaves the findings file in place and gives exit code 1. A separate report renderer is not needed.
- The AD-Security Scanner is now a project of its own. Its code, tests, texts, seeds and docs are removed here; `ADSecurityScanner.Core` keeps only the parts
  this scanner uses. The findings file does not change.

### Explanations of the baseline settings

- New tests: a catalog has an explanation for every setting unless it is listed as open, and every explanation has a complete German text. The list of
  values (`values`) of an explanation is optional.
- Every setting of the CIS catalogs for Windows 10, 11 and Server and of `cis-defender` has an explanation in German and English (119 new texts, among
  them the settings of the Microsoft baselines outside Internet Explorer).
- 15 explanations now fit baselines that ask for opposite values, for example PowerShell logging (Windows 7 and 8.1) or `AllowCustomSSPsAPs`. The value of
  `microsoft-server2025-ms` for the latter (allowed) is the one of the Microsoft package.
- Every setting of the Microsoft catalogs has an explanation (130 new texts for Internet Explorer: security zones, restrictions per process, encryption).
  They say where the settings still count: in the Internet Explorer mode of Edge and in programs that embed its component.
- Every setting of `cis-chrome` has an explanation (117 settings). The text of the third-party storage partitioning says that the value "Block" switches the
  separation off; the CIS document describes it the other way round.
- Every setting of `cis-edge` has an explanation (147 settings). 55 of them have the same policy in Chrome and share its text, adapted to Edge.
- Every setting of `cis-firefox-esr` and `cis-firefox102` has an explanation (118 settings). For three settings of Firefox 102 the text names a problem of
  the CIS document: the upper limit TLS 1.2, `app.shield.optoutstudies.enabled = true` and `browser.contentblocking.category = true`.
- The settings of `cis-office` that apply to all Office programs have an explanation (108 settings), among them the 60 restrictions of the web component
  for Excel, Outlook, PowerPoint and Word.
- The settings of `cis-office` for Excel, Word, PowerPoint, Access and Publisher have an explanation (113 settings): macros, add-ins, Protected View,
  blocked file types and data exchange.
- The settings of `cis-office` for Outlook have an explanation (66 settings). With this, all settings of the Office baseline are explained.
- All settings of `bsi-win10` have an explanation (126 settings): event logs with what each one records and what it is useful for, auditing of registry keys,
  firmware and security chip, PowerShell and Windows Script Host.
- All settings of `cis-win7` and `cis-win81` have an explanation (55 settings): EMET, LAPS, BitLocker with PIN and hardware encryption, old services.
- All settings of `cis-winxp` have an explanation (104 settings): services, firewall profiles, audit policy and event logs. If the benchmark gives no value,
  the text says that the company decides, and what speaks for and against it.
- With this, every setting of every baseline has an explanation in German and English.
- The explanations of the passwords, logons, user rights and network protocols are rewritten: they name the technology, the attack and
  the effect of the recommended setting. The text of the user right "Synchronize directory service data" no longer claims that it permits
  DCSync, and the value table of the SAM password methods shows the right values.
- The explanations of the audit policy, Microsoft Defender, the attack surface reduction rules, the firewall, the event logs and
  virtualization-based security are rewritten. Every attack surface reduction rule has a text of its own. The event numbers of
  "Account Lockout" (4625, not 4740) and "Sensitive Privilege Use" (4673 and 4674, not 4672) are corrected.
- The explanations of printing, Remote Desktop, WinRM, the network stack, system services and updates are rewritten. For every service
  the text says what it does, how attackers misuse it and who needs an exception.
- The explanations of the Windows components are rewritten: App Installer, Windows Sandbox, Windows Search, the Microsoft Store,
  network discovery, Windows Connect Now and the settings about data that Windows sends to Microsoft.
- The explanations of BitLocker, Application Guard, SMB, Windows LAPS, SmartScreen, power management and the remaining Windows settings
  are rewritten. This completes the rework: all 1818 settings of all baselines have a German and an English explanation.
- The reference runs of the Baseline-Security Scanner are written again; no entry in them has `explanation: null` any more.

### Baseline-Security Scanner: version of Windows 10

- The findings file names the feature update of Windows 10 as well (1507 to 22H2, for example 1809): new optional field `scannerData.os.featureRelease`, for
  Windows 10 and 11; the schema is changed in both repositories. `windows11Release` stays as it is. Windows 11 21H2 (build 22000) is known by name.
  All baseline reference runs are regenerated.

### Baseline-Security Scanner: Microsoft Defender Antivirus

- New application catalog `cis-defender` (CIS Microsoft Defender Antivirus Benchmark v1.0.1, ids `CISDEF-…`, 59 settings: L1 55, L2 4, none manual) for
  Windows 10, 11, Server 2019, 2022 and 2025. The areas are the subchapters of the benchmark; the weight has its own list of words.
- Defender is found, read only, by its service `WinDefend`; the version is the one of the platform (`InstallLocation`), else of the engine. It is not
  assessed in passive mode or when the Windows Security Center names another active antivirus: the chapter says why. It is the last application.
- Defender is checked only next to a CIS baseline of the system. Next to a Microsoft or BSI baseline the chapter says how many Defender settings that
  baseline has itself. A catalog of another source given with `--catalog` is always checked.
- Defender that is switched off no longer gets a good grade. When its service is disabled, the policy `DisableAntiSpyware` or `DisableAntiVirus` is in force,
  or Defender reports that it is off, every Defender policy with the expected value counts as a deviation: in `cis-defender` and in a baseline of the system
  with Defender policies (Microsoft, BSI). The note and the recommendation name the cause. Not in passive mode or next to another active antivirus.
- `windowsVersions` of an application catalog now counts. Extractor: "N or higher" becomes `ge N`; a recommendation directly below a higher heading gets
  that heading as its area. The other catalogs build unchanged.
- Simulation: `seed-windows11.json` and `seed-server2022-member.json` have Defender, `seed-server2022-dc.json` has it in passive mode; the seeds know
  `antivirus` and `defenderEnabled`. Reference runs `baseline-win11-cis-*`, `baseline-win11-microsoft-25h2-*` and `baseline-server2022-*` regenerated. The schema is unchanged.
- The GP-Pack Browser is dropped.

### Baseline-Security Scanner: Microsoft Edge

- New application catalog `cis-edge` (CIS Microsoft Edge Benchmark v5.0.1, ids `CISEDGE-…`, 147 settings: L1 103, L2 44; one manual,
  `ExtensionSettings`). Areas are the chapters of the benchmark (Microsoft Edge, Microsoft Edge Update), `section` the category of the template.
- Edge is found, read only, by Microsoft Edge Update (`EdgeUpdate\Clients\{56EB18F8-…}:pv`, both registry views), else by `Edge\BLBeacon:version`.
  Applications are checked in the order Office, Edge, Chrome, Firefox.
- The benchmark checks computer policies only, and so does the scanner. When a computer policy of Edge is missing, the scanner reads the same policy
  below HKEY_CURRENT_USER of the loaded profiles and names it in the note of the result (Edge applies it to those users); the rating follows the
  computer policy. The lead of the chapter says so.
- Extractor: "any REG_DWORD value except N" becomes `ne N`; corrections of the benchmark: 1.4.1, 1.78, 1.85 and 1.131 are list policies whose audit
  names a value the list never writes, so they are checked by their first entry. SmartScreen, the HTTPS warning page, process isolation and code
  integrity weigh high. The name of the benchmark drops a trailing dot of the file name (`…v1.0.0.ARCHIVE.pdf`). The other catalogs build unchanged.
- No check of the system catalogs reads a policy of the Chromium Edge; the thematic overlaps (Windows SmartScreen, the old Edge, the Internet Explorer
  zones that the Internet Explorer mode uses) are left out.
- Simulation: `seed-windows11.json` has Edge 131 and one Edge user policy; reference runs `baseline-win11-*` regenerated. The schema already knew
  `microsoft-edge`; the renderer needed no change (a test covers an Edge chapter).

### Baseline-Security Scanner: Mozilla Firefox 102 ESR (about:config)

- New application catalog `cis-firefox102` (CIS Mozilla Firefox 102 ESR Benchmark v1.0.0, archived, ids `CISFF102-…`, 63 settings from 52
  recommendations, 7 manual). Its settings are about:config preferences: new group `Preference` and new collector `firefox-prefs`.
- New catalog field `maximumVersion` next to `minimumVersion`, compared up to the places it names (`102` covers 102.0 to 102.15.1). Every Firefox is
  checked against one catalog only: 102.x against `cis-firefox102`, every other version from 60 against `cis-firefox-esr`.
- The collector reads, without changing anything, the files of `defaults\pref` in the installation folder, the autoconfig file they name (mozilla.cfg,
  also when obscured by `general.config.obscure_value`) and prefs.js and user.js of every Firefox profile of every Windows user profile. The value in force
  follows Firefox: `lockPref` > `pref()` of the autoconfig file > the user value of the profile > a default value. Names are case-sensitive. Without an
  enforced value the worst profile decides; a value of the wrong type (a text where a boolean is expected) deviates. Implementation: locked or set by the
  autoconfig file = local policy, set in the profile = local setting, set by nothing = default.
- Extractor: `--preferences` reads the `lockPref()` lines of the remediation, `--maximum-version`; corrections of the benchmark: the names of 3.1 and
  6.13 (wrong capital letter), 6.3 and 6.10 manual (the value contradicts the title, or has the wrong type).
- Contract: `setting.source.collector` allows `firefox-prefs` (schema and renderer copy, `Schema.md`). Four new values of `implementation.basis`.
- Simulation: `seed-windows10-22h2.json` has Firefox 102 ESR with a mozilla.cfg and two profiles (`firefoxPrefs` in the seed); new reference runs
  `baseline-win10-cis-*`. All baseline reference runs regenerated (several were older than their catalogs); the regenerate function of the README
  had the language and the name swapped.

### Fixes: wrong ratings, anonymization and the Windows collectors

- Baselines (all scanners): "at most n" no longer accepts "no limit". `MaximumPasswordAge` -1 or 0 (passwords never expire), and 0 for the session and
  screen saver time limits, deviate now. A lockout duration of -1 or 0 (until an administrator unlocks the account) meets "15 minutes or more".
- Baselines: the built-in guest and administrator accounts count as renamed only when the name is not the default name of another Windows language
  (`Gast`, `Invité`, `Administrateur`, ...).
- `--anonymize` of the Baseline-Security Scanner also hides the computer and domain name inside values, notes, reasons of exceptions and warnings, and
  the SIDs of Microsoft Entra accounts. The names of the Group Policy objects are replaced in one pass.
- Audit policy on Windows: the result of `AuditQuerySystemPolicy` is read as one byte (BOOLEAN), so a failed call no longer looks like a success.
- Legacy collector: the time limit of `secedit` works, and a temporary folder that cannot be deleted is reported.
- Directory permissions: write access to the property sets Membership, User-Account-Restrictions and Public-Information counts as control.

### Baseline-Security Scanner: Google Chrome and Mozilla Firefox

- New application catalogs `cis-chrome` (CIS Google Chrome Benchmark v3.0.0, archived, ids `CISCHR-…`, 118 settings, 16 manual) and
  `cis-firefox-esr` (CIS Mozilla Firefox ESR GPO Benchmark v1.0.1, ids `CISFF-…`, 55 settings, all automated, `minimumVersion` 60). Both are checked
  in addition to the baseline of the system, like Office.
- Detection, read only: Chrome by Google Update (`…\Google\Update\Clients\{8A69D345-…}:pv`, both registry views) or its uninstall entry;
  Firefox by `…\Mozilla\Mozilla Firefox[ ESR]:CurrentVersion` (both views), which gives version, platform and channel (`ESR`, `Release`). The
  Firefox entry of `applicationBaselines` writes `platform` and `channel`; no change of the schema.
- New catalog field `archived` (`LocalCatalog.Archived`): the lead of the chapter says that the benchmark is archived and does not check the
  policies of newer versions (Chrome).
- `tools/extract_baseline_cis_pdf.py --application <id>` builds the catalog of an application: `scope` application, `--minimum-version`,
  `--archived`, areas and sections from the table of contents (`--area-level`, `--area`), a weight from words of the title, and `CORRECTIONS` for
  two errors of the PDFs (Firefox 1.1.19.2 names the key of Tracking Protection instead of `Proxy:Locked`; Chrome 1.26 leaves "Google" out of the
  path). The catalogs of the systems are unchanged.
- Simulation: `seed-windows11.json` also has Chrome 131 and Firefox ESR 128; its values are only added, the reference runs `baseline-win11-*`
  carry three applications.

### Baseline-Security Scanner: several applications next to the baseline of the system

- Applications are no longer fixed to Microsoft Office: every application with a detector (`IApplicationDetector`, `ApplicationDetectors.Builtin`)
  is checked against the first of its catalogs that covers the installation (`LocalCatalog.Applications`): Office, and since the entry above
  Google Chrome and Mozilla Firefox.
- Catalog field `minimumVersion` (application catalogs only): the oldest version a catalog is written for. A `--catalog` file that names an
  `application` is used for that application and is no baseline of the system.
- New options `--skip-app <id>` (may be given several times) and `--no-apps`; `--no-office` is short for `--skip-app microsoft-office`. An unknown
  id is an invalid command line (exit code 2).
- Contract: in `applicationBaselines[].installation` only `product` and `version` are required, the Office fields are optional; `id` is one of
  `microsoft-office`, `microsoft-defender-antivirus`, `microsoft-edge`, `google-chrome`, `mozilla-firefox`. The findings files of Office runs are
  unchanged byte for byte apart from the timestamps. Renderer: one dashboard page per application (`#/office`, `#/app-<id>`), areas of other
  applications are labelled "area" instead of "application"; schema copy and `Schema.md` updated.
- `tools/extract_baseline_cis_pdf.py` reads the benchmarks of Google Chrome: the sentence "registry location which should be set to N[ or M]:"
  (numbers, text, `*`, a hexadecimal value, "any value except N", "should NOT be set to X"), a list policy that must be empty ("This registry path
  will not exist if it is set to Disabled": value `1` not configured), lists the organization fills (manual), the "ARCHIVED" watermark, and texts
  without trailing spaces at the line ends. CIS Google Chrome v3.0.0: 118 recommendations, 102 automated (before: none). The catalogs of the
  systems are unchanged (all ten rebuilt and compared). Checks in `tools/test_extract_baseline_cis_pdf.py`.

### Baseline-Security Scanner: Windows 7, 8.1 and XP (archived CIS benchmarks)

- New built-in catalogs `cis-win7` (CIS Microsoft Windows 7 Workstation Benchmark v3.2.0, ids `CISW7-…`, 408 settings, 18 manual) and `cis-winxp`
  (CIS Microsoft Windows XP Benchmark v3.1.0, ids `CISXP-…`, 249 settings, 97 manual, 93 of them manual in the benchmark itself).
- New built-in catalog `cis-win81` (CIS Microsoft Windows 8.1 Workstation Benchmark v2.4.0, ids `CISW81-…`, 448 settings, 18 manual). The
  extractor reads two more cases of the archived benchmarks: a check box of a policy ("Enabled: True/False" on an `…Allow…` or `…Restrict…` value,
  1/0) and a list of object identifiers (BitLocker hardware encryption algorithms, kept as text). `AutoApproveOSDumps` has a fixed encoding.
  The catalogs of Windows 7 and XP are unchanged by this.
- `tools/extract_baseline_cis_pdf.py --legacy` reads the archived benchmarks: titles "(L1) … (Scored)" and "Set '…' to '…'", values from the title and
  the remediation, the registry encoding of a state from the current CIS catalogs (same state, same place) and from `--encoding-source` benchmarks.
  Every derived value is reported on stderr. The normal mode is unchanged.
- The scanner knows Windows 7 (`win7`, build 7600/7601), Windows 8.1 (`win81`, build 9600 WinNT; Server 2012 R2 with the same build is not
  recognized) and Windows XP (`winxp`, build 2600, XP x64 3790 WinNT). The findings file says that the
  system is out of support (`collection.limitations`, key `unsupportedOs`).
- The legacy audit policy of Windows XP is read from `[Event Audit]` of `secedit /export` (catalog collector `secedit` for group `AuditPolicy`, seed
  field `eventAudit`).
- Contract: `scannerData.os.release` takes `win7`, `win81` and `winxp`; the limitation keys `unsupportedOs` and `fromExport` are new (schema, renderer copy
  and `Schema.md` updated). New seeds `seed-windows7.json`, `seed-windows81.json`,
  `seed-windowsxp.json` and reference runs.
- New legacy collector `src/ADSecurityScanner.Baseline.Legacy` (`Legacy-Collector.exe`, .NET Framework 4.0, no dependencies, asks for
  administrator rights). It reads the registry values of the archived catalogs (`collect-list.txt`, built by `tools/build_legacy_collect_list.py`),
  the loaded user profiles, the services, the text of `secedit /export` (merged, else local with a warning), the names of local accounts and, from
  Vista on, the Advanced Audit Policy, and writes `<computer>-<time>-Export.json`. Not tested on a live system yet.
- New option `--from-export <file>`: the scanner assesses the file of the legacy collector on any system (`ExportedMachineProbe`). The run is live,
  not simulated; `collection.limitations` gets `fromExport` with collector version and time; the implementation of a value is "not determinable";
  Office is not checked. Seeds accept typed registry values and read errors (`{"kind": …, "value": …}`, `{"error": …}`). No schema change.

### Baseline-Security Scanner: BSI SiSyPHuS Win10

- New built-in catalog `bsi-win10` (`Resources/baseline-bsi-win10.json`, ids `BSIW10-…`) from the BSI project SiSyPHuS Win10 V1.1: the hardening
  recommendations (GPO backups and spreadsheet) and the logging recommendations, 580 settings, 38 of them manual. Built by the new tool
  `tools/extract_baseline_bsi.py`; the sources stay outside the repository (`baselines-benchmarks/` is git-ignored).
- New choice `--benchmark bsi`. The BSI baseline fits every Windows 10 workstation but is never taken without being asked for, so the Microsoft
  choice stays the Microsoft Security Baseline.
- The BSI scenarios map to the levels: level 1 is the normal protection need (profiles "ND, NE", "ND", "NE"; ND and NE carry the condition of the
  domain membership), level 2 adds the high protection need ("HD"). Report and console say "Schutzbedarf normal/hoch" (normal/high protection
  need) instead of the CIS level, and settings left out are counted "because of the protection need".
- New simulation seed `seed-windows10-bsi.json` and reference runs `baseline-win10-bsi-de/en.json`. No change to the findings schema.

### Baseline-Security Scanner: Microsoft Office

- New catalog `cis-office` (`Resources/baseline-cis-office.json`) from the CIS Microsoft Office Enterprise Benchmark v2.0.1, built by the new tool
  `tools/extract_baseline_office_pdf.py`: 240 recommendations, 287 settings (the Internet Explorer feature controls and the toolbar settings are
  checked per Office program). One catalog serves Office 2016, 2019, 2021, 2024, LTSC and Microsoft 365 Apps (registry version 16.0). The area is the
  product of the benchmark (Microsoft Excel, Microsoft Word, Microsoft Office (computer) ...), the new optional setting field `section` keeps the
  headings below it.
- The scanner finds Office in the registry (Click-to-Run, or MSI also below `WOW6432Node`) and then checks the Office catalog in addition to the
  baseline of the system. `--no-office` turns this off. Office 2013 and older is reported but not checked. The grade of Office never causes exit
  code 3; its deviations count for `--fail-on`.
- Findings file: new optional top-level section `applicationBaselines` (installation, baseline, rating, areas, items of Office), apart from
  `items`, `rating`, `areas` and `actionPlan` of the system; new optional `items[].setting.section`. Schema updated in both repositories.
- The seeds `seed-windows11.json` (Microsoft 365 Apps, Click-to-Run) and `seed-windows10-22h2.json` (Office 2016 MSI, 32-bit) have Office; the
  reference runs of Windows 11 were regenerated.

### Baseline-Security Scanner: CIS Benchmarks from the PDFs and the Microsoft Security Baseline for Windows 10 22H2

- New tool `tools/extract_baseline_cis_pdf.py`: builds a CIS catalog from the PDF of a CIS Microsoft Windows Benchmark (profile per role,
  registry location and value of the Audit section; account policies, user rights, audit policy and `[System Access]` options by the UI path).
  The PDFs stay outside the repository (`cis-benchmarks/` is git-ignored).
- New built-in CIS catalogs: `cis-win10` (Windows 10 Enterprise v5.0.1), `cis-win10-standalone` (v5.0.1), `cis-server2019-standalone`
  (Windows Server 2019 Stand-alone v4.0.1), `cis-server2022-standalone` (v2.0.1) and `cis-server2025` (Windows Server 2025 v2.1.1, domain
  controllers and member servers). `cis-win11` is now v5.1.1 and `cis-server2022` v5.1.0 in the local scanner; the AD-Security Scanner keeps v4.0.0 / v3.0.0.
- New catalog field `membership` (`joined` or `standalone`): without a choice, a domain member gets the Enterprise or domain benchmark and a
  computer without a domain the Stand-alone benchmark.
- New operator `accountsInclude` for CIS user rights "to include": further accounts are allowed (both scanners understand it).
- New built-in catalog `microsoft-win10-22h2` (Microsoft Security Baseline Windows 10 v22H2, 362 settings).
- New simulation seeds `seed-windows10-standalone.json`, `seed-server2019-standalone.json`, `seed-server2022-standalone.json`; the seeds of Windows 10
  22H2, Windows 11, Server 2022 and Server 2025 carry the values of the new CIS catalogs.

### Baseline-Security Scanner: Microsoft Security Baselines for Windows 10 20H2 and Windows Server 20H2

- New built-in catalogs from the package "Windows 10 and Windows Server v20H2 Security Baseline": `microsoft-win10-20h2` (359 settings,
  Windows 10 20H2, build 19042), `microsoft-server20h2-dc` (320) and `microsoft-server20h2-ms` (311, with the variants for a server outside a
  domain). Both systems are out of support; the catalogs are for computers that still run them.
- Windows Server, version 20H2 (build 19042 with a server product type) is recognized as the new system `server20h2`. In the findings file
  it is a new value of `scannerData.os.release`; the schema is changed in both repositories. `windows11Release` stays for Windows 11 only.
- Windows 10 builds 19041 to 19045 now have a feature update (2004 to 22H2), so a catalog can be written for one of them. The new catalog
  field `featureReleases` names them; the Windows 11 catalogs keep `windows11Releases`.
- `tools/extract_baseline_sct.py` has `--role client` (the GPOs of Windows 10 or 11 in a package shared with Windows Server) and
  `--feature-releases`.

### Baseline-Security Scanner: Microsoft Security Baselines for Windows 11 26H2 and Windows Server 2019

- New built-in catalog `microsoft-win11-26h2` (422 settings) from the package "Windows 11 v26H2 Security Baseline v2". It fits
  Windows 11 26H2, build 26300, which is now known as a feature update. Compared with 25H2: Windows Ready Print driver ranking is enabled
  and Internet Explorer "Turn off encryption support" allows TLS 1.2 and 1.3 only.
- New built-in catalogs `microsoft-server2019-dc` (319 settings) and `microsoft-server2019-ms` (312 settings, with the variants for a server
  outside a domain) from the package "Windows 10 Version 1809 and Windows Server 2019 Security Baseline". `--benchmark microsoft` picks the
  one of the role.
- `tools/extract_baseline_sct.py` leaves out the GPOs of Windows 10 and 11 for a server role, reads the "Machine" sheet of the 26H2 spreadsheet,
  splits registry values separated by commas, and names the ASR rules that the spreadsheet only names by their switch. The other catalogs come
  out unchanged.
- The AD-Security Scanner evaluates Windows 11 26H2 computers (build 26300) against the CIS Windows 11 catalog like the other builds.
- New simulation seeds `seed-windows11-26h2.json`, `seed-server2019-dc.json`, `seed-server2019-member.json` and reference runs.

### Baseline-Security Scanner: Microsoft Security Baseline for Windows Server 2025

- Two new built-in catalogs from the package "Windows Server 2025 Security Baseline - 2602": `microsoft-server2025-dc` (368 settings,
  domain controllers) and `microsoft-server2025-ms` (356 settings, member servers). `--benchmark microsoft` picks the one of the role.
- AppLocker on domain controllers: the enforcement mode of each rule collection is checked; the rules themselves are manual checks,
  because a rule is stored under a GUID that differs on every computer. The Application Identity service must start automatically.
- `tools/extract_baseline_sct.py` reads an unpacked folder as well as the zip, falls back to `Documentation/*.PolicyRules` when the
  package has no GPO backups, takes the GPOs of one server role with `--role dc|ms`, finds the spreadsheet columns by their heading and
  takes a value that two GPOs set to the same value once.
- New simulation seeds `data/baseline/seed-server2025-dc.json` and `seed-server2025-member.json` and reference runs for both roles.
- Windows 11 25H2: the catalog was rebuilt from the package and matches it; two settings with the same title now name their key.

### Microsoft Security Baseline for Windows Server 2022 rebuilt from the package

- The catalog of the domain controllers (`gpo-baseline.json`, used by PC-GPB-101 to 104 and by `microsoft-server2022-dc`) came from
  open audit definitions and held values of the member servers. It is now built from the package "Windows Server 2022 Security Baseline"
  (`--role dc`). Its ids stay (`--keep-ids`): 299 settings keep their id, 9 are gone, 29 are new (13 ASR rules and their switch, AppLocker,
  the Application Identity service).
- Corrected for domain controllers: `SeEnableDelegationPrivilege` (Administrators), `SeNetworkLogonRight` (with Enterprise Domain
  Controllers), audit of Credential Validation (Failure), `RequirePlatformSecurityFeatures` (equal to 1). Gone: the member server settings
  `LocalAccountTokenFilterPolicy`, `EnumerateLocalUsers`, `RestrictRemoteClients`, `RestrictRemoteSAM`, `AdmPwdEnabled` and two deny rights.
- PC-OPS-005 now also reports that the baseline of the domain controllers audits Credential Validation for failure only.
- New catalog `microsoft-server2022-ms` (313 settings) for member servers; `--benchmark microsoft` now fits a member server of Server 2022.
- An action plan package that the local Group Policy overrides no longer names a Group Policy object (`gpo`).

## 1.0.0 — 2026-12-24

### Findings file format 4.0

Both scanners now write format 4.0 of the findings file. It replaces layout 3.4 (AD-Security Scanner) and layout 1.4 (Baseline-Security
Scanner). The format is described in [`docs/schema/FORMAT-4.0.md`](docs/schema/FORMAT-4.0.md) and [`docs/schema/findings.schema.json`](docs/schema/findings.schema.json).

- One core for every scanner: `metadata`, `managementSummary`, `rating`, `collection`, `reportContent`, `areas`, `actionPlan`, `notes`,
  `items` and `scannerData`. `metadata.documentKind` selects the kind of document, `metadata.tool.name` the rules of the scanner.
- Every entry has a display status (`items[].displayStatus`): `pass`, `fail`, `accepted`, `manual`, `notAssessable` or `notApplicable`.
  `items[].status` keeps the status of the scanner.
- An AD warning and a baseline setting that is not configured are shown as not met. There is no display status `warn` or `partial`. A
  partly assessed AD check is met or not met, with a note on the collection.
- `rating.counts` and `areas[].counts` count by display status. `rating.failBySeverity` counts the entries not met by severity.
  `counts.manualReview` counts the manual review items.
- Every scanner can hand manual review items to the report: `areas[].manualReview[]` with `id`, `title` and `text`.
- The labels of the rating scale are in `reportContent.method.scale[].label`. `reportContent.statusLabels` holds the labels of single statuses
  that differ.
- The scanners write the texts the renderer built before: `noOpenItems`, `unrated`, `collection.limitations` and the note under the action plan.
- AD audit areas are written in the language of the file only.
- The Baseline-Security Scanner builds its action plan: work packages grouped as before, one phase per kind of group, the weighted conformity
  before and after each package. A package of a Group Policy object names it in `gpo { name, id, link }`.
- Scores may be `null` when nothing could be rated.
- The rating models do not change: the posture index and the weighted conformity are computed as before.
- A new test project `tests/ADSecurityScanner.Schema.Tests` checks every file the scanners write against the schema. Its validator and the
  report renderer's validator are tested against the same cases in `docs/schema/examples/validator-cases.json`.

### Tests

- The twelve long-standing test assertions in `ADSecurityScanner.Core.Tests` that still carried pre-review wording (klammerplurals,
  `--evidence` jargon, old summary templates) now match the current scanner output. One fixture also had a wrong AD user-class
  schemaIDGUID; corrected to `bf967aba-0de6-11d0-a285-00aa003049e2`. All test projects pass.
- One stale snapshot in `CheckRegistryTests` was corrected for `PC-GPO-005` (4 findings instead of 5) after the hardened UNC-paths
  check stopped emitting a duplicate detail line.
- A new fixture test checks every reference run under `docs/schema/reference-runs/` against `findings.schema.json`.

### Reference runs

- `docs/schema/reference-runs/` holds one simulator-produced findings file per scanner, baseline and language. These artifacts are the
  baseline the renderer and downstream consumers can diff against.
