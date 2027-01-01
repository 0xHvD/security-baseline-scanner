# Catalogs of the baselines

A catalog is a JSON file with the expected values of one baseline. `BaselineCatalog` and `Catalog/LocalCatalog.cs` load it, `Execution/BaselineValueComparer`
compares a value with it.

| Place | Catalogs |
| --- | --- |
| `src/ADSecurityScanner.Core/Resources/gpo-baseline*.json` | Microsoft Server 2022 (domain controller), CIS Server 2022 v3.0.0 and CIS Windows 11 v4.0.0; the ad-security-scanner has a copy |
| `src/ADSecurityScanner.Baseline.Core/Resources/baseline-*.json` | all other systems and the applications |

Every setting is also related to CIS Controls safeguards (`Compliance/BaselineControlMap.cs`, by kind and area of the setting).

## Operators of the catalog

| Operator | Meaning | `expected` |
| --- | --- | --- |
| `eq` / `ne` | equal / not equal; a text such as `"1"` also matches the number 1 | number or text |
| `ge` / `le` | at least / at most | number |
| `range:lo-hi` | between lo and hi, both included | (unused) |
| `oneOf` | one of several numbers | list of numbers |
| `matches` | regular expression (case insensitive) | pattern |
| `containsAll` | a multi-string contains every listed entry | list |
| `sameSet` | a multi-string has exactly the listed entries | list |
| `notConfigured` | no policy may set the value | (unused) |
| `accountsExactly` | user right: exactly these accounts (SIDs; Enterprise Domain Controllers is always accepted) | list of SIDs |
| `accountsInclude` | user right: at least these accounts, further ones are allowed (CIS "to include") | list of SIDs |
| `auditFlags` | audit subcategory: at least these flags (1 success, 2 failure) | number |

## Fields of a setting

`--catalog <file>` reads a catalog of your own in the same layout. Besides `id`, `title`, `severity`, `operator`, `expected`, `hive`, `key` and `name`, a
setting can have:

| Field | Meaning |
| --- | --- |
| `windowsVersions` | `win10`, `win11`, `server2019`, `server20h2`, `server2022`, `server2025`; empty = all systems of the catalog |
| `collector` | `registry` (default), `secedit`, `auditpol`, `firewall`, `service`, `feature`, `defender`, `account` |
| `automated` | `false` for a recommendation that a person has to check: never compliant, never a deviation |
| `absentMeets` | `true`: a missing value meets the baseline, for example the start type of a service that is not installed |
| `condition` | the role or domain membership the setting needs, for example `Domain-joined`; otherwise it is not applicable |

`featureReleases` or `windows11Releases` at the top of a catalog name the feature updates of Windows 10 or 11 it was written for, for example `["25H2"]`.

## Regenerating the catalogs

```bash
python3 tools/extract_baseline_microsoft.py <folder of the audit definitions>
python3 tools/extract_baseline_cis.py <folder of the audit definitions>
python3 tools/extract_baseline_cis.py <folder of the audit definitions> "Microsoft Windows 11-CIS-4.0.0" \
    src/ADSecurityScanner.Core/Resources/gpo-baseline-cis-win11.json --scope workstation --id-prefix CISW11- \
    --benchmark "CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0"
```

Both write into `src/ADSecurityScanner.Core/Resources`.

The catalogs of the local security-baseline-scanner are built from the package of the Microsoft Security Compliance Toolkit (the zip from
https://www.microsoft.com/download/details.aspx?id=55319) and are embedded in `ADSecurityScanner.Baseline.Core`:

```bash
python3 tools/extract_baseline_sct.py "Windows 11 v25H2 Security Baseline.zip" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-win11-25h2.json \
    --catalog-id microsoft-win11-25h2 --id-prefix MSW11-25H2- --benchmark "Microsoft Security Baseline, Windows 11 v25H2" \
    --windows-versions win11 --windows11-releases 25H2 \
    --titles <finding lists>/finding_list_msft_security_baseline_windows_11_25h2_machine.csv \
    --titles <finding lists>/finding_list_msft_security_baseline_windows_11_25h2_user.csv
python3 tools/extract_baseline_sct.py "Windows Server 2025 Security Baseline - 2602" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2025-dc.json \
    --catalog-id microsoft-server2025-dc --id-prefix MS2025-DC- \
    --benchmark "Microsoft Security Baseline, Windows Server 2025 v2602 (domain controller)" --windows-versions server2025 --role dc
python3 tools/extract_baseline_sct.py "Windows Server 2025 Security Baseline - 2602" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2025-ms.json \
    --catalog-id microsoft-server2025-ms --id-prefix MS2025-MS- \
    --benchmark "Microsoft Security Baseline, Windows Server 2025 v2602 (member server)" --windows-versions server2025 --role ms
# Server 2022: the catalog of the domain controllers is shared with the ad-security-scanner and keeps its ids
python3 tools/extract_baseline_sct.py "Windows Server 2022 Security Baseline.zip" src/ADSecurityScanner.Core/Resources/gpo-baseline.json \
    --catalog-id microsoft-server2022-dc --id-prefix GPB- --benchmark "Microsoft Security Baseline, Windows Server 2022" \
    --windows-versions server2022 --role dc --keep-ids src/ADSecurityScanner.Core/Resources/gpo-baseline.json --ad-scope
python3 tools/extract_baseline_sct.py "Windows Server 2022 Security Baseline.zip" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2022-ms.json \
    --catalog-id microsoft-server2022-ms --id-prefix MS2022-MS- --benchmark "Microsoft Security Baseline, Windows Server 2022 (member server)" \
    --windows-versions server2022 --role ms
python3 tools/extract_baseline_sct.py "Windows 11 v26H2 Security Baseline v2" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-win11-26h2.json \
    --catalog-id microsoft-win11-26h2 --id-prefix MSW11-26H2- --benchmark "Microsoft Security Baseline, Windows 11 v26H2" \
    --windows-versions win11 --windows11-releases 26H2
# Server 2019: the package is shared with Windows 10 1809; --role leaves out the GPOs of the client
python3 tools/extract_baseline_sct.py "Windows 10 Version 1809 and Windows Server 2019 Security Baseline" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2019-dc.json \
    --catalog-id microsoft-server2019-dc --id-prefix MS2019-DC- \
    --benchmark "Microsoft Security Baseline, Windows Server 2019 (domain controller)" --windows-versions server2019 --role dc
python3 tools/extract_baseline_sct.py "Windows 10 Version 1809 and Windows Server 2019 Security Baseline" \
    src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2019-ms.json \
    --catalog-id microsoft-server2019-ms --id-prefix MS2019-MS- \
    --benchmark "Microsoft Security Baseline, Windows Server 2019 (member server)" --windows-versions server2019 --role ms
# Windows 10 20H2 and Windows Server 20H2: one package; --role client takes the GPOs of Windows 10
P="Windows-10-Windows Server-v20H2-Security-Baseline-FINAL"
python3 tools/extract_baseline_sct.py "$P" src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-win10-20h2.json \
    --catalog-id microsoft-win10-20h2 --id-prefix MSW10-20H2- --benchmark "Microsoft Security Baseline, Windows 10 v20H2" \
    --windows-versions win10 --feature-releases 20H2 --role client
python3 tools/extract_baseline_sct.py "$P" src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server20h2-dc.json \
    --catalog-id microsoft-server20h2-dc --id-prefix MS20H2-DC- \
    --benchmark "Microsoft Security Baseline, Windows Server v20H2 (domain controller)" --windows-versions server20h2 --role dc
python3 tools/extract_baseline_sct.py "$P" src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server20h2-ms.json \
    --catalog-id microsoft-server20h2-ms --id-prefix MS20H2-MS- \
    --benchmark "Microsoft Security Baseline, Windows Server v20H2 (member server)" --windows-versions server20h2 --role ms
python3 tools/make_baseline_seed.py      # the simulation seeds take the new values
```

The CIS catalogs of the local security-baseline-scanner are built from the benchmark PDFs (licensed by CIS, kept in the git-ignored folder
`cis-benchmarks/`) by `tools/extract_baseline_cis_pdf.py`; reading a PDF needs `pypdf` (`pip install pypdf`):

```bash
R=src/ADSecurityScanner.Baseline.Core/Resources; C=cis-benchmarks
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_10_Enterprise_Benchmark_v5.0.1.pdf $R/baseline-cis-win10.json \
    --catalog-id cis-win10 --id-prefix CISW10- --windows-versions win10 --roles workstation --membership joined
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_10_Stand-alone_Benchmark_v5.0.1.pdf $R/baseline-cis-win10-standalone.json \
    --catalog-id cis-win10-standalone --id-prefix CISW10SA- --windows-versions win10 --roles workstation --membership standalone
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1.pdf $R/baseline-cis-win11.json \
    --catalog-id cis-win11 --id-prefix CISW11- --windows-versions win11 --roles workstation --membership joined
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_Server_2019_Stand-alone_v4.0.1.pdf $R/baseline-cis-server2019-standalone.json \
    --catalog-id cis-server2019-standalone --id-prefix CIS2019SA- --windows-versions server2019 --roles member-server --membership standalone \
    --benchmark "CIS Microsoft Windows Server 2019 Stand-alone Benchmark v4.0.1"
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.pdf $R/baseline-cis-server2022.json \
    --catalog-id cis-server2022 --id-prefix CIS- --windows-versions server2022 --membership joined
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_Server_2022_Stand-alone_Benchmark_v2.0.1.pdf $R/baseline-cis-server2022-standalone.json \
    --catalog-id cis-server2022-standalone --id-prefix CIS2022SA- --windows-versions server2022 --roles member-server --membership standalone
python3 tools/extract_baseline_cis_pdf.py $C/CIS_Microsoft_Windows_Server_2025_Benchmark_v2.1.1.pdf $R/baseline-cis-server2025.json \
    --catalog-id cis-server2025 --id-prefix CIS2025- --windows-versions server2025 --membership joined
```

The PDF script reads every recommendation (a numbered title followed by "Profile Applicability"): the profile per role (L1, L2, BL, NG),
"(DC only)" / "(MS only)", the role qualifier, and the registry location and value of the "Audit" section. Account policies, user rights, the
advanced audit policy and the security options of `[System Access]` are recognized by the UI path of the "Remediation" section, their value by
the title. A value the "Audit" section writes in prose is taken from the title, or from the earlier CIS catalogs for the same registry value; the
script says so on stderr. Recommendations CIS marks as "(Manual)" and those it cannot read become manual checks (`"automated": false`).
`membership` (`joined` or `standalone`) decides which CIS baseline is taken without a choice: the Enterprise or domain benchmark on a domain
member, the Stand-alone benchmark without a domain. From CIS v5 (Windows 10/11) and Server 2022 v5 / 2025 v2 on, the settings of Microsoft
Defender Antivirus are no longer part of the operating system benchmarks; CIS publishes them as the separate "CIS Microsoft Defender Antivirus
Benchmark". The ad-security-scanner still compares the Group Policy with the earlier catalogs `gpo-baseline-cis2022.json` (v3.0.0) and
`gpo-baseline-cis-win11.json` (v4.0.0).

The package is the zip or the folder it was unpacked to. The values come from the GPO backups of the package (registry.pol, GptTmpl.inf,
audit.csv); a package without GPO backups (Server 2025 v2602) is read from its `Documentation/*.PolicyRules` file, which lists the same values.
`--role dc|ms` takes the GPOs of one server role, as `Baseline-LocalInstall.ps1` applies them. The titles come from its documentation spreadsheet;
a value the spreadsheet does not name gets the name of the finding list (`--titles`, see `NOTICE.md`). The script reports what it does
not take over (deletions of the Group Policy engine, scheduled tasks). The CIS script reads the "Expected" text of each test, the DomainRole constraint
(domain controller or member server) and the role qualifiers such as "[CA Role Service installed]". Two CIS recommendations (rename
the built-in administrator and guest accounts) are free text and are not part of the catalog.

## Explanations of the settings

`Resources/gpo-baseline-docs.json` explains settings for a reader who does not know them: **what** the setting does, **why** it should be
set and what it can **restrict**. Older entries also say what every possible value means (`values`). One entry serves every benchmark
entry that sets the same value, so the Microsoft and the CIS entry of "LAN Manager authentication level" show the same text.

Key (lower case): `registry|<registry key>|<value name>`, `systemaccess|<item>` (account policy and security options),
`right|<right>` (user rights) or `audit|<subcategory>`.

```json
"registry|system\\currentcontrolset\\control\\lsa|lmcompatibilitylevel": {
  "title": "LAN Manager authentication level",
  "description": "What the setting controls and what the recommended value changes, in two or three sentences.",
  "why": "How an attacker uses the weakness and what the setting changes about it.",
  "values": [
    { "value": "0", "label": "Send LM & NTLM responses", "effect": "What this value does on the system.", "rating": "Insecure" },
    { "value": "5", "label": "Send NTLMv2 response only. Refuse LM & NTLM", "effect": "...", "rating": "Recommended" }
  ],
  "impact": "What can break when the recommended value is applied.",
  "references": [ { "title": "...", "url": "https://learn.microsoft.com/..." } ]
}
```

`values`, `impact` and `references` are optional; an empty `impact` means that no restriction is expected. The findings file has no value
list, so new entries have none; 615 entries keep theirs. `rating` is one of `Recommended`, `Acceptable`, `Weak`, `Insecure`, `Info`. A
test checks that every entry belongs to a catalog setting, has a title, a description and a reason, and that a value list, where there is
one, has a recommended value.

All 1818 distinct settings of all 31 catalogs are explained, in English and in German
(`gpo-baseline-docs.json`, `gpo-baseline-docs-de.json`). A test checks that every German entry exists and that the ratings agree with the
catalog: a value rated `Recommended` has to meet at least one setting that the entry explains, a value rated `Weak` or `Insecure` must not
meet all of them. Another test fails when a catalog has a setting without an explanation (exceptions: `CatalogsWithoutAllExplanations` in
`BaselineEvaluatorTests`, empty now).

## Adding a baseline

1. Add an extractor or catalog file with the same fields (`id`, `group`, `area`, `title`, `hive`, `key`, `name`, `operator`, `expected`,
   `severity`, `applicable`, `benchmark`, `source`; optional `cisId`, `profile`, `appliesTo`, `condition`).
2. Embed it in `ADSecurityScanner.Baseline.Core.csproj` and register it in `Catalog/LocalCatalog.cs`.
3. Write the missing explanations (the test names them), add a seed and extend the tests.
