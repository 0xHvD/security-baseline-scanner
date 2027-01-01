# Reference runs

One simulator-produced findings file per baseline and language, in findings format 4.0 (`docs/schema/FORMAT-4.0.md`).

Any downstream consumer can diff against these files to spot regressions in a readable form. A new fixture test
(`ADSecurityScanner.Schema.Tests.ReferenceRunsTests`) validates every file here against `findings.schema.json` on every test run, so the
set cannot drift out of schema.

The files are **not byte-stable across re-runs**: `metadata.startedAt`, `metadata.completedAt` and a few other timestamp-derived values
change on every execution. Regenerate them deliberately after an intentional change (new check, new simulation data, new baseline
catalog, wording change in `report-texts.json`, …), then commit the whole directory together.

The Windows 11 seed has Microsoft Office, Microsoft Edge, Google Chrome, Mozilla Firefox ESR and Microsoft Defender Antivirus installed, so the `baseline-win11-*` files also carry
`applicationBaselines` (five entries; one Edge setting has a note on a user policy). The computer is enrolled in MDM, so Defender is checked against `cis-defender-intune`. The member server of Server 2022 has Defender and the domain controller
has Defender in passive mode, so the `baseline-server2022-*` files carry one entry. Defender is assessed only next to a CIS baseline: in the Microsoft files and in
passive mode its entry has `assessed: false` and says why. The Windows 10 22H2 seed has Microsoft Office 2016 (MSI) and Mozilla Firefox 102 ESR, which is checked against the archived CIS
Firefox 102 ESR Benchmark (about:config preferences, collector `firefox-prefs`), so the `baseline-win10-cis-*` files carry two entries.

## Regenerate

From the repository root, with `DOTNET_ROLL_FORWARD=LatestMajor` set when the installed SDK is newer than the `net10.0` target:

```bash
# security-baseline-scanner: one run per (seed, baseline, language) combination
baseline() {
  dotnet run --project src/ADSecurityScanner.Baseline -- --simulate --no-report \
    --data-seed "data/baseline/$1" --benchmark "$2" --language "$4" \
    --output "docs/schema/reference-runs/baseline/baseline-$3-$4.json"
}
baseline seed-server2022-member.json cis-server2022          server2022-member        de
baseline seed-server2022-member.json cis-server2022          server2022-member        en
baseline seed-server2022-member.json microsoft-server2022-ms server2022-member-microsoft de
baseline seed-server2022-member.json microsoft-server2022-ms server2022-member-microsoft en
baseline seed-server2022-dc.json     cis-server2022          server2022-dc-cis        de
baseline seed-server2022-dc.json     cis-server2022          server2022-dc-cis        en
baseline seed-server2022-dc.json     microsoft-server2022-dc server2022-dc-microsoft  de
baseline seed-server2022-dc.json     microsoft-server2022-dc server2022-dc-microsoft  en
baseline seed-windows11.json         cis-win11               win11-cis                de
baseline seed-windows11.json         cis-win11               win11-cis                en
baseline seed-windows11.json         microsoft-win11-25h2    win11-microsoft-25h2     de
baseline seed-windows11.json         microsoft-win11-25h2    win11-microsoft-25h2     en
baseline seed-server2025-dc.json     microsoft-server2025-dc server2025-dc-microsoft  de
baseline seed-server2025-dc.json     microsoft-server2025-dc server2025-dc-microsoft  en
baseline seed-server2025-member.json microsoft-server2025-ms server2025-member-microsoft de
baseline seed-server2025-member.json microsoft-server2025-ms server2025-member-microsoft en
baseline seed-windows11-26h2.json    microsoft-win11-26h2    win11-microsoft-26h2     de
baseline seed-windows11-26h2.json    microsoft-win11-26h2    win11-microsoft-26h2     en
baseline seed-server2019-dc.json     microsoft-server2019-dc server2019-dc-microsoft  de
baseline seed-server2019-dc.json     microsoft-server2019-dc server2019-dc-microsoft  en
baseline seed-server2019-member.json microsoft-server2019-ms server2019-member-microsoft de
baseline seed-server2019-member.json microsoft-server2019-ms server2019-member-microsoft en
baseline seed-server2019-dc.json     cis-server2019           server2019-dc-cis de
baseline seed-server2019-dc.json     cis-server2019           server2019-dc-cis en
baseline seed-server2019-member.json cis-server2019           server2019-member-cis de
baseline seed-server2019-member.json cis-server2019           server2019-member-cis en
baseline seed-windows10-20h2.json    microsoft-win10-20h2    win10-microsoft-20h2     de
baseline seed-windows10-20h2.json    microsoft-win10-20h2    win10-microsoft-20h2     en
baseline seed-server20h2-dc.json     microsoft-server20h2-dc server20h2-dc-microsoft  de
baseline seed-server20h2-dc.json     microsoft-server20h2-dc server20h2-dc-microsoft  en
baseline seed-server20h2-member.json microsoft-server20h2-ms server20h2-member-microsoft de
baseline seed-server20h2-member.json microsoft-server20h2-ms server20h2-member-microsoft en
baseline seed-windows10-bsi.json     bsi-win10               win10-bsi                de
baseline seed-windows10-bsi.json     bsi-win10               win10-bsi                en
baseline seed-windows7.json          cis-win7                win7-cis                 de
baseline seed-windows7.json          cis-win7                win7-cis                 en
baseline seed-windows81.json         cis-win81               win81-cis                de
baseline seed-windows81.json         cis-win81               win81-cis                en
baseline seed-windowsxp.json         cis-winxp               winxp-cis                de
baseline seed-windowsxp.json         cis-winxp               winxp-cis                en
baseline seed-windows10-22h2.json     cis-win10               win10-cis                de
baseline seed-windows10-22h2.json     cis-win10               win10-cis                en
```

## Inventory

| File | Scanner | Profile / baseline | Language |
| --- | --- | --- | --- |
| `baseline/baseline-server2022-member-de.json` | Baseline | CIS Server 2022 against the member seed | de |
| `baseline/baseline-server2022-member-en.json` | Baseline | CIS Server 2022 against the member seed | en |
| `baseline/baseline-server2022-member-microsoft-de.json` | Baseline | Microsoft Security Baseline Server 2022, member server | de |
| `baseline/baseline-server2022-member-microsoft-en.json` | Baseline | Microsoft Security Baseline Server 2022, member server | en |
| `baseline/baseline-server2022-dc-cis-de.json` | Baseline | CIS Server 2022 against the DC seed | de |
| `baseline/baseline-server2022-dc-cis-en.json` | Baseline | CIS Server 2022 against the DC seed | en |
| `baseline/baseline-server2022-dc-microsoft-de.json` | Baseline | Microsoft Security Baseline Server 2022 DC | de |
| `baseline/baseline-server2022-dc-microsoft-en.json` | Baseline | Microsoft Security Baseline Server 2022 DC | en |
| `baseline/baseline-win11-cis-de.json` | Baseline | CIS Windows 11 Enterprise v4.0.0 | de |
| `baseline/baseline-win11-cis-en.json` | Baseline | CIS Windows 11 Enterprise v4.0.0 | en |
| `baseline/baseline-win11-microsoft-25h2-de.json` | Baseline | Microsoft Security Baseline Windows 11 v25H2 | de |
| `baseline/baseline-win11-microsoft-25h2-en.json` | Baseline | Microsoft Security Baseline Windows 11 v25H2 | en |
| `baseline/baseline-server2025-dc-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server 2025 v2602, domain controller | de |
| `baseline/baseline-server2025-dc-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server 2025 v2602, domain controller | en |
| `baseline/baseline-server2025-member-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server 2025 v2602, member server | de |
| `baseline/baseline-server2025-member-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server 2025 v2602, member server | en |
| `baseline/baseline-win11-microsoft-26h2-de.json` | Baseline | Microsoft Security Baseline Windows 11 v26H2 (package v2) | de |
| `baseline/baseline-win11-microsoft-26h2-en.json` | Baseline | Microsoft Security Baseline Windows 11 v26H2 (package v2) | en |
| `baseline/baseline-server2019-dc-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server 2019, domain controller | de |
| `baseline/baseline-server2019-dc-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server 2019, domain controller | en |
| `baseline/baseline-server2019-member-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server 2019, member server | de |
| `baseline/baseline-server2019-member-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server 2019, member server | en |
| `baseline/baseline-server2019-dc-cis-de.json` | Baseline | CIS Windows Server 2019 v5.0.1, domain controller | de |
| `baseline/baseline-server2019-dc-cis-en.json` | Baseline | CIS Windows Server 2019 v5.0.1, domain controller | en |
| `baseline/baseline-server2019-member-cis-de.json` | Baseline | CIS Windows Server 2019 v5.0.1, member server | de |
| `baseline/baseline-server2019-member-cis-en.json` | Baseline | CIS Windows Server 2019 v5.0.1, member server | en |
| `baseline/baseline-win10-microsoft-20h2-de.json` | Baseline | Microsoft Security Baseline Windows 10 v20H2 | de |
| `baseline/baseline-win10-microsoft-20h2-en.json` | Baseline | Microsoft Security Baseline Windows 10 v20H2 | en |
| `baseline/baseline-win10-bsi-de.json` | Baseline | BSI SiSyPHuS Win10 V1.1, normal protection need (level 1) | de |
| `baseline/baseline-win10-bsi-en.json` | Baseline | BSI SiSyPHuS Win10 V1.1, normal protection need (level 1) | en |
| `baseline/baseline-win7-cis-de.json` | Baseline | CIS Microsoft Windows 7 Workstation Benchmark v3.2.0 (archived), level 1 | de |
| `baseline/baseline-win7-cis-en.json` | Baseline | CIS Microsoft Windows 7 Workstation Benchmark v3.2.0 (archived), level 1 | en |
| `baseline/baseline-win81-cis-de.json` | Baseline | CIS Microsoft Windows 8.1 Workstation Benchmark v2.4.0 (archived), level 1 | de |
| `baseline/baseline-win81-cis-en.json` | Baseline | CIS Microsoft Windows 8.1 Workstation Benchmark v2.4.0 (archived), level 1 | en |
| `baseline/baseline-winxp-cis-de.json` | Baseline | CIS Microsoft Windows XP Benchmark v3.1.0 (archived) | de |
| `baseline/baseline-winxp-cis-en.json` | Baseline | CIS Microsoft Windows XP Benchmark v3.1.0 (archived) | en |
| `baseline/baseline-win10-cis-de.json` | Baseline | CIS Microsoft Windows 10 Enterprise Benchmark v5.0.1, with Office 2016 and Firefox 102 ESR | de |
| `baseline/baseline-win10-cis-en.json` | Baseline | CIS Microsoft Windows 10 Enterprise Benchmark v5.0.1, with Office 2016 and Firefox 102 ESR | en |
| `baseline/baseline-server20h2-dc-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server v20H2, domain controller | de |
| `baseline/baseline-server20h2-dc-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server v20H2, domain controller | en |
| `baseline/baseline-server20h2-member-microsoft-de.json` | Baseline | Microsoft Security Baseline Windows Server v20H2, member server | de |
| `baseline/baseline-server20h2-member-microsoft-en.json` | Baseline | Microsoft Security Baseline Windows Server v20H2, member server | en |
