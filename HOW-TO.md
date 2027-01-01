# How to use the security-baseline-scanner

Every option with examples. For an overview of the tool see [`README.md`](README.md).

**Contents:** [Starting the program](#starting-the-program) · [Interactive start](#interactive-start) · [Options](#options) ·
[Combining options](#combining-options) · [Typical tasks](#typical-tasks) · [Legacy collector](#legacy-collector-windows-xp-7-and-81) ·
[Exit codes](#exit-codes) · [Troubleshooting](#troubleshooting)

## Starting the program

### Build the program

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). This works on Windows, macOS and Linux and writes a program for 64-bit Windows that needs
no installed .NET:

```bash
dotnet publish src/ADSecurityScanner.Baseline -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish/win-x64
```

Copy `publish/win-x64/security-baseline-scanner.exe` to the computer that you want to check. The other files in the folder are not needed.

### Run it

The examples use the name `security-baseline-scanner`. Replace it with the way you start the program:

| You have | Write |
| --- | --- |
| the published program, PowerShell **as administrator** | `.\security-baseline-scanner.exe --level 1` |
| the source code, any system | `dotnet run --project src/ADSecurityScanner.Baseline -- --simulate` (the `--` before the options is needed) |

Rules of the command line:

- A value follows after a space: `--level 2`. Put a value with spaces in quotes: `--customer "Example Ltd"`.
- The order does not matter.
- An unknown option or a missing value stops the program with exit code 2 before anything is read.

A run writes these files. `<name>` is `security-baseline_<computer>_<os>_<yyyyMMdd-HHmm>` in local time, for example `security-baseline_ws01_win11-25h2_20261227-1430`, unless `--output` says otherwise.
`<os>` is the Windows version (`win10-22h2`, `win11-25h2`, `server2022`).

| File | Content |
| --- | --- |
| `<name>.html` | the dashboard: filter, search, export; opens in every browser, without a network |
| `<name>.md` | the content of the dashboard in a [machine-readable form](#markdown-file) |
| `<name>.json` | all results, format 4.0; the other two files are made from it |

### Markdown file

`<name>.md` has the content of the dashboard for scripts and language models. The names of sections and fields are the same in every language; the
texts are in the language of the file.

- The front matter (YAML) has the data of the run: title, date, version, mode.
- `## <section>`: `posture` (score), `summary`, `areas`, `items`, `plan`, `method` and more; `baseline` has the applications and the policy sources.
- `### <id>`: one entry of a section, for example one setting below `## items`.
- `- <field>: <value>`: one field. Fields without a value are left out. The lines of a longer text start with `>`.
- Lists of equal rows are tables. A list that is nested too deeply for a heading stands on one line, as JSON.
- `&` and `<` in values are written as `&amp;` and `&lt;`.

```markdown
### CISW11-1.1.4

- id: CISW11-1.1.4
- title: Minimum password length
- status: fail
- severity: high
- expected: at least 14
- actual: 13
```

Very long lists are cut as in the dashboard (`moreDetails` says how many entries are missing). The findings file has everything; use it when a program needs
the complete data or a schema ([`docs/schema/FORMAT-4.0.md`](docs/schema/FORMAT-4.0.md)).

## Interactive start

Started without any option in a terminal, the program shows its logo and asks for the language and the baseline. The baseline that fits the computer is
preselected; Enter takes it.

The two questions also appear when you give other options: `--language` answers the first one, `--benchmark` the second one. Without a terminal
(scheduled task) nothing is asked: the language is English, and the baseline that fits is used.

When the console cannot show the logo, set the variable `ADSECSCAN_ASCII` for a plain heading:

```powershell
$env:ADSECSCAN_ASCII = "1"; .\security-baseline-scanner.exe
```

## Options

| What is checked | Output | Data source | Help |
| --- | --- | --- | --- |
| [`--benchmark`](#--benchmark-idcismicrosoftbsi) | [`--output`](#--output-path) | [`--simulate`](#--simulate) | [`--diagnostics`](#--diagnostics) |
| [`--level`](#--level-12) | [`--language`](#--language-endeendeall) | [`--data-seed`](#--data-seed-seedjson) | [`--help`](#--help) |
| [`--role`](#--role-autoworkstationmember-serverdomain-controller) | [`--customer`, `--author`](#--customer-name-and---author-name) | [`--from-export`](#--from-export-exportjson) | |
| [`--skip-app`, `--no-office`, `--no-apps`](#--skip-app-id---no-office-and---no-apps) | [`--no-report`](#--no-report) | | |
| [`--exceptions`](#--exceptions-filejson) | [`--anonymize`](#--anonymize) | | |
| [`--catalog`](#--catalog-filejson) | [`--fail-on`](#--fail-on-highmediumany) | | |

### `--benchmark <id>|cis|microsoft|bsi`

The baseline to check. One run checks one baseline. `cis`, `microsoft` and `bsi` take the one of that kind that fits the computer.

```bash
# the CIS baseline that fits
security-baseline-scanner --simulate --benchmark cis

# a certain baseline
security-baseline-scanner --simulate --benchmark microsoft-server2022-ms
```

You can choose a baseline that is written for another system. The program then warns, and the files say that it does not fit.

| Id | Baseline |
| --- | --- |
| `cis-win11` | CIS Windows 11 Enterprise v5.1.1 |
| `cis-win10` | CIS Windows 10 Enterprise v5.0.1 |
| `cis-win10-standalone` | CIS Windows 10 Stand-alone v5.0.1 |
| `cis-server2025` | CIS Windows Server 2025 v2.1.1 |
| `cis-server2022` | CIS Windows Server 2022 v5.1.0 |
| `cis-server2022-standalone` | CIS Windows Server 2022 Stand-alone v2.0.1 |
| `cis-server2019` | CIS Windows Server 2019 v5.0.1 (domain controllers and member servers) |
| `cis-server2019-standalone` | CIS Windows Server 2019 Stand-alone v4.0.1 |
| `cis-win81`, `cis-win7`, `cis-winxp` | CIS Windows 8.1 v2.4.0, Windows 7 v3.2.0, Windows XP v3.1.0 |
| `microsoft-win11-26h2`, `microsoft-win11-25h2` | Microsoft Windows 11 v26H2, v25H2 |
| `microsoft-win10-22h2`, `microsoft-win10-20h2` | Microsoft Windows 10 v22H2, v20H2 |
| `microsoft-server2025-dc`, `microsoft-server2025-ms` | Microsoft Windows Server 2025 v2602 |
| `microsoft-server2022-dc`, `microsoft-server2022-ms` | Microsoft Windows Server 2022 |
| `microsoft-server20h2-dc`, `microsoft-server20h2-ms` | Microsoft Windows Server v20H2 |
| `microsoft-server2019-dc`, `microsoft-server2019-ms` | Microsoft Windows Server 2019 |
| `bsi-win10` | BSI SiSyPHuS Win10 V1.1 |

`-dc` is for domain controllers, `-ms` for member servers. Stand-alone baselines are for computers without a domain.

### `--level 1|2`

How strict the check is. Default: 1.

| Level | CIS | BSI |
| --- | --- | --- |
| 1 | profile Level 1 | normal protection need |
| 2 | Level 1, Level 2 and the add-on profiles (BitLocker, Next Generation) | additionally the high protection need |

```bash
security-baseline-scanner --simulate --benchmark cis --level 2
security-baseline-scanner --simulate --data-seed data/baseline/seed-windows10-bsi.json --benchmark bsi --level 2
```

### `--role auto|workstation|member-server|domain-controller`

The role of the computer. `auto` (default) reads it from Windows. Set it only when the detection is wrong or to see the result for another role.

```bash
security-baseline-scanner --simulate --benchmark cis --role domain-controller
```

### `--skip-app <id>`, `--no-office` and `--no-apps`

Installed applications are checked in addition to the system. These options leave them out.

```bash
# not Chrome and not Firefox; the option may be given several times
security-baseline-scanner --simulate --data-seed data/baseline/seed-windows11.json --skip-app google-chrome --skip-app mozilla-firefox

# not Microsoft Office (short for --skip-app microsoft-office)
security-baseline-scanner --simulate --data-seed data/baseline/seed-windows11.json --no-office

# only the operating system
security-baseline-scanner --simulate --data-seed data/baseline/seed-windows11.json --no-apps
```

Ids: `microsoft-office`, `microsoft-edge`, `google-chrome`, `mozilla-firefox`, `microsoft-defender-antivirus`. Defender is checked only next to a CIS
baseline. On a computer that is enrolled in MDM (Intune), the CIS Intune benchmark of Defender is used.

### `--exceptions <file.json>`

Accepted risks. An accepted setting does not count as a deviation, stays visible with its reason, and comes back after its end date.

```bash
security-baseline-scanner --simulate --exceptions data/sample-exceptions.json
```

```json
{
  "exceptions": [
    { "settingId": "CIS-18.10.8.3", "reason": "Autoplay is controlled by the endpoint product.", "owner": "Endpoint team", "approvedBy": "CISO", "expires": "2027-03-31" }
  ]
}
```

`reason` is required. The setting id is in the findings file and in the dashboard. All fields: [`docs/EXCEPTIONS.md`](docs/EXCEPTIONS.md).

### `--catalog <file.json>`

Adds a baseline of your own. The option may be given several times. Choose the baseline with `--benchmark <catalogId>`.

```bash
security-baseline-scanner --simulate --data-seed data/baseline/seed-windows11.json --catalog company-win11.json --benchmark company-win11
```

`company-win11.json` with one setting:

```json
{
  "catalogId": "company-win11",
  "version": 1,
  "source": "Company baseline",
  "benchmark": "Company baseline for Windows 11",
  "windowsVersions": ["win11"],
  "settings": [
    {
      "id": "CO-001",
      "sourceId": "1",
      "group": "Registry",
      "area": "Other",
      "title": "Turn off AutoPlay on all drives",
      "applicable": true,
      "severity": "Medium",
      "operator": "eq",
      "expected": 255,
      "hive": "Machine",
      "key": "software\\microsoft\\windows\\currentversion\\policies\\explorer",
      "name": "NoDriveTypeAutoRun"
    }
  ]
}
```

The catalog format is described in [`docs/GPO-BASELINE.md`](docs/GPO-BASELINE.md).

### `--output <path>`

Where the files are written. Default: the folder `reports` below the current folder. Missing folders are created.

```bash
# a folder: end it with a slash; the files get the default name with computer, Windows version, date and time
security-baseline-scanner --simulate --output results/

# a file: the extension is replaced, this writes results/ws01.json, results/ws01.html and results/ws01.md
security-baseline-scanner --simulate --output results/ws01.json
```

Without the slash, a folder that does not exist yet is taken for a file name. An existing file with the same name is overwritten, but not an
input file of the same run (exit code 1). With the default name, a second run in the same minute gets `-2` at the end.

### `--language en|de|en,de|all`

Language of the files. The messages on the console are in English.

```bash
# German
security-baseline-scanner --simulate --language de

# both languages: one set of files each (<name>-en.json, <name>-de.json, ...)
security-baseline-scanner --simulate --language en,de

# all available languages
security-baseline-scanner --simulate --language all
```

### `--customer <name>` and `--author <name>`

Names shown in the dashboard and in its Markdown file. Without `--customer` they name the computer.

```bash
security-baseline-scanner --simulate --customer "Example Ltd" --author "Jane Doe"
```

They cannot be combined with `--no-report`.

### `--no-report`

Writes the findings file only, without the dashboard and its Markdown file.

```bash
security-baseline-scanner --simulate --no-report --output results/ws01.json
```

### `--anonymize`

Replaces the host name, the domain name and domain SIDs by pseudonyms, in the findings file and in the dashboard made from it. The default file name then
contains `host-1` instead of the computer name.

```bash
security-baseline-scanner --simulate --anonymize
```

A name that you give yourself, with `--customer` or `--output`, is not replaced. Check the files before you share them.

### `--fail-on high|medium|any`

Ends with exit code 4 when a deviation of at least that severity remains. Deviations of the applications count as well; accepted risks do not. Without the
option, deviations do not change the exit code.

```bash
security-baseline-scanner --simulate --benchmark cis --fail-on high
```

### `--simulate`

Checks a simulated computer instead of the real one. It works on every system. Without `--data-seed` it is a member server with Windows Server 2022.

```bash
security-baseline-scanner --simulate
```

### `--data-seed <seed.json>`

Describes the simulated computer; it needs `--simulate`. The folder `data/baseline/` has 19 of them, from Windows XP to Server 2025.

```bash
security-baseline-scanner --simulate --data-seed data/baseline/seed-server2025-dc.json --benchmark microsoft
```

### `--from-export <export.json>`

Assesses the file that the [legacy collector](#legacy-collector-windows-xp-7-and-81) wrote on Windows XP, 7 or 8.1. It works on every system.

```bash
security-baseline-scanner --from-export WS7-001-20261220-093000-Export.json --language en
```

Applications are not part of the export and are not checked. It cannot be combined with `--simulate`.

### `--diagnostics`

Prints how many values each collector read, and which policy sources were found, instead of assessing them. No file is written. Use it before the first
live run.

```bash
security-baseline-scanner --diagnostics

# what it looks like
security-baseline-scanner --simulate --diagnostics
```

### `--help`

Lists all options and the exit codes. `-h` and `-?` do the same.

```bash
security-baseline-scanner --help
```

## Combining options

| Combination | Result |
| --- | --- |
| `--data-seed` without `--simulate` | error, exit code 2 |
| `--from-export` with `--simulate` | error, exit code 2 |
| `--no-report` with `--customer` or `--author` | error, exit code 2 |
| `--diagnostics` with output options | the output options have no effect |
| `--no-apps` with `--skip-app` | works; no application is checked |

## Typical tasks

**First run on a real computer**, in PowerShell as administrator:

```powershell
.\security-baseline-scanner.exe --diagnostics
.\security-baseline-scanner.exe --benchmark cis --level 1 --language en --output C:\assessment\
```

**Dashboard for a customer in two languages:**

```bash
security-baseline-scanner --benchmark cis --language en,de --customer "Example Ltd" --author "Jane Doe" --output results/
```

**Compare a computer with two baselines.** One run checks one baseline, so run it twice:

```bash
security-baseline-scanner --benchmark cis --language en --output results/cis.json
security-baseline-scanner --benchmark microsoft --language en --output results/microsoft.json
```

**Check in a pipeline or a scheduled task (PowerShell):**

```powershell
.\security-baseline-scanner.exe --benchmark cis --language en --no-report --fail-on high --output C:\assessment\
switch ($LASTEXITCODE) {
    0 { "No deviation of high severity" }
    4 { "Deviations of high severity remain" }
    3 { "Too little could be read for a grade: run it as administrator" }
    default { "Failed with exit code $LASTEXITCODE" }
}
```

## Legacy collector (Windows XP, 7 and 8.1)

.NET 10 does not run on these systems. `Legacy-Collector.exe` (.NET Framework 4.0) reads the computer and writes one file. It changes nothing.

1. Build it on any system:

   ```bash
   dotnet build src/ADSecurityScanner.Baseline.Legacy -c Release
   ```

   The program is `src/ADSecurityScanner.Baseline.Legacy/bin/Release/net40/Legacy-Collector.exe`.

2. Run it on the old computer as administrator:

   ```powershell
   .\Legacy-Collector.exe --output E:\exports\
   ```

3. Assess the file on another computer with [`--from-export`](#--from-export-exportjson).

| Option | Meaning |
| --- | --- |
| `--output <path>` | a file, or a folder (end it with a backslash). Default: `<computer>-<time>-Export.json` in the current folder. |
| `--help` | the options; `-h` and `/?` do the same |

Its exit codes are 0 (done), 1 (error) and 2 (invalid command line). The export is as confidential as a findings file: copy it encrypted and delete it after
the assessment.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | error; also when the findings file was written but the dashboard was not |
| 2 | invalid command line |
| 3 | done, but too little could be assessed for a grade |
| 4 | done, and `--fail-on` found deviations |

When several apply, 1 wins over 3, and 3 over 4.

## Troubleshooting

| Message or symptom | What to do |
| --- | --- |
| `You must install or update .NET to run this application` | only a newer .NET than 10 is installed: set `DOTNET_ROLL_FORWARD=LatestMajor` (PowerShell: `$env:DOTNET_ROLL_FORWARD = "LatestMajor"`), or use the published program |
| `A live scan reads the local Windows computer and needs Windows` | run it on Windows, or use `--simulate` or `--from-export` |
| `There is no baseline '...'` | the message lists the available ids |
| `There is no baseline catalog for this computer` | name a baseline with `--benchmark` |
| Many settings *not assessable*, exit code 3 | run it as administrator and look at `--diagnostics` |
| The warning says that the baseline is written for another system | choose `cis`, `microsoft` or `bsi` instead of an id, or accept it knowingly |
| The logo shows wrong characters | set `ADSECSCAN_ASCII`, see [Interactive start](#interactive-start) |
