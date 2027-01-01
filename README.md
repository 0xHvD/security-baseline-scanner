# security-baseline-scanner

**Read-only check of one Windows computer against a CIS, Microsoft or BSI security baseline, with one dashboard.**

[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)](https://dotnet.microsoft.com/download)
![Platform: Windows (live), any (simulation)](https://img.shields.io/badge/platform-Windows%20%28live%29%20%7C%20any%20%28simulation%29-lightgrey)
![Read only](https://img.shields.io/badge/system%20access-read%20only-2ea44f)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE.md)

```text
███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗
██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝
███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝
╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝
███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║
╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝
██████╗  █████╗ ███████╗███████╗██╗     ██╗███╗   ██╗███████╗
██╔══██╗██╔══██╗██╔════╝██╔════╝██║     ██║████╗  ██║██╔════╝
██████╔╝███████║███████╗█████╗  ██║     ██║██╔██╗ ██║█████╗
██╔══██╗██╔══██║╚════██║██╔══╝  ██║     ██║██║╚██╗██║██╔══╝
██████╔╝██║  ██║███████║███████╗███████╗██║██║ ╚████║███████╗
╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝╚═╝╚═╝  ╚═══╝╚══════╝
███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
```

The scanner reads the settings of a computer, compares each one with the recommended value and says where the value comes from. It changes nothing, and
needs no domain and no network connection.

```text
security-baseline-scanner  ──►  *.json  ──►  *.html   dashboard: filter, search, export
                                        ──►  *.md     the same content, machine-readable
```

> [!IMPORTANT]
> This is a pre-release. The assessment is tested with simulated computers; the collectors that read a real Windows system are **not yet verified on
> Windows**. Run `--diagnostics` first and compare samples with your own tools before you rely on the results. Only scan computers you are authorized to assess.

## Contents

[Features](#features) · [Quick start](#quick-start) · [Usage](#usage) · [Baselines](#baselines) · [Requirements](#requirements) ·
[Handling the results](#handling-the-results) · [Documentation](#documentation) · [Development](#development) · [Contributing](#contributing) ·
[License](#license)

## Features

- **23 baselines** of CIS, Microsoft and BSI for Windows clients and servers; the one that fits the computer is preselected.
- **Applications included**: Microsoft Office, Edge, Google Chrome, Mozilla Firefox and Microsoft Defender Antivirus are checked when they are installed.
- **Where a value comes from**: Group Policy, local policy, MDM, a local setting or the Windows default.
- **No guessing**: a value that could not be read is *not assessable*, never compliant and never a deviation.
- **Every setting explained**: what it does, why it matters and what a change affects.
- **Old Windows**: a small collector reads Windows XP, 7 and 8.1; the assessment runs on another computer.
- **Accepted risks** with reason, owner and end date.
- **For automation**: `--fail-on` sets the exit code when deviations remain.
- **Machine-readable**: the dashboard also as Markdown, and all results as JSON with a schema.
- **English and German**, also both in one run.
- **Simulation mode**: simulated computers for trying the tool on Windows, macOS and Linux.

## Quick start

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). Try it on any system with a simulated computer:

```bash
dotnet run --project src/ADSecurityScanner.Baseline -- --simulate --data-seed data/baseline/seed-windows11.json --benchmark cis-win11 --language en
```

Open the `*.html` from the folder `reports/`. When only a newer .NET than 10 is installed, set `DOTNET_ROLL_FORWARD=LatestMajor` first.

To check a real computer, build the single-file program, copy it there and run it **as administrator**:

```bash
dotnet publish src/ADSecurityScanner.Baseline -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish/win-x64
```

```powershell
.\security-baseline-scanner.exe
```

`security-baseline-scanner.exe` needs no installed .NET. Without options it asks for the language and the baseline.

## Usage

```bash
security-baseline-scanner --benchmark cis --level 2                     # the CIS baseline that fits, level 2
security-baseline-scanner --benchmark microsoft-server2025-ms           # a certain baseline
security-baseline-scanner --language en,de --customer "Example Ltd"     # both languages, name in the dashboard
security-baseline-scanner --benchmark cis --fail-on high                # exit code 4 when a high deviation remains
```

| Option | Purpose |
| --- | --- |
| `--benchmark <id>\|cis\|microsoft\|bsi` | baseline to check |
| `--level 1\|2` | how strict |
| `--role auto\|workstation\|member-server\|domain-controller` | role of the computer |
| `--output <path>` | where the files are written |
| `--language en\|de\|en,de\|all` | language of the files |
| `--customer <name>` / `--author <name>` / `--no-report` | names in the dashboard, or the findings file only |
| `--exceptions <file>` / `--catalog <file>` | accepted risks, your own baseline |
| `--skip-app <id>` / `--no-office` / `--no-apps` | leave out applications |
| `--anonymize` | pseudonyms instead of names |
| `--fail-on high\|medium\|any` | exit code 4 when deviations remain |
| `--from-export <file>` | assess Windows XP, 7 or 8.1 |
| `--simulate` / `--data-seed <file>` | simulated computer |
| `--diagnostics` | what each collector can read |
| `--help` | all options |

**[`HOW-TO.md`](HOW-TO.md) explains every option with examples**, all baseline ids, the exit codes and typical tasks.

## Baselines

| System | CIS | Microsoft | BSI |
| --- | :---: | :---: | :---: |
| Windows 11 | ✓ | 25H2, 26H2 | |
| Windows 10 | ✓ (also stand-alone) | 20H2, 22H2 | SiSyPHuS |
| Windows Server 2025 | ✓ | ✓ | |
| Windows Server 2022 | ✓ (also stand-alone) | ✓ | |
| Windows Server 20H2 | | ✓ | |
| Windows Server 2019 | ✓ (also stand-alone) | ✓ | |
| Windows 8.1, 7, XP (through the legacy collector) | ✓ | | |

The ids and versions are in [`HOW-TO.md`](HOW-TO.md#--benchmark-idcismicrosoftbsi).

## Requirements

| For | You need |
| --- | --- |
| Checking a computer | Windows 10, 11 or Server 2019 to 2025 and an elevated prompt. Without elevation many values are *not assessable* ([`docs/PERMISSIONS.md`](docs/PERMISSIONS.md)). |
| Windows XP, 7, 8.1 | the legacy collector on that computer (.NET Framework 4.0), see [`HOW-TO.md`](HOW-TO.md#legacy-collector-windows-xp-7-and-81) |
| Simulation | any system that runs .NET 10 |
| Building | .NET 10 SDK |

## Handling the results

The files describe the weak spots of a computer. Store them encrypted, share them only with those who fix the findings, and never commit them: `reports/`
is git-ignored for that reason. Use `--anonymize` when names must not leave the organization, and check the file before you share it.

## Documentation

| Topic | Page |
| --- | --- |
| Every option with examples | [`HOW-TO.md`](HOW-TO.md) |
| Build, run, publish | [`docs/Run.md`](docs/Run.md) |
| Rights for a real computer | [`docs/PERMISSIONS.md`](docs/PERMISSIONS.md) |
| Accepted risks | [`docs/EXCEPTIONS.md`](docs/EXCEPTIONS.md) |
| Windows XP, 7 and 8.1 | [`HOW-TO.md`](HOW-TO.md#legacy-collector-windows-xp-7-and-81) |
| Sources of the baselines and their terms | [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md) |
| Catalog format and generators | [`docs/GPO-BASELINE.md`](docs/GPO-BASELINE.md) |
| Findings format 4.0 | [`docs/schema/FORMAT-4.0.md`](docs/schema/FORMAT-4.0.md), [`docs/schema/findings.schema.json`](docs/schema/findings.schema.json) |
| Changes | [`CHANGELOG.md`](CHANGELOG.md) |

## Development

```bash
dotnet build ADSecurityScanner.slnx
dotnet test ADSecurityScanner.slnx
```

```text
src/ADSecurityScanner.Core/             shared parts: policy parsers, catalog model, explanations, dashboard
src/ADSecurityScanner.Baseline.Core/    collectors, catalogs, assessment, export
src/ADSecurityScanner.Baseline/         the program
src/ADSecurityScanner.Baseline.Legacy/  collector for Windows XP, 7 and 8.1
tests/                                  unit and schema tests, run against simulated computers
data/baseline/                          simulated computers
docs/                                   documentation and the JSON schema
tools/                                  scripts that generate the catalogs
```

## Contributing

Issues and pull requests are welcome. Results from real computers help most: name the setting id, the value the scanner shows, the value Windows shows and
the Windows version. Remove real names before you post anything.

The catalogs are generated by `tools/`; do not edit them by hand. Run `dotnet test` before you open a pull request.

Please report a vulnerability in the scanner itself privately (*Security* > *Report a vulnerability* on GitHub), not in a public issue.

## License

The code is licensed under the [Apache License 2.0](LICENSE.md), Copyright 2026 Henri van Dorsten.

**The included catalogs are for non-commercial use only.** They are derived from publications of the Center for Internet Security, Microsoft and the BSI, which have
terms of their own: see [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md). This project is not affiliated with or
endorsed by any of them, and its results are no certification.
