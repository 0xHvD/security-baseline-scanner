# Build, run and publish the security-baseline-scanner

Prerequisites:
- .NET 10 SDK
- A live check needs Windows. Simulation mode and the tests run on any platform.

```bash
# build everything and run the tests
dotnet build ADSecurityScanner.slnx
dotnet test ADSecurityScanner.slnx

# try the tool with a simulated computer
dotnet run --project src/ADSecurityScanner.Baseline -- --simulate --data-seed data/baseline/seed-windows11.json
```

Publish a self-contained single-file executable for Windows (64-bit). It is run **elevated** (as administrator) on the computer that is to be checked:

```bash
dotnet publish src/ADSecurityScanner.Baseline -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish/win-x64
```

```powershell
.\security-baseline-scanner.exe --level 1 --language en,de --output C:\reports\   # a dialog asks for the baseline (the one that fits is preselected); --benchmark cis-server2022 names it
```

The tool names its results `security-baseline_<computer>_<os>_<yyyyMMdd-HHmm>.json`, `.html` and `.md`.
`--customer` and `--author` are shown in the dashboard; `--no-report` writes the findings file only. It needs no domain; `--simulate` runs it on any system.

### Windows XP, 7 and 8.1 (legacy collector)

.NET 10 does not run on these systems. The legacy collector (.NET Framework 4.0, no dependencies) reads the computer and writes one file; the
scanner assesses it on any other computer. The exe builds on every platform (reference assemblies from NuGet):

```bash
dotnet build src/ADSecurityScanner.Baseline.Legacy -c Release      # -> src/ADSecurityScanner.Baseline.Legacy/bin/Release/net40/Legacy-Collector.exe
python3 tools/build_legacy_collect_list.py                         # only after a change of cis-winxp, cis-win7 or cis-win81
```

On the old computer (as administrator; XP SP3 and Windows 7 need the .NET Framework 4.0, Windows 8.1 has 4.5):

```powershell
.\Legacy-Collector.exe --output E:\exports\      # writes <computer>-<time>-Export.json; reads only, changes nothing
```

Then, on the computer with the scanner:

```bash
security-baseline-scanner --from-export WS7-001-20261220-093000-Export.json --language en,de --output reports/
```

The baseline is chosen as usual (`cis-win7`, `cis-win81`, `cis-winxp` fit by build). The findings file says that the values come from the export
(`collection.limitations`, key `fromExport`, with collector version and time) and that the system has no support (`unsupportedOs`). The source of a
value (Group Policy, local policy) is "not determinable", because the collector does not read the policy sources; Microsoft Office is not checked.
The export contains confidential data like a findings file: copy it encrypted and delete it after the assessment.

`publish/win-x64/security-baseline-scanner.exe` runs without installing .NET. Before the first live run, run it with `--diagnostics` and see [`PERMISSIONS.md`](PERMISSIONS.md).
