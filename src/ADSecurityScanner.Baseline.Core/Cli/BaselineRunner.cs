using System.Globalization;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Baseline.Core.Rendering;
using ADSecurityScanner.Baseline.Core.Reporting;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Rendering;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Baseline.Core.Cli;

/// <summary>
/// The command-line front end of <c>security-baseline-scanner</c>, the security-baseline-scanner of the Security Scanner: checks the local computer against a security baseline and writes the
/// findings JSON and, from it, the dashboard (HTML and Markdown). The same pattern as the ad-security-scanner, with the options and the flow of a local scan.
/// </summary>
public sealed class BaselineRunner
{
    public const string ProgramName = "security-baseline-scanner";

    /// <summary>Exit codes: 0 done, 1 error, 2 invalid command line, 3 done but too little could be assessed for a grade, 4 done, but <c>--fail-on</c> found deviations.</summary>
    public const int Done = 0, Failed = 1, InvalidCommandLine = 2, TooLittleAssessed = 3, DeviationsFound = 4;

    private readonly TextWriter _out;
    private readonly TextWriter _error;
    private readonly TextReader _in;
    private readonly bool _interactive;
    private readonly bool _unicode = true;
    private readonly IReadOnlyList<IApplicationDetector> _detectors;
    private readonly IReadOnlyList<LocalCatalog> _applicationCatalogs;

    public BaselineRunner() : this(BaselineBanner.PrepareConsole())
    {
    }

    /// <summary>The console is prepared before its writers are taken: setting the encoding replaces them.</summary>
    private BaselineRunner(bool unicode) : this(Console.Out, Console.Error, Console.In, !Console.IsInputRedirected) => _unicode = unicode;

    /// <summary>
    /// For tests: the streams and whether a user is at the terminal are given, and optionally the applications looked for and their catalogs
    /// (default: <see cref="ApplicationDetectors.Builtin"/> and <see cref="LocalCatalog.Applications"/>).
    /// </summary>
    public BaselineRunner(TextWriter output, TextWriter error, TextReader input, bool interactive,
        IReadOnlyList<IApplicationDetector>? detectors = null, IReadOnlyList<LocalCatalog>? applicationCatalogs = null)
    {
        _out = output;
        _error = error;
        _in = input;
        _interactive = interactive;
        _detectors = detectors ?? ApplicationDetectors.Builtin;
        _applicationCatalogs = applicationCatalogs ?? LocalCatalog.Applications;
    }

    public async Task<int> RunAsync(string[] args)
    {
        try
        {
            return await RunCoreAsync(args);
        }
        catch (Exception ex)
        {
            _error.WriteLine($"[ERROR] Unexpected failure: {ex.Message}");
            _error.WriteLine(ex);
            return Failed;
        }
    }

    private async Task<int> RunCoreAsync(string[] args)
    {
        BaselineContext context;
        try
        {
            context = BaselineContext.FromCommandLine(args);
        }
        catch (ArgumentException ex)
        {
            _error.WriteLine($"[ERROR] {ex.Message}");
            PrintUsage();
            return InvalidCommandLine;
        }

        if (context.Help)
        {
            PrintUsage();
            return Done;
        }

        var interactiveStart = args.Length == 0 && _interactive;
        if (interactiveStart)
        {
            BaselineBanner.Write(_out, "Security Baseline Check", _unicode);
        }

        context = ChooseLanguage(context);
        Loc.SetProcessLanguage(context.Language);

        if (!string.IsNullOrWhiteSpace(context.OutputPath))
        {
            try
            {
                var planned = BaselineOutput.ResolveAll(context.OutputPath, new OsInfo(), context.Anonymize, context.Languages).Select(o => o.JsonPath);
                ReportOutput.EnsureNoInput(planned, context.CatalogPaths.Concat(new[] { context.ExceptionsPath, context.DataSeedPath, context.ExportPath }).ToArray());
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                _error.WriteLine($"[ERROR] The output path '{context.OutputPath}' cannot be used: {ex.Message}");
                return Failed;
            }
        }

        // the catalogs and the exceptions are read before the (long) collection, not after it
        var custom = new List<LocalCatalog>();
        foreach (var path in context.CatalogPaths)
        {
            try
            {
                custom.Add(LocalCatalog.Load(path));
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                _error.WriteLine($"[ERROR] {ex.Message}");
                return Failed;
            }
        }

        var unknownApp = context.SkippedApplications.Keys.FirstOrDefault(id => !_detectors.Any(d => d.Id.Equals(id, StringComparison.OrdinalIgnoreCase)));
        if (unknownApp is not null)
        {
            _error.WriteLine($"[ERROR] There is no application '{unknownApp}'. Known: {string.Join(", ", _detectors.Select(d => d.Id))}.");
            PrintUsage();
            return InvalidCommandLine;
        }

        // a --catalog file that names an application is a catalog of that application, not a baseline of the system; it wins over the included ones
        var applicationCatalogs = custom.Where(c => c.IsApplication).Concat(_applicationCatalogs).ToList();
        custom = custom.Where(c => !c.IsApplication).ToList();
        var available = LocalCatalog.Builtin.Concat(custom).ToList();
        if (context.CatalogId is { } wanted && !available.Any(c => c.Id.Equals(wanted, StringComparison.OrdinalIgnoreCase)))
        {
            _error.WriteLine($"[ERROR] There is no baseline '{wanted}'. Available: {string.Join(", ", available.Select(c => c.Id))}.");
            PrintUsage();
            return InvalidCommandLine;
        }

        var exceptions = RiskExceptionList.Empty;
        if (!string.IsNullOrWhiteSpace(context.ExceptionsPath))
        {
            try
            {
                exceptions = RiskExceptionList.Load(context.ExceptionsPath);
                _out.WriteLine($"Exceptions file : {context.ExceptionsPath} ({exceptions.Entries.Count} accepted risk(s))");
            }
            catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                _error.WriteLine($"[ERROR] {ex.Message}");
                return Failed;
            }
        }

        var probe = CreateProbe(context, out var probeError);
        if (probe is null)
        {
            _error.WriteLine($"[ERROR] {probeError}");
            return Failed;
        }

        var startedAt = DateTimeOffset.UtcNow;
        var os = probe.GetOsInfo();
        var request = new SelectionRequest(context.Benchmark, context.Level, custom, context.CatalogId);
        if (!context.BenchmarkGiven && _interactive && !context.Diagnostics)
        {
            request = ChooseBaseline(os, custom, request);
        }

        var selection = BaselineSelector.Select(os, LocalCatalog.Builtin, request);
        WriteBanner(context, os, selection, (probe as ExportedMachineProbe)?.Origin);
        foreach (var message in selection.Messages)
        {
            _error.WriteLine("[WARNING] " + message);
        }

        if (selection.Catalogs.Count == 0)
        {
            _error.WriteLine("[ERROR] There is no baseline catalog for this computer, so nothing can be assessed.");
            return Failed;
        }

        foreach (var warning in exceptions.Review(DateOnly.FromDateTime(DateTime.Now), Array.Empty<string>(),
                     selection.Catalogs.SelectMany(c => c.Catalog.Settings).Concat(applicationCatalogs.SelectMany(c => c.Settings)).Select(s => s.Id)))
        {
            _error.WriteLine("[WARNING] " + warning);
        }

        // the applications (Microsoft Office, ...): checked in addition to the baseline of the system when they are installed
        // the legacy collector does not read the registry of applications, so an export says nothing about them
        var found = FindApplications(context, probe, os, selection.Catalogs[0].Catalog, applicationCatalogs, probe is ExportedMachineProbe);

        var settings = selection.Catalogs.SelectMany(c => c.Settings).Concat(found.SelectMany(f => f.Selected?.Settings ?? Array.Empty<LocalSetting>())).ToList();
        _out.WriteLine($"Collecting      : {settings.Count} setting(s) of {selection.Catalogs.Count + found.Count(f => f.Selected is not null)} catalog(s)");
        var snapshot = MachineSnapshot.Collect(probe, os, settings, step => _out.WriteLine("  reading " + step));

        if (context.Diagnostics)
        {
            WriteDiagnostics(snapshot);
            return Done;
        }

        var reports = selection.Catalogs.Select(c => LocalBaselineEngine.Evaluate(c, snapshot, context.Level, exceptions)).ToList();
        var applications = found
            .Select(f => new ApplicationReport(f.Detector, f.Installation, f.Selected is null ? null : LocalBaselineEngine.Evaluate(f.Selected, snapshot, context.Level, exceptions), f.Withheld))
            .ToList();
        var run = new BaselineRun(os, snapshot, reports, selection.Messages, startedAt, DateTimeOffset.UtcNow, context.Level, context.Simulate, context.Anonymize,
            string.IsNullOrWhiteSpace(context.ExceptionsPath) ? null : Path.GetFileName(context.ExceptionsPath), applications,
            (probe as ExportedMachineProbe)?.Origin);

        List<(string Language, string JsonPath)> outputs;
        try
        {
            outputs = BaselineOutput.ResolveAll(context.OutputPath, os, context.Anonymize, context.Languages);
            var exporter = new BaselineJsonExporter();
            foreach (var (language, jsonPath) in outputs)
            {
                await exporter.WriteAsync(run, jsonPath, language);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _error.WriteLine($"[ERROR] The findings file could not be written: {ex.Message}");
            return Failed;
        }

        return await WriteSummaryAsync(context, run, outputs);
    }

    private async Task<int> WriteSummaryAsync(BaselineContext context, BaselineRun run, List<(string Language, string JsonPath)> outputs)
    {
        _out.WriteLine();
        foreach (var report in run.Reports)
        {
            var s = report.Summary;
            _out.WriteLine(report.Catalog.Name);
            _out.WriteLine(string.Format(CultureInfo.InvariantCulture,
                "  {0} of {1} settings meet the baseline ({2}%, weighted {3}%, grade {4}); {5} deviate (high {6}, medium {7}, low {8}), {9} not configured, {10} not assessable",
                s.Compliant + s.DefaultCompliant, s.Assessed, s.CompliancePercent, s.WeightedCompliancePercent, s.Grade, s.Deviates,
                s.DeviatesBySeverity["high"], s.DeviatesBySeverity["medium"], s.DeviatesBySeverity["low"], s.NotConfigured, s.NotAssessable));
            var by = s.ByImplementation;
            _out.WriteLine(string.Format(CultureInfo.InvariantCulture,
                "  implemented by: {0} Group Policy, {1} local policy, {2} MDM, {3} local setting, {4} Windows default, {5} not determinable",
                by["groupPolicy"], by["localPolicy"], by["mdm"], by["localSetting"], by["default"], by["unknown"]));
        }

        foreach (var application in run.Applications ?? Array.Empty<ApplicationReport>())
        {
            if (application.Report is not { } report)
            {
                continue;
            }

            var s = report.Summary;
            _out.WriteLine($"{application.Title}: {report.Catalog.Name}");
            _out.WriteLine(string.Format(CultureInfo.InvariantCulture,
                "  {0} of {1} settings meet the baseline ({2}%, weighted {3}%, grade {4}); {5} deviate (high {6}, medium {7}, low {8}), {9} not configured, {10} not assessable",
                s.Compliant + s.DefaultCompliant, s.Assessed, s.CompliancePercent, s.WeightedCompliancePercent, s.Grade, s.Deviates,
                s.DeviatesBySeverity["high"], s.DeviatesBySeverity["medium"], s.DeviatesBySeverity["low"], s.NotConfigured, s.NotAssessable));
        }

        _out.WriteLine();
        foreach (var (_, jsonPath) in outputs)
        {
            _out.WriteLine($"Findings JSON written to {jsonPath}");
        }

        var documentsWritten = true;
        if (context.Documents is { } documents)
        {
            foreach (var (_, jsonPath) in outputs)
            {
                documentsWritten &= await DocumentWriter.WriteAsync(jsonPath, documents, (d, o) => new BaselineDashboard(d, o), _out, _error, text => text);
            }
        }

        _out.WriteLine("The files contain confidential information about this computer: store them encrypted and share them only with those who fix the findings.");
        if (context.Anonymize)
        {
            _out.WriteLine("The host name and domain SIDs were replaced by pseudonyms (--anonymize).");
        }

        foreach (var report in run.Reports.Where(r => r.Summary.Grade == "N/A"))
        {
            _error.WriteLine($"[WARNING] Only {report.Summary.Coverage}% of the settings of '{report.Catalog.Name}' could be read: there is no grade. See the collection warnings in the findings file.");
        }

        if (!documentsWritten)
        {
            return Failed;
        }

        if (run.Reports.Any(r => r.Summary.Grade == "N/A"))
        {
            return TooLittleAssessed;
        }

        // the grade of an application does not decide exit code 3 (the user settings of Office need a loaded profile), but its deviations count for --fail-on
        var applicationReports = (run.Applications ?? Array.Empty<ApplicationReport>()).Select(a => a.Report).OfType<LocalBaselineReport>();
        if (context.FailOn is { } failOn && run.Reports.Concat(applicationReports).Any(r => FailsOn(r, failOn)))
        {
            _error.WriteLine($"[WARNING] Deviations of severity '{failOn}' or higher were found (--fail-on).");
            return DeviationsFound;
        }

        return Done;
    }

    private static bool FailsOn(LocalBaselineReport report, string failOn)
    {
        var deviations = report.Summary.DeviatesBySeverity;
        return failOn switch
        {
            "high" => deviations["high"] > 0,
            "medium" => deviations["high"] + deviations["medium"] > 0,
            _ => report.Summary.Deviates > 0
        };
    }

    /// <summary>
    /// An application found on the computer and the settings of the catalog that covers it (<c>null</c> when none does, or when it is not used next to the
    /// baseline of the system: <paramref name="Withheld"/> then says why).
    /// </summary>
    private sealed record FoundApplication(IApplicationDetector Detector, ApplicationInstallation Installation, SelectedCatalog? Selected, Func<bool, string>? Withheld = null);

    /// <summary>
    /// Looks for every application that is not left out and picks the first of its catalogs that covers the installation; writes one line per
    /// application. A failure of the registry is a warning, not the end of the run.
    /// </summary>
    private List<FoundApplication> FindApplications(BaselineContext context, IMachineProbe probe, OsInfo os, LocalCatalog system, IReadOnlyList<LocalCatalog> catalogs, bool fromExport)
    {
        var found = new List<FoundApplication>();
        foreach (var detector in _detectors)
        {
            var label = $"{detector.Title}:";
            if (context.SkippedBy(detector.Id) is { } option)
            {
                _out.WriteLine($"{label} not checked ({option})");
                continue;
            }

            if (fromExport)
            {
                _out.WriteLine($"{label} not checked (not part of the export of the legacy collector)");
                continue;
            }

            ApplicationInstallation? installation;
            try
            {
                installation = detector.Detect(probe);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _error.WriteLine($"[WARNING] {detector.Title} could not be detected: {ex.Message}");
                continue;
            }

            if (installation is null)
            {
                _out.WriteLine($"{label} not installed");
                continue;
            }

            if (detector.StateText(installation, german: false) is { } state)
            {
                _error.WriteLine($"[WARNING] {installation.Display}: {state}");
            }

            var catalog = catalogs.FirstOrDefault(c => detector.Id.Equals(c.Application, StringComparison.OrdinalIgnoreCase)
                                                        && (c.WindowsVersions.Count == 0 || c.Fits(os.Release, os.Role, os.FeatureRelease)) && detector.Covers(installation, c));
            if (catalog is not null && detector.NotNextTo(catalog, system, german: false) is { } reason)
            {
                _out.WriteLine($"{label} {installation.Display}, not checked. {reason}");
                found.Add(new FoundApplication(detector, installation, null, german => detector.NotNextTo(catalog, system, german)!));
                continue;
            }

            var selected = catalog is null ? null : BaselineSelector.ForApplication(catalog, os, context.Level);
            _out.WriteLine($"{label} {installation.Display}{(selected is null ? string.Empty : $", {selected.Settings.Count} settings of {selected.Catalog.Name}")}");
            if (selected is null)
            {
                _error.WriteLine($"[WARNING] {detector.NotCoveredWarning(installation)}");
            }

            found.Add(new FoundApplication(detector, installation, selected));
        }

        return found;
    }

    private IMachineProbe? CreateProbe(BaselineContext context, out string? error)
    {
        error = null;
        if (context.Simulate)
        {
            try
            {
                return string.IsNullOrWhiteSpace(context.DataSeedPath)
                    ? SimulatedMachineProbe.Default(context.Role)
                    : SimulatedMachineProbe.FromFile(context.DataSeedPath, context.Role);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                error = ex.Message;
                return null;
            }
        }

        if (!string.IsNullOrWhiteSpace(context.ExportPath))
        {
            try
            {
                return ExportedMachineProbe.FromFile(context.ExportPath, context.Role);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                error = ex.Message;
                return null;
            }
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "A live scan reads the local Windows computer and needs Windows. Use --simulate to try the tool on this system, or --from-export for the file of the legacy collector.";
            return null;
        }

        return new WindowsMachineProbe(context.Role);
    }

    private BaselineContext ChooseLanguage(BaselineContext context)
    {
        if (context.Language is not null)
        {
            return context;
        }

        if (!_interactive || context.Diagnostics)
        {
            return context.WithLanguages(new[] { "en" });
        }

        _out.WriteLine("Select the language / Sprache wählen:");
        _out.WriteLine("  [1] English (default)");
        _out.WriteLine("  [2] Deutsch");
        _out.Write("Choice / Auswahl (Enter = English): ");
        var answer = (_in.ReadLine() ?? string.Empty).Trim().ToLowerInvariant();
        _out.WriteLine();
        return context.WithLanguages(new[] { answer is "2" or "de" or "d" or "deutsch" or "german" ? "de" : "en" });
    }

    /// <summary>
    /// The dialog: lists the baselines, the one that fits this computer is preselected, and an entry of the list or Enter chooses. A baseline that is not
    /// written for this computer can be chosen too; the findings file and a warning say so.
    /// </summary>
    private SelectionRequest ChooseBaseline(OsInfo os, IReadOnlyList<LocalCatalog> custom, SelectionRequest request)
    {
        var options = BaselineSelector.Options(os, LocalCatalog.Builtin, custom, request.Benchmark);
        if (options.Count <= 1)
        {
            return request;
        }

        var preselected = Math.Max(0, options.ToList().FindIndex(o => o.IsDefault));
        _out.WriteLine("Select the baseline / Baseline wählen:");
        for (var i = 0; i < options.Count; i++)
        {
            var option = options[i];
            var hint = option.IsDefault ? "  <- fits this computer (preselected)" : option.Fits ? string.Empty : "  (written for another system or role)";
            _out.WriteLine($"  [{i + 1}] {option.Catalog.Name}{hint}");
        }

        _out.Write($"Choice / Auswahl (Enter = {preselected + 1}): ");
        var answer = (_in.ReadLine() ?? string.Empty).Trim();
        _out.WriteLine();
        var index = int.TryParse(answer, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) && number >= 1 && number <= options.Count ? number - 1 : preselected;
        // the preselected baseline is the automatic one: naming it would only add a warning when no baseline fits
        return options.Any(o => o.IsDefault) && index == preselected ? request : request with { CatalogId = options[index].Catalog.Id };
    }

    private void WriteBanner(BaselineContext context, OsInfo os, BaselineSelection selection, ExportOrigin? export)
    {
        _out.WriteLine($"{ToolInfo.Product} {ToolInfo.Version()}");
        var title = $"{ToolInfo.BaselineName}: Security Baseline Check";
        _out.WriteLine(title);
        _out.WriteLine(new string('-', title.Length));
        _out.WriteLine($"Computer        : {(context.Anonymize ? "(hidden by --anonymize)" : os.Hostname)}");
        _out.WriteLine($"Operating system: {os.Caption} (build {os.BuildText})");
        _out.WriteLine($"Role            : {BaselineSelector.RoleName(os.Role)}{(os.RoleOverride is null ? string.Empty : " (set with --role)")}");
        _out.WriteLine($"Baseline        : {(selection.Catalogs.Count == 0 ? "none" : string.Join("; ", selection.Catalogs.Select(c => $"{c.Catalog.Name} ({c.Settings.Count} settings)")))}");
        _out.WriteLine(selection.Catalogs.Any(c => c.Catalog.IsBsi)
            ? $"Protection need : {(context.Level >= 2 ? "high (level 2)" : "normal (level 1)")}"
            : $"CIS level       : {context.Level}");
        _out.WriteLine($"Simulation mode : {(context.Simulate ? "enabled" : "disabled")}");
        if (export is not null)
        {
            _out.WriteLine($"Data source     : export of the {export.Collector} {export.Version}, collected {(export.CollectedAt is { } at ? at.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "at an unknown time")}");
        }
        _out.WriteLine();
    }

    private void WriteDiagnostics(MachineSnapshot snapshot)
    {
        _out.WriteLine();
        _out.WriteLine("Collector diagnostics");
        _out.WriteLine("---------------------");
        _out.WriteLine($"Elevated: {snapshot.Elevated}");
        foreach (var (collector, (read, notFound, failed)) in snapshot.Statistics.OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            _out.WriteLine($"{collector,-22}: {read} read, {notFound} not found, {failed} failed");
        }

        _out.WriteLine($"Server roles found    : {(snapshot.InstalledRoles.Count == 0 ? "none" : string.Join(", ", snapshot.InstalledRoles.OrderBy(r => r, StringComparer.Ordinal)))}");
        WritePolicyDiagnostics(snapshot.Policy);
        foreach (var warning in snapshot.Warnings)
        {
            _out.WriteLine("[WARNING] " + warning);
        }
    }

    /// <summary>What the scanner found of the sources of the policy values: the lab test of the attribution starts here.</summary>
    private void WritePolicyDiagnostics(PolicySources policy)
    {
        if (policy.Unavailable is { } reason)
        {
            _out.WriteLine($"Policy sources        : not read ({reason})");
            return;
        }

        var gpos = policy.Machine.Layers.Where(l => l.Kind == PolicyLayerKind.DomainGpo).ToList();
        _out.WriteLine($"Policy sources        : {gpos.Count} Group Policy object(s), local Group Policy {(policy.Machine.Layers.Any(l => l.Kind == PolicyLayerKind.LocalGpo) ? "found" : "none")}, " +
                       $"MDM {(policy.Mdm.Enrolled ? "enrolled (" + policy.Mdm.ProviderId + ")" : "not enrolled")}, domain joined: {policy.DomainJoined}");
        _out.WriteLine($"Security policy       : {policy.SecurityPolicy}, complete: {policy.Machine.Complete && policy.Users.Values.All(u => u.Complete)}");
        foreach (var gpo in gpos)
        {
            _out.WriteLine($"  {gpo.Precedence,2}. {gpo.Name} {gpo.Id} ({gpo.Count} settings){(gpo.Link is null ? string.Empty : ", linked: " + gpo.Link)}");
        }
    }

    private void PrintUsage()
    {
        _out.WriteLine($"{ToolInfo.Product} {ToolInfo.Version()}");
        _out.WriteLine($"{ToolInfo.BaselineName}: Security Baseline Check");
        _out.WriteLine();
        _out.WriteLine($"Usage: {ProgramName} [--benchmark <id>|cis|microsoft|bsi] [--level 1|2] [--role auto|workstation|member-server|domain-controller]");
        _out.WriteLine("                     [--output <findings>] [--language en|de|en,de] [--exceptions <file.json>] [--catalog <catalog.json>]");
        _out.WriteLine("                     [--anonymize] [--simulate [--data-seed <seed.json>] | --from-export <export.json>] [--diagnostics] [--fail-on high|medium|any]");
        _out.WriteLine("                     [--skip-app <id>] [--no-office] [--no-apps] [--customer <name>] [--author <name>] [--no-report]");
        _out.WriteLine("Checks the local Windows computer (Windows 10, 11, Server 2019, 2022, 2025) against a security baseline and writes a findings file (JSON) and, made from it, the dashboard (HTML and Markdown).");
        _out.WriteLine("Windows XP, 7 and 8.1 are checked from the file of the legacy collector (--from-export).");
        _out.WriteLine("Run it elevated (as administrator); it only reads and changes nothing.");
        _out.WriteLine("  --benchmark    the baseline to check: an id (cis-server2022, cis-win11, microsoft-win10-20h2, microsoft-win11-25h2, microsoft-win11-26h2, microsoft-server2019-dc, microsoft-server2019-ms, microsoft-server20h2-dc, microsoft-server20h2-ms, microsoft-server2022-dc, microsoft-server2022-ms, microsoft-server2025-dc, microsoft-server2025-ms, bsi-win10, cis-win7, cis-win81, cis-winxp or the id of a --catalog file), or cis / microsoft / bsi for the one of that kind that fits.");
        _out.WriteLine("                 One run checks one baseline. Without --benchmark the baseline that fits this computer is preselected in a dialog (without a terminal it is used).");
        _out.WriteLine("                 A baseline that is not written for this computer can be chosen; the findings file says that it does not fit.");
        _out.WriteLine("  --level        CIS level: 1 (default, profile L1) or 2 (L1, L2 and the add-on profiles BL and NG);");
        _out.WriteLine("                 for the BSI baseline 1 is the normal protection need (ND, NE) and 2 adds the high one (HD)");
        _out.WriteLine("  --role         role of the computer; auto (default) reads it from the product type");
        _out.WriteLine("  --output       path of the findings file; its extension is replaced by .json (default: ./reports/security-baseline_<computer>_<os>_<yyyyMMdd-HHmm>.json)");
        _out.WriteLine("  --language     languages of the findings file: en (default), de, several as en,de or all (one file each); without it the program asks");
        _out.WriteLine("  --exceptions   JSON file with accepted risks (see docs/EXCEPTIONS.md; the id is the setting id)");
        _out.WriteLine("  --catalog      additional catalog file in the layout of docs/GPO-BASELINE.md (may be given several times)");
        _out.WriteLine("  --anonymize    replace the host name, the domain name and domain SIDs in the findings file");
        _out.WriteLine("  --customer     name of the customer on the dashboard (default: the computer)");
        _out.WriteLine("  --author       author on the dashboard");
        _out.WriteLine("  --no-report    write only the findings file");
        _out.WriteLine("  --simulate     use a simulated computer instead of the real one (works on any system)");
        _out.WriteLine("  --data-seed    JSON file that describes the simulated computer");
        _out.WriteLine("  --from-export  assess the file that the legacy collector (Legacy-Collector.exe) wrote on Windows XP, 7 or 8.1, instead of this computer");
        _out.WriteLine("  --diagnostics  print how many values each collector read instead of writing the findings file");
        _out.WriteLine("  --fail-on      exit code 4 when a deviation of at least that severity remains (default: never; the applications count as well)");
        _out.WriteLine($"  --skip-app     do not check this application (may be given several times): {string.Join(", ", _detectors.Select(d => d.Id))}");
        _out.WriteLine("                 By default every installed application is checked against its baseline, in addition to the baseline of the system.");
        _out.WriteLine("                 Microsoft Defender Antivirus is checked only next to a CIS baseline.");
        _out.WriteLine("  --no-office    short for --skip-app microsoft-office");
        _out.WriteLine("  --no-apps      check no application, only the baseline of the system");
        _out.WriteLine();
        _out.WriteLine("Exit codes: 0 done, 1 error, 2 invalid command line, 3 done, but too little could be assessed for a grade, 4 done, deviations found (--fail-on).");
    }
}

/// <summary>Where the findings files of a run are written.</summary>
public static class BaselineOutput
{
    public const string FindingsSuffix = ReportOutput.FindingsSuffix;

    /// <summary>
    /// One path per language: with one language the plain path, with several the language is added to the name. Without <c>--output</c> the files go to
    /// <c>./reports</c> and are named after the computer, the Windows version and the time; a directory as <c>--output</c> gets the same default name.
    /// </summary>
    public static List<(string Language, string JsonPath)> ResolveAll(string? outputPath, OsInfo os, bool anonymize, IReadOnlyList<string> languages, string? baseDirectory = null)
    {
        var system = os.Release is { } release ? (string.IsNullOrEmpty(os.FeatureRelease) ? release : $"{release}-{os.FeatureRelease}") : $"windows-{os.Build}";
        string Default(string folder) => Path.Combine(folder, ReportOutput.DefaultName(folder, "security-baseline", anonymize ? "HOST-1" : os.Hostname, system) + FindingsSuffix);
        string stem;
        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            stem = Directory.Exists(outputPath) || outputPath.EndsWith('/') || outputPath.EndsWith('\\') ? Default(outputPath) : outputPath;
        }
        else
        {
            stem = Default(Path.Combine(baseDirectory ?? Environment.CurrentDirectory, "reports"));
        }

        var directory = Path.GetDirectoryName(stem);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var name = ReportOutput.StemOf(stem);
        var languageList = languages.Count > 0 ? languages : new[] { "en" };
        return languageList.Count == 1
            ? new() { (languageList[0], Path.Combine(directory ?? string.Empty, name + FindingsSuffix)) }
            : languageList.Select(language => (language, Path.Combine(directory ?? string.Empty, $"{name}-{language}{FindingsSuffix}"))).ToList();
    }
}
