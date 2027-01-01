using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Baseline.Core.Reporting;

/// <summary>Everything of one run that the findings file contains.</summary>
public sealed record BaselineRun(
    OsInfo Os,
    MachineSnapshot Snapshot,
    IReadOnlyList<LocalBaselineReport> Reports,
    IReadOnlyList<string> Messages,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    int Level,
    bool Simulation,
    bool Anonymize,
    string? ExceptionsFile,
    IReadOnlyList<ApplicationReport>? Applications = null,
    ExportOrigin? Export = null);

/// <summary>
/// An application checked in addition to the baseline of the operating system (for example Microsoft Office): what was found and the evaluated catalog.
/// <paramref name="Report"/> is <c>null</c> when no catalog covers the installation; <see cref="Message"/> then says why. <paramref name="Withheld"/> is
/// the reason (<c>true</c>: in German) when a catalog covers it but is not used next to the baseline of the system.
/// </summary>
public sealed record ApplicationReport(IApplicationDetector Application, ApplicationInstallation Installation, LocalBaselineReport? Report, Func<bool, string>? Withheld = null)
{
    public string Id => Application.Id;

    public string Title => Application.Title;

    /// <summary>Why the installation was not checked (English); <c>null</c> when it was.</summary>
    public string? Message => Report is null ? Withheld?.Invoke(false) ?? Application.NotCoveredWarning(Installation) : null;
}

/// <summary>
/// Writes the findings file of the baseline scanner: format 4.0, the one layout of every scanner (<c>docs/schema/findings.schema.json</c>). A baseline
/// document (<c>metadata.documentKind</c> <c>baseline</c>): one computer against one baseline, one entry per setting (<c>items[].setting</c>), the areas
/// of the baseline, the action plan by where a setting has to be changed (<see cref="BaselineActionPlan"/>), the hints on the implementation as
/// <c>notes</c> and the data of this scanner in <c>scannerData</c>. Every entry has a display status: Compliant and DefaultCompliant are met, Deviates
/// and NotConfigured are not met. The layouts before it (1.x) are described in docs/schema/findings-legacy.schema.json.
/// </summary>
public sealed partial class BaselineJsonExporter
{
    public const string SchemaVersion = FindingsDocument.SchemaVersion;

    /// <summary>The title of the documents (cover, window title, footer, dashboard).</summary>
    public const string ReportTitle = "Baseline Check";

    /// <summary>The name in <c>metadata.tool.name</c>.</summary>
    public const string ToolName = ToolInfo.BaselineName;

    [GeneratedRegex(@"S-1-5-21-\d+-\d+-\d+")]
    private static partial Regex DomainSid();

    /// <summary>The SID of a Microsoft Entra account: all four parts come from its object id.</summary>
    [GeneratedRegex(@"S-1-12-1-\d+-\d+-\d+-\d+")]
    private static partial Regex EntraSid();

    [GeneratedRegex("[^a-z0-9]+")]
    private static partial Regex NotSlug();

    /// <summary>The payload as text; <see cref="WriteAsync"/> writes it to a file.</summary>
    public string Serialize(BaselineRun run, string language)
    {
        using var languageScope = Loc.Use(language);
        return JsonSerializer.Serialize(Build(run, language), FindingsDocument.SerializerOptions);
    }

    public async Task WriteAsync(BaselineRun run, string path, string language, CancellationToken cancellationToken = default)
    {
        await OutputProtection.WriteTextAsync(path, Serialize(run, language), cancellationToken);
    }

    /// <summary>The id of an area: a slug of its (English) name, for example <c>account-policy</c>.</summary>
    public static string AreaId(string name) => NotSlug().Replace(name.ToLowerInvariant(), "-").Trim('-');

    /// <summary>
    /// One result as it is written to the file: the masked actual value, path of the source, layer, overridden values and note of the implementation, and
    /// its display status.
    /// </summary>
    private sealed record Written(LocalResult Result, string Actual, string SourcePath, WrittenLayer? Layer, List<WrittenOverride> Overridden, string? ImplementationNote, string Display)
    {
        public string Status => Result.Status.ToString();
    }

    private static object Build(BaselineRun run, string language)
    {
        var os = run.Os;
        var report = run.Reports.FirstOrDefault() ?? throw new InvalidOperationException("A baseline run without a baseline cannot be written.");
        var disguise = new Disguise(run.Anonymize, run.Snapshot.Policy, os);
        var collectionWarnings = run.Snapshot.Warnings.Concat(run.Messages).Select(disguise.Value).ToList();
        var policy = run.Snapshot.Policy;
        var sourcesComplete = policy.Unavailable is null && policy.Machine.Complete && policy.Users.Values.All(u => u.Complete);
        var summary = report.Summary;
        var written = report.Results.Select(r => Write(r, disguise)).ToList();
        var content = BuildReportContent(run, report, written, collectionWarnings.Count, sourcesComplete);
        var plan = BaselineActionPlan.Build(
            written.Select(w => new PlanSetting(w.Result.Setting.Base.Id, w.Status, w.Result.Setting.Base.Severity, w.Result.Setting.Base.Area,
                // the policy that sets a value without effect is right: grouped by area, not as a change of that policy
                w.Result.WithoutEffect ? null : w.Result.Implementation?.Kind.ToString(), w.Layer, w.Overridden.Where(o => o.Layer is not null).ToList())).ToList(),
            content.Packages);
        var text = BaselineManagementSummary.Build(new BaselineSummaryInput(
            summary.Grade, summary.CompliancePercent, summary.WeightedCompliancePercent, summary.Coverage, summary.Deviates, summary.DeviatesBySeverity["high"],
            summary.NotConfigured, summary.NotAssessable, summary.Manual, summary.Accepted,
            policy.Unavailable is null ? summary.ByImplementation : null, report.Selected.FitsComputer, run.Snapshot.Elevated, sourcesComplete));
        var hostName = run.Anonymize ? Pseudonym("host", os.Hostname) : os.Hostname;
        var domain = run.Anonymize && os.DomainJoined ? Pseudonym("domain", os.Domain) : os.Domain;
        var rated = summary.Assessed > 0;

        return new
        {
            metadata = new
            {
                schemaVersion = SchemaVersion,
                documentKind = "baseline",
                tool = new { product = ToolInfo.Product, name = ToolName, version = ToolInfo.Version() },
                reportTitle = ReportTitle,
                profileTitle = BaselineReportContent.ProfileTitle(report.Catalog.Name),
                profile = "baseline",
                language,
                startedAt = run.StartedAt,
                completedAt = run.CompletedAt,
                simulation = run.Simulation,
                anonymized = run.Anonymize,
                target = new
                {
                    kind = "host",
                    name = hostName,
                    displayName = string.IsNullOrEmpty(domain) ? hostName : $"{hostName} ({domain})",
                    domain
                }
            },
            managementSummary = new { grade = text.Grade, text = text.Text },
            rating = new
            {
                score = rated ? summary.WeightedCompliancePercent : (int?)null,
                scoreLabel = Loc.IsGerman ? "Gewichtete Konformität" : "Weighted conformity",
                grade = summary.Grade,
                coverage = summary.Coverage,
                counts = DisplayCounts.Of(written.Select(w => w.Display)),
                failBySeverity = FailBySeverity.Of(written.Select(w => (w.Display, w.Result.Setting.Base.Severity))),
                secondary = new[] { new RatingValue("compliancePercent", Loc.IsGerman ? "Konformität" : "Conformity", summary.CompliancePercent) }
            },
            collection = new { warnings = collectionWarnings, limitations = content.Limitations },
            reportContent = content,
            areas = summary.Areas.Select((a, n) => BuildArea(a, n + 1, written)).ToList(),
            actionPlan = plan,
            notes = content.Hints.Select(h => new DocumentNote(h.Key, null, h.Count, h.Text)).ToList(),
            items = written.Select(BuildItem).ToList(),
            applicationBaselines = (run.Applications ?? Array.Empty<ApplicationReport>()).Select(a => BuildApplication(a, disguise)).ToList(),
            scannerData = new
            {
                baseline = new
                {
                    id = report.Catalog.Id,
                    name = report.Catalog.Name,
                    source = report.Catalog.Source,
                    catalogVersion = report.Catalog.CatalogVersion,
                    level = report.Level,
                    fitsComputer = report.Selected.FitsComputer,
                    excluded = new { byLevel = report.Selected.ExcludedByLevel, byRole = report.Selected.ExcludedByRole, byVersion = report.Selected.ExcludedByVersion }
                },
                summary = new
                {
                    total = summary.Total,
                    assessed = summary.Assessed,
                    compliant = summary.Compliant,
                    deviates = summary.Deviates,
                    notConfigured = summary.NotConfigured,
                    defaultCompliant = summary.DefaultCompliant,
                    accepted = summary.Accepted,
                    manual = summary.Manual,
                    notAssessable = summary.NotAssessable,
                    notApplicable = summary.NotApplicable,
                    compliancePercent = summary.CompliancePercent,
                    deviatesBySeverity = summary.DeviatesBySeverity,
                    byImplementation = summary.ByImplementation
                },
                host = new
                {
                    name = hostName,
                    domain,
                    joined = os.DomainJoined,
                    role = os.Role switch { MachineRole.Workstation => "workstation", MachineRole.MemberServer => "member-server", _ => "domain-controller" },
                    roleSetByUser = os.RoleOverride is not null
                },
                os = new
                {
                    release = os.Release,
                    family = OsReleases.Title(os.Release),
                    caption = os.Caption,
                    edition = os.Edition,
                    build = os.BuildText,
                    architecture = os.Architecture,
                    windows11Release = os.Windows11Release,
                    featureRelease = os.FeatureRelease
                },
                level = run.Level,
                elevated = run.Snapshot.Elevated,
                policy = BuildPolicy(policy, disguise),
                installedRoles = run.Snapshot.InstalledRoles.OrderBy(r => r, StringComparer.Ordinal).ToList(),
                exceptionsFile = run.ExceptionsFile,
                collectors = run.Snapshot.Statistics.OrderBy(s => s.Key, StringComparer.Ordinal)
                    .Select(s => new { collector = s.Key, read = s.Value.Read, notFound = s.Value.NotFound, failed = s.Value.Failed }).ToList()
            }
        };
    }

    /// <summary>
    /// An application checked in addition to the baseline of the system (Microsoft Office): the installation that was found, the baseline, the rating
    /// in the model of the baseline (weighted conformity), the areas (the products of the benchmark) and the entries. Its entries are not part of
    /// <c>items</c>, the rating, the areas or the action plan of the system.
    /// </summary>
    private static object BuildApplication(ApplicationReport application, Disguise disguise)
    {
        var report = application.Report;
        var written = report is null ? new List<Written>() : report.Results.Select(r => Write(r, disguise)).ToList();
        var summary = report?.Summary;
        return new
        {
            id = application.Id,
            title = application.Title,
            installation = Installation(application.Installation),
            assessed = report is not null,
            text = ApplicationText(application),
            baseline = report is null ? null : new
            {
                id = report.Catalog.Id,
                name = report.Catalog.Name,
                source = report.Catalog.Source,
                catalogVersion = report.Catalog.CatalogVersion,
                level = report.Level,
                excluded = new { byLevel = report.Selected.ExcludedByLevel, byRole = report.Selected.ExcludedByRole, byVersion = report.Selected.ExcludedByVersion }
            },
            rating = summary is null ? null : new
            {
                score = summary.Assessed > 0 ? summary.WeightedCompliancePercent : (int?)null,
                scoreLabel = Loc.IsGerman ? "Gewichtete Konformität" : "Weighted conformity",
                grade = summary.Grade,
                coverage = summary.Coverage,
                counts = DisplayCounts.Of(written.Select(w => w.Display)),
                failBySeverity = FailBySeverity.Of(written.Select(w => (w.Display, w.Result.Setting.Base.Severity))),
                secondary = new[] { new RatingValue("compliancePercent", Loc.IsGerman ? "Konformität" : "Conformity", summary.CompliancePercent) }
            },
            areas = summary is null ? new List<object>() : summary.Areas.Select((a, n) => BuildArea(a, n + 1, written)).ToList(),
            items = written.Select(BuildItem).ToList()
        };
    }

    /// <summary>The installation of an application: <c>product</c> and <c>version</c>, then the fields of the application (Office: installType, ...).</summary>
    private static Dictionary<string, object?> Installation(ApplicationInstallation installation)
    {
        var fields = new Dictionary<string, object?> { ["product"] = installation.Product, ["version"] = installation.Version };
        foreach (var (name, value) in installation.Details)
        {
            fields[name] = value;
        }

        return fields;
    }

    /// <summary>The lead of the chapter of an application: what was found and what was checked, or why nothing was checked.</summary>
    private static string ApplicationText(ApplicationReport application) =>
        application.Application.StateText(application.Installation, Loc.IsGerman) is { } state ? $"{LeadText(application)} {state}" : LeadText(application);

    private static string LeadText(ApplicationReport application)
    {
        var found = application.Installation.Display;
        var name = application.Application.ShortName;
        if (application.Report is not { } report)
        {
            return $"{(Loc.IsGerman ? "Gefunden" : "Found")}: {found}. {application.Withheld?.Invoke(Loc.IsGerman) ?? application.Application.NotCoveredText(application.Installation, Loc.IsGerman)}";
        }

        var users = report.Results.Count(r => r.Setting.Base.Hive.Equals("User", StringComparison.OrdinalIgnoreCase));
        var count = report.Results.Count;
        var archived = !report.Catalog.Archived
            ? string.Empty
            : Loc.IsGerman
                ? $" Der Benchmark ist archiviert und wird nicht mehr gepflegt: Richtlinien neuerer Versionen von {name} prüft er nicht."
                : $" The benchmark is archived and no longer maintained: it does not check the policies of newer versions of {name}.";
        var preferences = !report.Results.Any(r => r.Setting.Collector == CollectorNames.FirefoxPrefs)
            ? string.Empty
            : Loc.IsGerman
                ? " Die Einstellungen sind Einstellungen von about:config: Sie werden aus der Autoconfig-Datei (mozilla.cfg) und den Standardwerten im Installationsordner und aus prefs.js und user.js jedes Firefox-Profils gelesen; ohne erzwungenen Wert entscheidet das schlechteste Profil."
                : " The settings are about:config preferences: they are read from the autoconfig file (mozilla.cfg) and the default values in the installation folder and from prefs.js and user.js of every Firefox profile; without an enforced value the worst profile decides.";
        var userPolicies = !report.Results.Any(r => r.Setting.Collector == CollectorNames.Registry && UserPolicyFallback.Applies(r.Setting.Base.Key))
            ? string.Empty
            : Loc.IsGerman
                ? $" Geprüft werden wie im Benchmark die Computerrichtlinien. Fehlt eine, wendet {name} dieselbe Richtlinie als Benutzerrichtlinie an, wenn ein Benutzer sie hat; die Hinweise der Einstellungen nennen solche Benutzerrichtlinien der angemeldeten Profile, die Bewertung ändern sie nicht."
                : $" As in the benchmark, the computer policies are checked. Where one is missing, {name} applies the same policy as a user policy when a user has it; the notes of the settings name such user policies of the loaded profiles, they do not change the rating.";
        if (users == 0)
        {
            return Loc.IsGerman
                ? $"Gefunden: {found}. Zusätzlich zur Baseline des Betriebssystems wurde {name} gegen {report.Catalog.Name} geprüft: {Plural.Count(count, "Einstellung", "Einstellungen")}.{archived}{preferences}{userPolicies} Die Ergebnisse gehen nicht in die Bewertung des Betriebssystems ein."
                : $"Found: {found}. In addition to the baseline of the operating system, {name} was checked against {report.Catalog.Name}: {Plural.Count(count, "setting", "settings")}.{archived}{preferences}{userPolicies} The results do not enter the rating of the operating system.";
        }

        return Loc.IsGerman
            ? $"Gefunden: {found}. Zusätzlich zur Baseline des Betriebssystems wurde {name} gegen {report.Catalog.Name} geprüft: {count} Einstellungen, davon {users} Benutzereinstellungen.{archived} Benutzereinstellungen werden in den angemeldeten Benutzerprofilen gelesen; ohne angemeldeten Benutzer sind sie nicht bewertbar. Die Ergebnisse gehen nicht in die Bewertung des Betriebssystems ein."
            : $"Found: {found}. In addition to the baseline of the operating system, {name} was checked against {report.Catalog.Name}: {count} settings, {users} of them user settings.{archived} User settings are read in the loaded user profiles; without a signed-in user they cannot be assessed. The results do not enter the rating of the operating system.";
    }

    /// <summary>
    /// The texts of the report that are specific to this scanner. A run checks one baseline; its numbers, name, id and level go in, and the ids and
    /// implementations of all results as they are written to the file (an overridden value counts only when it names a layer).
    /// </summary>
    private static ReportContent BuildReportContent(BaselineRun run, LocalBaselineReport report, IReadOnlyList<Written> written, int collectionWarnings, bool sourcesComplete) =>
        BaselineReportContent.Build(new BaselineMethodInput(
            report.Summary.Total, report.Selected.ExcludedByLevel, report.Selected.ExcludedByRole, report.Selected.ExcludedByVersion,
            run.Anonymize, collectionWarnings, written.Select(w => w.Result.Setting.Base.Id),
            report.Catalog.Name, report.Catalog.Id, report.Level, report.Summary.Areas.Count,
            run.Simulation, run.Snapshot.Elevated,
            written.Select(w => new WrittenResult(w.Status, w.Result.Implementation?.Kind.ToString(), w.Overridden.Any(o => o.Layer is not null))),
            report.Selected.FitsComputer, sourcesComplete,
            OsReleases.IsOutOfSupport(run.Snapshot.Os.Release) ? OsReleases.Title(run.Snapshot.Os.Release) : null,
            OsReleases.EndOfSupport(run.Snapshot.Os.Release), run.Export));

    /// <summary>
    /// An area of the baseline: the id is a slug of its name, the order is alphabetical. The score is the share of the met, assessable settings
    /// (<c>null</c> when none could be rated); the baseline gives no grade per area.
    /// </summary>
    private static object BuildArea(AreaSummary area, int order, IReadOnlyList<Written> written)
    {
        var inArea = written.Where(w => w.Result.Setting.Base.Area == area.Name).ToList();
        var counts = DisplayCounts.Of(inArea.Select(w => w.Display));
        return new
        {
            id = AreaId(area.Name),
            order,
            title = area.Name,
            shortTitle = area.Name,
            summary = string.Empty,
            status = counts.Fail > 0 ? "fail" : counts.Pass + counts.Accepted > 0 ? "pass" : "notAssessed",
            score = area.Assessed == 0 ? (int?)null : area.CompliancePercent,
            grade = (string?)null,
            counts,
            itemIds = inArea.Select(w => w.Result.Setting.Base.Id).ToList(),
            openItemIds = inArea.Where(w => w.Display == DisplayStatus.Fail)
                .OrderByDescending(w => BaselineActionPlan.Weight(w.Result.Setting.Base.Severity))
                .ThenBy(w => w.Result.Status == LocalStatus.Deviates ? 0 : 1)
                .ThenBy(w => w.Result.Setting.Base.Id, BaselineActionPlan.NaturalOrder.Instance)
                .Select(w => w.Result.Setting.Base.Id).ToList(),
            byImplementation = area.ByImplementation
        };
    }

    private static Written Write(LocalResult result, Disguise disguise)
    {
        var implementation = result.Implementation;
        var overridden = implementation is null
            ? new List<WrittenOverride>()
            : (implementation.Overridden ?? Array.Empty<OverriddenValue>()).Select(o => new WrittenOverride(disguise.Layer(o.Layer), disguise.Value(o.Value))).ToList();
        return new Written(result with { Note = result.Note is null ? null : disguise.Value(result.Note) }, disguise.Value(result.Actual), disguise.Text(result.Source?.Path), implementation is null ? null : disguise.Layer(implementation.Layer),
            overridden, implementation?.Note is null ? null : disguise.Value(implementation.Note), DisplayStatus.OfSetting(result.Status.ToString()));
    }

    /// <summary>
    /// A setting: the core of the entry (the title in English, the area, the description and the reason from the explanation of the setting, the
    /// recommendation for a setting not met) and the data of the setting.
    /// </summary>
    private static object BuildItem(Written w)
    {
        var result = w.Result;
        var s = result.Setting.Base;
        var doc = BaselineDocs.For(s);
        var implementation = result.Implementation;
        var area = AreaId(s.Area);
        return new
        {
            id = s.Id,
            kind = "setting",
            title = s.Title,
            area,
            areas = new[] { area },
            severity = s.Severity,
            status = w.Status,
            displayStatus = w.Display,
            summary = doc?.Why ?? string.Empty,
            description = doc?.Description ?? string.Empty,
            // built from the values as they are written to the file (masked with --anonymize)
            recommendation = result.WithoutEffect && result.Status == LocalStatus.Deviates ? BaselineReportContent.SwitchDefenderOn(result.Expected) : BaselineReportContent.Recommendation(w.Status, result.Expected, w.Actual, implementation?.Kind.ToString(), w.Layer, w.Overridden),
            controls = BaselineControlMap.For(s),
            setting = new
            {
                expected = result.Expected,
                actual = w.Actual,
                cisId = string.IsNullOrEmpty(s.CisId) ? null : s.CisId,
                section = string.IsNullOrEmpty(result.Setting.Section) ? null : result.Setting.Section,
                profile = string.IsNullOrEmpty(s.Profile) ? null : s.Profile,
                source = result.Source is null ? null : new
                {
                    collector = result.Source.Collector,
                    path = w.SourcePath,
                    name = result.Source.Name,
                    type = result.Source.Type,
                    note = result.Source.Note
                },
                explanation = doc is null ? null : new { title = doc.Title, description = doc.Description, why = doc.Why, impact = doc.Impact },
                implementation = implementation is null
                    ? null
                    : new
                    {
                        kind = implementation.Kind.ToString(),
                        confidence = JsonNamingPolicy.CamelCase.ConvertName(implementation.Confidence.ToString()),
                        basis = implementation.Basis,
                        layer = w.Layer,
                        overridden = w.Overridden,
                        note = w.ImplementationNote
                    },
                note = result.Note
            }
        };
    }

    /// <summary>Where the values come from on this computer: the applied Group Policy objects, the local Group Policy, MDM, and how the security policy was read.</summary>
    private static object BuildPolicy(PolicySources policy, Disguise disguise) => new
    {
        readable = policy.Unavailable is null,
        problem = policy.Unavailable is null ? null : disguise.Value(policy.Unavailable),
        domainJoined = policy.DomainJoined,
        securityPolicy = policy.SecurityPolicy switch { SecurityPolicyScope.Merged => "merged", SecurityPolicyScope.LocalOnly => "localOnly", _ => "unavailable" },
        complete = policy.Unavailable is null && policy.Machine.Complete && policy.Users.Values.All(u => u.Complete),
        mdm = new { enrolled = policy.Mdm.Enrolled, provider = policy.Mdm.ProviderId },
        appliedGpos = policy.Machine.Layers.Where(l => l.Kind == PolicyLayerKind.DomainGpo)
            .Select(l => new { layer = disguise.Layer(l.ToRef()), settings = l.Count }).ToList(),
        localGpo = policy.Machine.Layers.FirstOrDefault(l => l.Kind == PolicyLayerKind.LocalGpo) is { } local ? new { present = true, settings = local.Count } : new { present = false, settings = 0 },
        localSecurityPolicy = policy.Machine.Layers.Any(l => l.Kind == PolicyLayerKind.LocalSecurityPolicy)
    };

    /// <summary>
    /// What <c>--anonymize</c> hides: domain SIDs, SIDs of Microsoft Entra accounts, the names of the computer and its domain inside a value or a note, and the names, links and ids of the Group Policy objects (they name the customer's structure). A GPO gets
    /// a fixed label by its position (<c>GPO-1</c> is the strongest), like the host name.
    /// </summary>
    private sealed class Disguise
    {
        private readonly bool _anonymize;
        private readonly Dictionary<string, string> _aliases = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _replacements = new(StringComparer.OrdinalIgnoreCase);
        private readonly Regex? _policyNames;
        private readonly List<(Regex Pattern, string Alias)> _ownNames = new();

        public Disguise(bool anonymize, PolicySources policy, OsInfo os)
        {
            _anonymize = anonymize;
            if (!anonymize)
            {
                return;
            }

            var layers = policy.Machine.Layers.Concat(policy.Users.Values.SelectMany(u => u.Layers)).Where(l => l.Kind == PolicyLayerKind.DomainGpo).ToList();
            foreach (var layer in layers)
            {
                var key = layer.Id ?? layer.Name;
                if (_aliases.ContainsKey(key))
                {
                    continue;
                }

                var alias = $"GPO-{_aliases.Count + 1}";
                _aliases[key] = alias;
                foreach (var real in new[] { layer.Name, layer.Id, layer.Link })
                {
                    if (real is { Length: >= 3 })
                    {
                        _replacements.TryAdd(real, real == layer.Link ? "(hidden)" : real == layer.Id ? "{" + alias + "}" : alias);
                    }
                }
            }

            // one pass, the longest first: a link contains names that a shorter entry may contain as well, and an alias is never replaced again
            if (_replacements.Count > 0)
            {
                _policyNames = new Regex(string.Join('|', _replacements.Keys.OrderByDescending(k => k.Length).Select(Regex.Escape)), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            }

            // "wsus.contoso.com" and "CONTOSO\svc" name the domain, a UNC path or URL the computer; only whole names count
            if (os.DomainJoined && os.Domain.Length >= 3)
            {
                AddOwnName(Regex.Escape(os.Domain), "DOMAIN-1");
                AddOwnName(Regex.Escape(os.Domain.Split('.')[0]) + @"(?=\\)", "DOMAIN-1");
            }

            if (os.Hostname.Length >= 3)
            {
                AddOwnName(Regex.Escape(os.Hostname), "HOST-1");
            }
        }

        private void AddOwnName(string pattern, string alias) =>
            _ownNames.Add((new Regex($"(?<![A-Za-z0-9_-]){pattern}(?![A-Za-z0-9_-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), alias));

        /// <summary>A value, note or warning: as <see cref="Text"/>, and the names of the computer and its domain are hidden as well (never in a registry path).</summary>
        public string Value(string? text)
        {
            var masked = Text(text);
            foreach (var (pattern, alias) in _ownNames)
            {
                masked = pattern.Replace(masked, alias);
            }

            return masked;
        }

        public string Text(string? text)
        {
            if (text is null)
            {
                return string.Empty;
            }

            if (!_anonymize)
            {
                return text;
            }

            var masked = EntraSid().Replace(DomainSid().Replace(text, "S-1-5-21-x-x-x"), "S-1-12-1-x-x-x-x");
            return _policyNames is null ? masked : _policyNames.Replace(masked, m => _replacements[m.Value]);
        }

        public WrittenLayer? Layer(LayerRef? layer) => layer is null
            ? null
            : new WrittenLayer(layer.Kind, layer.Kind == "domain-gpo" ? Text(layer.Name) : layer.Name, _anonymize ? null : layer.Id, _anonymize ? null : layer.Link, layer.Precedence);
    }

    /// <summary>A name that hides the real one. A hash of the name would be guessable for common host names, so the pseudonym is a fixed label (a file describes one computer).</summary>
    private static string Pseudonym(string prefix, string value) => string.IsNullOrEmpty(value) ? string.Empty : prefix.ToUpperInvariant() + "-1";
}
