using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Baseline.Core.Reporting;

/// <summary>A source of policy values as it is written to the findings file (masked with <c>--anonymize</c>: name <c>GPO-n</c>, no id, no link).</summary>
public sealed record WrittenLayer(string Kind, string Name, string? Id, string? Link, int Precedence);

/// <summary>A source that defines another value than the one in force, as it is written to the findings file (layer and value masked).</summary>
public sealed record WrittenOverride(WrittenLayer? Layer, string Value);

/// <summary>
/// One result as it is written to the findings file, as far as the hints on the implementation need it: the status, <c>implementation.kind</c>
/// (<c>null</c> without an implementation) and whether <c>implementation.overridden</c> names at least one layer.
/// </summary>
public sealed record WrittenResult(string Status, string? Kind, bool Overridden);

/// <summary>
/// What the block <c>reportContent</c> of a baseline run is built from: the number of settings of the baseline (<c>summary.total</c>), the settings that were not
/// listed (by CIS level, role and Windows version), whether the file is anonymized, the number of collection warnings and the ids of the results; then the
/// name, id and CIS level of the baseline, the number of its areas, whether the run was simulated or elevated, the results as written to the file, whether
/// the baseline fits the computer and whether every policy source could be read; the operating system when Microsoft no longer supports it (with the end of
/// support), and the collector and time of the export when the data come from a file of the legacy collector (<c>--from-export</c>).
/// </summary>
public sealed record BaselineMethodInput(
    int Total,
    int ExcludedByLevel,
    int ExcludedByRole,
    int ExcludedByVersion,
    bool Anonymized,
    int CollectionWarnings,
    IEnumerable<string> ResultIds,
    string Name = "",
    string BaselineId = "",
    int Level = 1,
    int Areas = 0,
    bool Simulation = false,
    bool Elevated = true,
    IEnumerable<WrittenResult>? Results = null,
    bool FitsComputer = true,
    bool PolicySourcesComplete = true,
    string? OutOfSupportOs = null,
    DateOnly? EndOfSupport = null,
    ExportOrigin? Export = null);

/// <summary>Where the data of a run with <c>--from-export</c> come from: the collector that wrote the file, its version and the time of the collection.</summary>
public sealed record ExportOrigin(string Collector, string Version, DateTimeOffset? CollectedAt);

/// <summary>
/// The texts of the report that are specific to the security-baseline-scanner (<c>reportContent</c> of the findings file, format 4.0): cover, closing line,
/// the names of the run (profile, badge, mode, file prefix), the leads and titles of the chapters, the controls label, the text of an empty list and of a
/// setting that is not rated, the method chapter, the labels of the statuses, the baseline label, the labels of the implementation, its basis, the roles, the
/// security policy and the reasons for not listing a setting. The titles and goals of the groups of work packages, the hints, the note on incomplete policy
/// sources and the limitations of the run go to other parts of the file (<c>actionPlan</c>, <c>notes</c>, <c>collection.limitations</c>).
/// </summary>
public sealed record ReportContent(
    string Subject,
    string Claim,
    string Closing,
    string Profile,
    string Badge,
    string Mode,
    string FilePrefix,
    string AreasLead,
    string PlanLead,
    string PlanTitle,
    string PlanTeaser,
    string ManualReviewLead,
    string ControlsLabel,
    string NoOpenItems,
    ReportUnrated Unrated,
    ReportMethod Method,
    IReadOnlyDictionary<string, string> StatusLabels,
    string BaselineLabel,
    string ImplementationLead,
    IReadOnlyDictionary<string, ReportLabel> ImplementationKinds,
    IReadOnlyDictionary<string, string> Basis,
    IReadOnlyDictionary<string, string> Roles,
    IReadOnlyDictionary<string, string> SecurityPolicy,
    ReportExcludedReasons ExcludedReasons)
{
    /// <summary>The note on policy sources that could not all be read (<c>collection.limitations</c>, key <c>policySourcesIncomplete</c>).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string IncompleteSourcesNote { get; init; } = string.Empty;

    /// <summary>The titles and goals of the groups of work packages, by the key of the group (<see cref="BaselineActionPlan"/>).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, ReportPackage> Packages { get; init; } = new Dictionary<string, ReportPackage>();

    /// <summary>The notes on how the settings are implemented (<c>notes</c>).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<ReportHint> Hints { get; init; } = Array.Empty<ReportHint>();

    /// <summary>The limits of the run as a whole (<c>collection.limitations</c>).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<ADSecurityScanner.Core.Reporting.Limitation> Limitations { get; init; } = Array.Empty<ADSecurityScanner.Core.Reporting.Limitation>();
}

/// <summary>The text in place of the severity of a setting that is not rated (not assessable, not applicable), and its explanation.</summary>
public sealed record ReportUnrated(string Label, string Tip);
/// <summary>The label and the explanation of a kind of implementation.</summary>
public sealed record ReportLabel(string Label, string Text);

/// <summary>A group of the work packages of the action plan; <c>Title</c> is empty where the renderer names the package after the Group Policy object or the area.</summary>
public sealed record ReportPackage(string Title, string Goal);

/// <summary>Why settings were not listed: the words after the number („90 wegen des CIS-Levels“).</summary>
public sealed record ReportExcludedReasons(string ByLevel, string ByRole, string ByVersion);

/// <summary>A note on how the settings are implemented; not rated, never part of the score.</summary>
public sealed record ReportHint(string Key, int Count, string Text);

/// <summary>The method chapter: title, the five steps, the rating scale, the notes on interpretation and the table of the identifiers.</summary>
public sealed record ReportMethod(
    string Title,
    IReadOnlyList<ReportStep> Steps,
    IReadOnlyList<ADSecurityScanner.Core.Reporting.ScaleEntry> Scale,
    IReadOnlyList<string> Notes,
    IReadOnlyList<ReportIdentifier> Identifiers,
    IReadOnlyList<string> IdentifierNotes);

public sealed record ReportStep(string Title, string Text);

public sealed record ReportIdentifier(string Id, string Meaning);

/// <summary>
/// Writes the texts of the report that are specific to the security-baseline-scanner, in the language of the file: the kicker and the claim of the
/// cover, the closing line, the method chapter, the label of the CIS Controls, the labels of the statuses, the hints, the limitations of the run, the
/// titles of the phases and the note of the action plan, and the recommendation of each setting that does not meet the baseline. The scanner writes
/// them into the findings file (<c>reportContent</c>, <c>notes</c>, <c>collection.limitations</c>, <c>actionPlan</c>, <c>items[].recommendation</c>);
/// the report renderer only shows them.
/// </summary>
public static class BaselineReportContent
{
    /// <summary>The block <c>reportContent</c> of the findings file.</summary>
    public static ReportContent Build(BaselineMethodInput input)
    {
        var steps = new List<ReportStep>
        {
            new(T("Vorbereitung", "Preparation"), T("Rechner und Baseline festgelegt, Start mit Administratorrechten", "Computer and baseline chosen, run as administrator")),
            new(T("Datenerhebung", "Collection"), T("Nur lesend: Registry, Sicherheits- und Überwachungsrichtlinie, Richtliniendateien", "Read only: registry, security and audit policy, policy files")),
            new(T("Analyse", "Analysis"), input.Total == 1
                ? T("1 Einstellung der Baseline", "1 setting of the baseline")
                : T($"{input.Total} Einstellungen der Baseline", $"{input.Total} settings of the baseline")),
            new(T("Bewertung", "Rating"), T("Nach Schwere gewichtete Konformität, Umsetzung je Einstellung", "Conformity weighted by severity, implementation per setting")),
            new(T("Bericht", "Report"), T("Abweichungen, Maßnahmenpakete nach Gruppenrichtlinie", "Deviations, work packages by Group Policy object"))
        };
        var scale = ADSecurityScanner.Core.Reporting.FindingsDocument.Scale(Scale.ToDictionary(s => s.Status, s => T(s.German, s.English)));
        var ids = input.ResultIds.ToList();
        var identifiers = Families.Where(f => ids.Any(id => f.Pattern.IsMatch(id))).Select(f => new ReportIdentifier(f.Id, T(f.German, f.English))).ToList();
        var method = new ReportMethod(T("Durchführung des Baseline-Checks", "How the baseline check is performed"), steps, scale, Notes(input), identifiers, Array.Empty<string>());
        // "in 14 Bereichen" (dative); the renderer up to layout 1.3 wrote "in 14 Bereiche" and had no singular for the settings
        var areas = input.Areas == 1 ? T("1 Bereich", "1 area") : T($"{input.Areas} Bereichen", $"{input.Areas} areas");
        var settings = input.Total == 1 ? T("1 Einstellung", "1 setting") : T($"{input.Total} Einstellungen", $"{input.Total} settings");
        return new ReportContent(
            "Windows Security Baseline", T("Wissen, wo Ihr Rechner steht", "Know where your computer stands"), T("Ihre Rechner.", "Your computers."),
            Profile: "Baseline",
            Badge: BaselineJsonExporter.ReportTitle,
            Mode: (input.Simulation ? "Simulation" : input.Export is not null ? "Export" : "Live") + (input.Elevated ? T(" · Administrator", " · administrator") : T(" · ohne Administratorrechte", " · not elevated")),
            FilePrefix: Cli.BaselineRunner.ProgramName,
            AreasLead: T($"Die Baseline „{input.Name}“ prüft {settings} in {areas}. Der Erfüllungsgrad je Bereich ist der Anteil erfüllter, bewertbarer Einstellungen.",
                         $"The baseline “{input.Name}” checks {settings} in {areas}. The conformity per area is the share of met, assessable settings."),
            PlanLead: T("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind danach gruppiert, wo sie geändert werden müssen: zuerst die Gruppenrichtlinien, die einen Wert falsch setzen, dann lokale Werte, die eine Richtlinie übersteuern, dann lokale Richtlinie, MDM, lokale Einstellungen und fehlende Richtlinien.",
                        "The open settings (deviation or not configured) are grouped by where they have to be changed: first the Group Policy objects that set a value wrongly, then local values that override a policy, then local policy, MDM, local settings and missing policies."),
            PlanTitle: T("Maßnahmenplan nach Gruppenrichtlinie", "Action plan by Group Policy object"),
            PlanTeaser: T("Arbeitspakete nach Gruppenrichtlinie", "Work packages by Group Policy object"),
            ManualReviewLead: T("Diese Einstellungen lassen sich nicht automatisch prüfen und sind von Hand zu prüfen.",
                                "These settings cannot be checked automatically and have to be reviewed by hand."),
            ControlsLabel: $"CIS Controls {CisControlCatalog.Version}",
            NoOpenItems: T("Es gibt keine offenen Einstellungen.", "There are no open settings."),
            Unrated: new ReportUnrated(T("nicht gewertet", "not rated"),
                T("Die Schwere gilt nur für eine bewertete Einstellung und wird hier nicht gewertet.", "The severity applies only to a rated setting and is not rated here.")),
            Method: method,
            StatusLabels: new Dictionary<string, string>
            {
                ["Compliant"] = T("Erfüllt", "Met"),
                ["DefaultCompliant"] = T("Erfüllt (Windows-Standard)", "Met (Windows default)"),
                ["Deviates"] = T("Abweichung", "Deviation"),
                ["NotConfigured"] = T("Nicht konfiguriert", "Not configured")
            },
            BaselineLabel: input.Name + LevelLabel(input),
            ImplementationLead: T("Zu jeder Einstellung zeigt das Werkzeug, woher der Wert kommt: aus einer Gruppenrichtlinie der Domäne, der lokalen Richtlinie, MDM, einer lokalen Einstellung oder dem Windows-Standard. Das ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
                                  "For every setting the scanner shows where the value comes from: a Group Policy object of the domain, the local policy, MDM, a local setting or the Windows default. This is independent of the rating and does not enter the grade."),
            ImplementationKinds: Kinds.ToDictionary(k => k.Key, k => new ReportLabel(T(k.German, k.English), T(k.GermanText, k.EnglishText))),
            Basis: Bases.ToDictionary(b => b.Key, b => T(b.German, b.English)),
            Roles: RoleNames.ToDictionary(r => r.Key, r => T(r.German, r.English)),
            SecurityPolicy: SecurityPolicies.ToDictionary(p => p.Key, p => T(p.German, p.English)),
            ExcludedReasons: new ReportExcludedReasons(ByLevelReason(input), T("wegen der Rolle", "because of the role"),
                                                       T("wegen der Windows-Version", "because of the Windows version")))
        {
            IncompleteSourcesNote = IncompleteSourcesNote,
            Packages = Packages.ToDictionary(p => p.Key, p => new ReportPackage(T(p.German, p.English), T(p.GermanGoal, p.EnglishGoal))),
            Hints = Hints(input.Results ?? Array.Empty<WrittenResult>()),
            Limitations = Limitations(input)
        };
    }

    /// <summary>The level after the name of the baseline: the CIS level ("· Stufe 2"), the protection need of the BSI ("· Schutzbedarf hoch"), else none.</summary>
    private static string LevelLabel(BaselineMethodInput input) =>
        IsBsi(input) ? (input.Level >= 2 ? T(" · Schutzbedarf hoch", " · high protection need") : T(" · Schutzbedarf normal", " · normal protection need"))
        : input.BaselineId.StartsWith("cis", StringComparison.OrdinalIgnoreCase) ? T($" · Stufe {input.Level}", $" · Level {input.Level}")
        : string.Empty;

    /// <summary>Why settings of another level were not listed: the CIS level, or the protection need for a BSI baseline.</summary>
    private static string ByLevelReason(BaselineMethodInput input) =>
        IsBsi(input) ? T("wegen des Schutzbedarfs", "because of the protection need") : T("wegen des CIS-Levels", "because of the CIS level");

    private static bool IsBsi(BaselineMethodInput input) => input.BaselineId.StartsWith("bsi", StringComparison.OrdinalIgnoreCase);

    /// <summary>The note on policy sources that could not all be read.</summary>
    private static string IncompleteSourcesNote => T(
        "Nicht alle Richtlinienquellen waren lesbar. Bei Einstellungen, die keine lesbare Quelle beansprucht, ist die Umsetzung „nicht ermittelbar“ statt „lokale Einstellung“.",
        "Not all policy sources could be read. For settings that no readable source claims the implementation is “not determinable” instead of “local setting”.");

    /// <summary>
    /// The limits of the run as a whole (<c>collection.limitations</c>), in this order: the simulation, data from an export of the legacy collector, an operating
    /// system without support, a run without administrator rights, policy sources that could not all be read and a baseline that is not written for the
    /// computer; empty when there are none.
    /// </summary>
    private static List<ADSecurityScanner.Core.Reporting.Limitation> Limitations(BaselineMethodInput input)
    {
        var limitations = new List<ADSecurityScanner.Core.Reporting.Limitation>();
        if (input.Simulation)
        {
            limitations.Add(new("simulation",
                T("Die Ergebnisse stammen aus der Simulation (Demodaten), nicht von einem echten Rechner.", "The results come from the simulation (demo data), not from a real computer."),
                T("Simulation – Demodaten", "Simulation – demo data")));
        }

        if (input.Export is { } export)
        {
            var when = export.CollectedAt is { } at ? at.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) : T("unbekannt", "unknown");
            limitations.Add(new("fromExport",
                T($"Die Werte hat der {export.Collector} {export.Version} am {when} auf dem Rechner gelesen; der Scanner hat sie aus der Datei ausgewertet. Woher ein Wert stammt (Gruppenrichtlinie, lokale Richtlinie), ist nicht ermittelbar.",
                  $"The values were read on the computer by the {export.Collector} {export.Version} at {when}; the scanner assessed them from the file. Where a value comes from (Group Policy, local policy) cannot be determined."),
                T("Werte aus dem Export des Legacy-Collectors", "Values from the export of the legacy collector")));
        }

        if (input.OutOfSupportOs is { } os)
        {
            var end = input.EndOfSupport is { } date ? date.ToString("dd.MM.yyyy", System.Globalization.CultureInfo.InvariantCulture) : "?";
            var endEn = input.EndOfSupport is { } dateEn ? dateEn.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : "?";
            limitations.Add(new("unsupportedOs",
                T($"{os} wird von Microsoft seit dem {end} nicht mehr unterstützt und erhält keine Sicherheitsupdates. Eine erfüllte Baseline gleicht fehlende Updates nicht aus; der Rechner sollte ersetzt oder abgeschottet werden. Der CIS Benchmark ist archiviert und wird nicht mehr gepflegt.",
                  $"{os} has not been supported by Microsoft since {endEn} and gets no security updates. A met baseline does not make up for missing updates; the computer should be replaced or isolated. The CIS Benchmark is archived and no longer maintained."),
                T("Betriebssystem ohne Support", "Operating system out of support")));
        }

        if (!input.Elevated)
        {
            limitations.Add(new("notElevated",
                T("Der Scanner lief ohne Administratorrechte: Die Sicherheitsrichtlinie, die Überwachungsrichtlinie und einige Registry-Werte waren nicht lesbar.",
                  "The scanner did not run as administrator: the security policy, the audit policy and some registry values could not be read."),
                T("Ohne Administratorrechte", "Not elevated")));
        }

        if (!input.PolicySourcesComplete)
        {
            limitations.Add(new("policySourcesIncomplete", IncompleteSourcesNote));
        }

        if (!input.FitsComputer)
        {
            limitations.Add(new("baselineDoesNotFit",
                T("Die gewählte Baseline ist nicht für diesen Rechner geschrieben; die Ergebnisse können irreführend sein.",
                  "The chosen baseline is not written for this computer; the results may be misleading."),
                T("Baseline passt nicht zum Rechner", "Baseline does not fit the computer")));
        }

        return limitations;
    }

    /// <summary>
    /// The note under the action plan: how many open settings are in how many work packages, and that the packages show where to change something, not what
    /// to do first. Empty when there is no work package.
    /// </summary>
    public static string PlanNote(int openSettings, int packages)
    {
        if (packages == 0)
        {
            return string.Empty;
        }

        var settings = openSettings == 1 ? T("1 offene Einstellung", "1 open setting") : T($"{openSettings} offene Einstellungen", $"{openSettings} open settings");
        var groups = packages == 1 ? T("1 Arbeitspaket", "1 work package") : T($"{packages} Arbeitspaketen", $"{packages} work packages");
        return T($"{settings} in {groups}. Die Pakete zeigen, wo etwas zu ändern ist; sie bewerten nicht, was zuerst zu tun ist.",
                 $"{settings} in {groups}. The packages show where to change something; they do not rank what to do first.");
    }

    /// <summary>The title of a phase of the action plan: one phase per group of work packages (<see cref="BaselineActionPlan"/>).</summary>
    public static string PhaseTitle(string group) => group switch
    {
        "gpo" => T("Gruppenrichtlinien anpassen", "Adjust the Group Policy objects"),
        "override" => T("Übersteuerte Gruppenrichtlinien durchsetzen", "Enforce the overridden Group Policy objects"),
        "LocalPolicy" => T("Lokale Richtlinie anpassen", "Adjust the local policy"),
        "Mdm" => T("MDM-Profile anpassen", "Adjust the MDM profiles"),
        "LocalSetting" => T("Lokale Einstellungen zentral vorgeben", "Set the local settings centrally"),
        "Default" => T("Fehlende Richtlinien anlegen", "Create the missing policies"),
        "Unknown" => T("Quelle klären", "Find out the source"),
        _ => T("Abweichungen je Bereich beheben", "Fix the deviations per area")
    };

    /// <summary><c>metadata.profileTitle</c>: the title of the dashboard, with the name of the baseline.</summary>
    public static string ProfileTitle(string name) => T("Baseline-Check · ", "Baseline check · ") + name;

    /// <summary>
    /// The notes on how the settings are implemented (port of <c>hints()</c> of the report renderer): settings that meet the baseline only through the
    /// Windows default or a local setting, settings from MDM, settings that differ from a policy and settings of unknown source. Only hints with a count.
    /// </summary>
    public static IReadOnlyList<ReportHint> Hints(IEnumerable<WrittenResult> results)
    {
        var all = results.Where(r => r.Kind is not null).ToList();
        var met = all.Where(r => r.Status is "Compliant" or "DefaultCompliant").ToList();
        var hints = new List<ReportHint>();

        // one text for a single setting and one for several ({n}); the renderer up to layout 1.3 had only the plural
        void Add(string key, int count, string germanOne, string englishOne, string german, string english)
        {
            if (count > 0)
            {
                var text = count == 1 ? T(germanOne, englishOne) : T(german, english);
                hints.Add(new ReportHint(key, count, text.Replace("{n}", count.ToString(System.Globalization.CultureInfo.InvariantCulture))));
            }
        }

        Add("default-only", met.Count(r => r.Kind == "Default"),
            "1 Einstellung erfüllt die Baseline nur durch den Windows-Standard. Das gilt, bis ein Windows-Update oder eine andere Version den Standard ändert; eine Richtlinie macht es verbindlich.",
            "1 setting meets the baseline only through the Windows default. That holds until a Windows update or another version changes the default; a policy makes it binding.",
            "{n} Einstellungen erfüllen die Baseline nur durch den Windows-Standard. Das gilt, bis ein Windows-Update oder eine andere Version den Standard ändert; eine Richtlinie macht es verbindlich.",
            "{n} settings meet the baseline only through the Windows default. That holds until a Windows update or another version changes the default; a policy makes it binding.");
        Add("local-only", met.Count(r => r.Kind == "LocalSetting"),
            "1 Einstellung erfüllt die Baseline nur durch eine lokale Einstellung, die keine Richtlinie vorgibt. Sie ist nicht zentral erzwungen und kann sich ändern.",
            "1 setting meets the baseline only through a local setting that no policy specifies. It is not enforced centrally and can change.",
            "{n} Einstellungen erfüllen die Baseline nur durch eine lokale Einstellung, die keine Richtlinie vorgibt. Sie sind nicht zentral erzwungen und können sich ändern.",
            "{n} settings meet the baseline only through a local setting that no policy specifies. They are not enforced centrally and can change.");
        Add("mdm-inferred", all.Count(r => r.Kind == "Mdm"),
            "1 Einstellung stammt vermutlich aus MDM. Das Werkzeug liest den MDM-Speicher nicht; die Zuordnung ist abgeleitet.",
            "1 setting probably comes from MDM. The scanner does not read the MDM store; the attribution is inferred.",
            "{n} Einstellungen stammen vermutlich aus MDM. Das Werkzeug liest den MDM-Speicher nicht; die Zuordnung ist abgeleitet.",
            "{n} settings probably come from MDM. The scanner does not read the MDM store; the attribution is inferred.");
        Add("overridden", all.Count(r => r.Kind == "LocalSetting" && r.Overridden),
            "1 Einstellung weicht vom Wert einer Richtlinie ab: ein lokaler Wert übersteuert sie oder die Richtlinie ist nicht angewendet.",
            "1 setting differs from what a policy says: a local value overrides it or the policy has not been applied.",
            "{n} Einstellungen weichen vom Wert einer Richtlinie ab: ein lokaler Wert übersteuert sie oder die Richtlinie ist nicht angewendet.",
            "{n} settings differ from what a policy says: a local value overrides it or the policy has not been applied.");
        Add("unknown", all.Count(r => r.Kind == "Unknown"),
            "Bei 1 Einstellung ließ sich die Quelle nicht sicher bestimmen (siehe Hinweis der Einstellung).",
            "For 1 setting the source could not be determined with certainty (see the note of the setting).",
            "Bei {n} Einstellungen ließ sich die Quelle nicht sicher bestimmen (siehe Hinweis der Einstellung).",
            "For {n} settings the source could not be determined with certainty (see the note of the setting).");
        return hints;
    }

    /// <summary>What to do about a policy of Microsoft Defender Antivirus that has the expected value while Defender is switched off.</summary>
    public static string SwitchDefenderOn(string expected) =>
        T($"Der Wert stimmt, wirkt aber nicht: Microsoft Defender Antivirus wieder einschalten (Grund siehe Hinweis). Sollwert: {expected}.",
          $"The value is right but has no effect: switch Microsoft Defender Antivirus on again (see the note for the reason). Expected: {expected}.");

    /// <summary>
    /// What to do about a setting that does not meet the baseline (<c>Deviates</c>, <c>NotConfigured</c>), by how it is implemented; <c>""</c> for every other
    /// status. Built from the values as they are written to the findings file: the masked actual value, the masked names of the layers, no link when anonymized.
    /// <paramref name="kind"/> is <c>implementation.kind</c>, <c>null</c> when the result has no implementation.
    /// </summary>
    public static string Recommendation(string status, string? expected, string? actual, string? kind, WrittenLayer? layer, IReadOnlyList<WrittenOverride>? overridden)
    {
        if (status is not ("Deviates" or "NotConfigured"))
        {
            return string.Empty;
        }

        var target = T($"Sollwert: {expected ?? string.Empty}", $"Expected: {expected ?? string.Empty}");
        if (kind is null)
        {
            return T($"{target}; Istwert: {actual ?? string.Empty}.", $"{target}; actual: {actual ?? string.Empty}.");
        }

        if (kind == "GroupPolicy" && layer is not null)
        {
            var noLink = string.IsNullOrEmpty(layer.Link);
            return T($"In der Gruppenrichtlinie „{layer.Name}“{(noLink ? string.Empty : $" (verknüpft mit {layer.Link})")} ändern. {target}.",
                     $"Change it in the Group Policy “{layer.Name}”{(noLink ? string.Empty : $" (linked to {layer.Link})")}. {target}.");
        }

        // the report renderer reads only the overridden values that name a layer
        if (kind == "LocalSetting" && overridden?.FirstOrDefault(o => o.Layer is not null) is { Layer: { } first } value)
        {
            return T($"Ein lokaler Wert übersteuert die Gruppenrichtlinie „{first.Name}“ (sie sagt {value.Value}). Lokalen Wert entfernen oder die Richtlinie erzwingen. {target}.",
                     $"A local value overrides the Group Policy “{first.Name}” (it says {value.Value}). Remove the local value or enforce the policy. {target}.");
        }

        return kind switch
        {
            "LocalSetting" => T($"Den Wert zentral per Gruppenrichtlinie vorgeben; die lokale Einstellung wird dann abgelöst. {target}.",
                                $"Set the value centrally by Group Policy; it then replaces the local setting. {target}."),
            "LocalPolicy" => T($"In der lokalen Richtlinie ändern, besser in eine Domänen-GPO übernehmen. {target}.", $"Change it in the local policy, better move it to a domain GPO. {target}."),
            "Mdm" => T($"Im MDM-Konfigurationsprofil anpassen. {target}.", $"Adjust it in the MDM configuration profile. {target}."),
            "Default" => T($"Nichts ist konfiguriert: per Richtlinie setzen. {target}.", $"Nothing is configured: set it by policy. {target}."),
            _ => T($"Zuerst die Quelle klären (siehe Hinweis), dann den Wert setzen. {target}.", $"Find out the source first (see the note), then set the value. {target}.")
        };
    }

    /// <summary>The notes on interpretation: five fixed notes, then what was not listed, the anonymization and the collection warnings. The renderer adds the note on confidentiality itself.</summary>
    private static List<string> Notes(BaselineMethodInput input)
    {
        var notes = new List<string>
        {
            T("Der Wert in Kraft wird lokal gelesen (Registry, Sicherheitsrichtlinie, Überwachungsrichtlinie) und mit dem Sollwert der Baseline verglichen. Das Werkzeug liest nur und ändert nichts.",
              "The value in force is read locally (registry, security policy, audit policy) and compared with the expected value of the baseline. The scanner only reads and changes nothing."),
            T("Die Note ergibt sich aus dem nach Schwere gewichteten Anteil erfüllter Einstellungen (hoch 3, mittel 2, niedrig 1). Nicht bewertbare, nicht zutreffende, manuelle und akzeptierte Einstellungen zählen nicht; unter 50 % lesbaren Einstellungen gibt es keine Note.",
              "The grade is the share of met settings weighted by severity (high 3, medium 2, low 1). Settings that are not assessable, not applicable, manual or accepted do not count; below 50% readable settings there is no grade."),
            T("Die Umsetzung (Gruppenrichtlinie, lokale Richtlinie, MDM, lokale Einstellung, Windows-Standard) sagt, woher ein Wert kommt. Sie ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
              "The implementation (Group Policy, local policy, MDM, local setting, Windows default) says where a value comes from. It is independent of the rating and does not enter the grade."),
            T("„Bestätigt“ heißt: Die Quelle steht in einer Richtliniendatei. „Abgeleitet“ heißt: Sie ergibt sich nur daraus, dass keine andere Quelle den Wert beansprucht. Was sich nicht sicher bestimmen lässt, ist „nicht ermittelbar“.",
              "“Confirmed” means the source is in a policy file. “Inferred” means it only follows from the fact that no other source claims the value. What cannot be determined with certainty is “not determinable”."),
            IsBsi(input)
                ? T("Einstellungen, die für andere Rollen, Windows-Versionen oder einen höheren Schutzbedarf geschrieben sind, werden gezählt und nicht aufgeführt.",
                    "Settings that are written for other roles, Windows versions or a higher protection need are counted and not listed.")
                : T("Einstellungen, die für andere Rollen, Windows-Versionen oder CIS-Level geschrieben sind, werden gezählt und nicht aufgeführt.",
                    "Settings that are written for other roles, Windows versions or CIS levels are counted and not listed.")
        };
        if (input.ExcludedByLevel + input.ExcludedByRole + input.ExcludedByVersion > 0)
        {
            var byLevel = ByLevelReason(input);
            notes.Add(T($"Nicht aufgeführt: {input.ExcludedByLevel} {byLevel}, {input.ExcludedByRole} wegen der Rolle, {input.ExcludedByVersion} wegen der Windows-Version.",
                        $"Not listed: {input.ExcludedByLevel} {byLevel}, {input.ExcludedByRole} because of the role, {input.ExcludedByVersion} because of the Windows version."));
        }

        if (input.Anonymized)
        {
            notes.Add(T("Rechnername, Domäne und die Namen der Gruppenrichtlinien sind durch feste Bezeichnungen ersetzt (--anonymize).",
                        "The computer name, the domain and the names of the Group Policy objects are replaced by fixed labels (--anonymize)."));
        }

        if (input.CollectionWarnings > 0)
        {
            notes.Add(input.CollectionWarnings == 1
                ? T("1 Hinweis der Datenerhebung steht in der Befund-JSON und unten in diesem Dokument.",
                    "1 collection warning is in the findings JSON and listed in this document.")
                : T($"{input.CollectionWarnings} Hinweise der Datenerhebung stehen in der Befund-JSON und unten in diesem Dokument.",
                    $"{input.CollectionWarnings} collection warnings are in the findings JSON and listed in this document."));
        }

        return notes;
    }

    private static string T(string german, string english) => Loc.IsGerman ? german : english;

    /// <summary>The texts of the rating scale by display status: German and English. Deviates and NotConfigured are both not met.</summary>
    private static readonly (string Status, string German, string English)[] Scale =
    {
        ("pass", "Der Wert erfüllt die Baseline, auch wenn nichts konfiguriert ist und der Windows-Standard sie bereits erfüllt.",
         "The value meets the baseline, also when nothing is configured and the Windows default already meets it."),
        ("fail", "Der Wert ist gesetzt und weicht von der Baseline ab (Abweichung), oder nichts ist konfiguriert und der Windows-Standard erfüllt die Baseline nicht oder ist nicht bekannt (nicht konfiguriert); Handlungsbedarf.",
         "The value is set and differs from the baseline (deviation), or nothing is configured and the Windows default does not meet the baseline or is not known (not configured); action required."),
        ("accepted", "Abweichung bekannt, Risiko bewusst akzeptiert; nicht in der Bewertung.", "Deviation known, risk deliberately accepted; not part of the score."),
        ("manual", "Die Empfehlung lässt sich nicht automatisch prüfen; von Hand prüfen.", "The recommendation cannot be checked automatically; check it by hand."),
        ("notAssessable", "Der Wert war nicht lesbar (zum Beispiel ohne Administratorrechte); es wird nichts über ihn behauptet.",
         "The value could not be read (for example without administrator rights); nothing is claimed about it."),
        ("notApplicable", "Die Einstellung betrifft eine Serverrolle, die auf diesem Rechner nicht installiert ist.", "The setting concerns a server role that is not installed on this computer.")
    };

    /// <summary>The kinds of implementation in the order the documents list them: key (<c>implementation.kind</c>), label and explanation in German and English.</summary>
    private static readonly (string Key, string German, string English, string GermanText, string EnglishText)[] Kinds =
    {
        ("GroupPolicy", "Gruppenrichtlinie", "Group Policy", "Eine Gruppenrichtlinie der Domäne setzt den Wert; das Ergebnis nennt die GPO.",
         "A Group Policy object of the domain sets the value; the result names the GPO."),
        ("LocalPolicy", "Lokale Richtlinie", "Local policy", "Die lokale Gruppenrichtlinie (gpedit.msc), die lokale Sicherheitsrichtlinie (secpol.msc) oder eine Konfigurationsdatei im Installationsordner einer Anwendung (Firefox: mozilla.cfg) setzt den Wert.",
         "The local Group Policy (gpedit.msc), the local security policy (secpol.msc) or a configuration file in the installation folder of an application (Firefox: mozilla.cfg) sets the value."),
        ("Mdm", "MDM", "MDM", "Der Rechner wird per MDM (zum Beispiel Intune) verwaltet, und keine Gruppenrichtlinie setzt den Wert. Abgeleitet, nicht bewiesen.",
         "The computer is managed by MDM (for example Intune) and no Group Policy sets the value. Inferred, not proven."),
        ("LocalSetting", "Lokale Einstellung", "Local setting",
         "Der Wert wurde direkt gesetzt (Skript, Einstellungen-App, netsh, Installer): Keine Richtlinie beansprucht ihn, oder er weicht vom Wert der Richtlinie ab.",
         "The value was set directly (script, settings app, netsh, installer): no policy claims it, or it differs from what the policy says."),
        ("Default", "Windows-Standard", "Windows default", "Nichts ist konfiguriert; es gilt der Standardwert von Windows.", "Nothing is configured; the Windows default applies."),
        ("Unknown", "Nicht ermittelbar", "Not determinable", "Die Quelle des Werts ließ sich nicht sicher bestimmen; das Werkzeug rät nicht.",
         "The source of the value could not be determined with certainty; the scanner does not guess.")
    };

    /// <summary>What the decision on the implementation rests on (<c>implementation.basis</c>).</summary>
    private static readonly (string Key, string German, string English)[] Bases =
    {
        ("policy-cache", "In der Richtliniendatei der GPO gefunden.", "Found in the policy file of the GPO."),
        ("local-gpo", "In der lokalen Gruppenrichtlinie gefunden.", "Found in the local Group Policy."),
        ("local-security-policy", "Steht in der lokalen Sicherheitsrichtlinie.", "Is in the local security policy."),
        ("no-policy-claims", "Keine Richtlinie beansprucht den Wert.", "No policy claims the value."),
        ("differs-from-policy", "Der Wert weicht vom Wert der Richtlinie ab.", "The value differs from what the policy says."),
        ("mdm-enrollment", "Der Rechner ist per MDM verwaltet, keine GPO beansprucht den Wert.", "The computer is managed by MDM and no GPO claims the value."),
        ("windows-default", "Der Wert entspricht dem Windows-Standard.", "The value equals the Windows default."),
        ("not-set", "Der Wert ist nicht gesetzt.", "The value is not set."),
        ("policy-not-in-force", "Eine Richtlinie definiert den Wert, er ist aber noch nicht wirksam.", "A policy defines the value, but it is not in force yet."),
        ("policy-sources-incomplete", "Nicht alle Richtliniendateien waren lesbar.", "Not all policy files could be read."),
        ("policy-sources-not-readable", "Die Richtlinienquellen waren nicht lesbar.", "The policy sources could not be read."),
        ("value-not-readable", "Der Wert war nicht lesbar.", "The value could not be read."),
        ("no-profile-loaded", "Es ist kein Benutzerprofil geladen.", "No user profile is loaded."),
        ("firefox-locked", "Mit lockPref in der Autoconfig-Datei von Firefox gesperrt.", "Locked by lockPref in the autoconfig file of Firefox."),
        ("firefox-autoconfig", "Die Autoconfig-Datei von Firefox setzt den Wert bei jedem Start.", "The autoconfig file of Firefox sets the value at every start."),
        ("firefox-default", "Standardwert der Firefox-Installation; im Profil änderbar.", "Default value of the Firefox installation; it can be changed in the profile."),
        ("firefox-user-pref", "Im Firefox-Profil gesetzt (prefs.js oder user.js).", "Set in the Firefox profile (prefs.js or user.js).")
    };

    /// <summary>The roles of <c>metadata.host.role</c>.</summary>
    private static readonly (string Key, string German, string English)[] RoleNames =
    {
        ("workstation", "Arbeitsplatzrechner", "workstation"), ("member-server", "Mitgliedsserver", "member server"), ("domain-controller", "Domänencontroller", "domain controller")
    };

    /// <summary>How the security policy was read (<c>metadata.policy.securityPolicy</c>).</summary>
    private static readonly (string Key, string German, string English)[] SecurityPolicies =
    {
        ("merged", "Domäne und lokal zusammengeführt (Werte in Kraft)", "domain and local merged (values in force)"),
        ("localOnly", "nur lokal lesbar; Werte einer Domänenrichtlinie können fehlen", "readable locally only; values of a domain policy may be missing"),
        ("unavailable", "nicht lesbar", "not readable")
    };

    /// <summary>The groups of the work packages in the order of the action plan: key, title and goal in German and English.</summary>
    private static readonly (string Key, string German, string English, string GermanGoal, string EnglishGoal)[] Packages =
    {
        ("gpo", "", "", "Die Werte in dieser Gruppenrichtlinie anpassen.", "Adjust the values in this Group Policy object."),
        ("override", "", "", "Ein lokaler Wert übersteuert diese Gruppenrichtlinie: lokalen Wert entfernen oder die Richtlinie erzwingen.",
         "A local value overrides this Group Policy object: remove the local value or enforce the policy."),
        ("LocalPolicy", "Lokale Richtlinie", "Local policy", "In die Domänen-GPO übernehmen oder lokal anpassen.", "Move to a domain GPO or adjust locally."),
        ("Mdm", "MDM (Intune)", "MDM (Intune)", "Im MDM-Konfigurationsprofil anpassen.", "Adjust in the MDM configuration profile."),
        ("LocalSetting", "Lokale Einstellungen ohne Richtlinie", "Local settings without a policy", "Per Gruppenrichtlinie vorgeben, damit der Wert zentral gilt.",
         "Set by Group Policy so that the value applies centrally."),
        ("Default", "Nichts konfiguriert (Windows-Standard)", "Nothing configured (Windows default)", "Eine Richtlinie anlegen, die den Wert setzt.", "Create a policy that sets the value."),
        ("Unknown", "Quelle nicht ermittelbar", "Source not determinable", "Zuerst die Quelle klären (siehe Hinweis der Einstellung).", "Find out the source first (see the note of the setting)."),
        ("area", "", "", "Die Abweichungen dieses Bereichs beheben.", "Fix the deviations of this area.")
    };

    /// <summary>The families of the setting ids; a row goes into the table only when a result of the run belongs to it.</summary>
    private static readonly (string Id, Regex Pattern, string German, string English)[] Families =
    {
        ("CIS-x.y.z", new Regex(@"^CIS-\d", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks (Nummer des Benchmarks)",
         "Recommendation of the CIS Benchmark (number in the benchmark)"),
        ("CISW11-x.y.z", new Regex("^CISW11-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows 11",
         "Recommendation of the CIS Benchmark for Windows 11"),
        ("CISW10-x.y.z", new Regex("^CISW10-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows 10 Enterprise",
         "Recommendation of the CIS Benchmark for Windows 10 Enterprise"),
        ("CISW10SA-x.y.z", new Regex("^CISW10SA-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows 10 ohne Domäne (Stand-alone)",
         "Recommendation of the CIS Benchmark for stand-alone Windows 10"),
        ("CIS2019SA-x.y.z", new Regex("^CIS2019SA-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Empfehlung des CIS Benchmarks für Windows Server 2019 ohne Domäne (Stand-alone)", "Recommendation of the CIS Benchmark for stand-alone Windows Server 2019"),
        ("CIS2022SA-x.y.z", new Regex("^CIS2022SA-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Empfehlung des CIS Benchmarks für Windows Server 2022 ohne Domäne (Stand-alone)", "Recommendation of the CIS Benchmark for stand-alone Windows Server 2022"),
        ("CIS2025-x.y.z", new Regex("^CIS2025-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows Server 2025",
         "Recommendation of the CIS Benchmark for Windows Server 2025"),
        ("CISW7-x.y.z", new Regex("^CISW7-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows 7 (archiviert, v3.2.0)",
         "Recommendation of the CIS Benchmark for Windows 7 (archived, v3.2.0)"),
        ("CISW81-x.y.z", new Regex("^CISW81-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows 8.1 (archiviert, v2.4.0)",
         "Recommendation of the CIS Benchmark for Windows 8.1 (archived, v2.4.0)"),
        ("CISXP-x.y.z", new Regex("^CISXP-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Empfehlung des CIS Benchmarks für Windows XP (archiviert, v3.1.0)",
         "Recommendation of the CIS Benchmark for Windows XP (archived, v3.1.0)"),
        ("BSIW10-…", new Regex("^BSIW10-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Empfehlung des BSI (SiSyPHuS Win10): eine Zahl ist die laufende Nummer der Härtungsempfehlungen, H steht für Kapitel 5 der Härtungsempfehlung, L für die Protokollierung; "
         + "Endung -2, -3 weitere Werte einer Empfehlung, A und B Varianten",
         "Recommendation of the BSI (SiSyPHuS Win10): a number is the running number of the hardening recommendations, H stands for chapter 5 of the hardening guide, "
         + "L for logging; suffix -2, -3 further values of one recommendation, A and B variants"),
        ("GPB-…", new Regex("^GPB-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Einstellung der Microsoft Security Baseline", "Setting of the Microsoft Security Baseline"),
        ("MSW11-25H2-…", new Regex("^MSW11-25H2-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Windows 11 25H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, A Überwachung, V Dienst; "
         + "Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for Windows 11 25H2: R registry, S security option, P account policy, U user right, A audit, V service; "
         + "suffix A applies with, B without domain membership"),
        ("MSW11-26H2-…", new Regex("^MSW11-26H2-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Windows 11 26H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, A Überwachung, V Dienst; "
         + "Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for Windows 11 26H2: R registry, S security option, P account policy, U user right, A audit, V service; "
         + "suffix A applies with, B without domain membership"),
        ("MS2019-DC-…", new Regex("^MS2019-DC-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Domänencontroller mit Windows Server 2019: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, "
         + "A Überwachung, V Dienst",
         "Setting of the Microsoft Security Baseline for domain controllers running Windows Server 2019: R registry, S security option, P account policy, U user right, "
         + "A audit, V service"),
        ("MS2019-MS-…", new Regex("^MS2019-MS-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Mitgliedsserver mit Windows Server 2019: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, "
         + "A Überwachung; Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for member servers running Windows Server 2019: R registry, S security option, P account policy, U user right, "
         + "A audit; suffix A applies with, B without domain membership"),
        ("MSW10-20H2-…", new Regex("^MSW10-20H2-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Windows 10 20H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, A Überwachung, V Dienst; "
         + "Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for Windows 10 20H2: R registry, S security option, P account policy, U user right, A audit, V service; "
         + "suffix A applies with, B without domain membership"),
        ("MSW10-22H2-…", new Regex("^MSW10-22H2-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Windows 10 22H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, A Überwachung, V Dienst; "
         + "Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for Windows 10 22H2: R registry, S security option, P account policy, U user right, A audit, V service; "
         + "suffix A applies with, B without domain membership"),
        ("MS20H2-DC-…", new Regex("^MS20H2-DC-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Domänencontroller mit Windows Server, Version 20H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, "
         + "U Benutzerrecht, A Überwachung, V Dienst",
         "Setting of the Microsoft Security Baseline for domain controllers running Windows Server, version 20H2: R registry, S security option, P account policy, "
         + "U user right, A audit, V service"),
        ("MS20H2-MS-…", new Regex("^MS20H2-MS-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Mitgliedsserver mit Windows Server, Version 20H2: R Registry, S Sicherheitsoption, P Kontenrichtlinie, "
         + "U Benutzerrecht, A Überwachung; Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for member servers running Windows Server, version 20H2: R registry, S security option, P account policy, "
         + "U user right, A audit; suffix A applies with, B without domain membership"),
        ("MS2022-MS-…", new Regex("^MS2022-MS-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Mitgliedsserver mit Windows Server 2022: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, "
         + "A Überwachung; Endung A gilt mit, B ohne Domänenmitgliedschaft",
         "Setting of the Microsoft Security Baseline for member servers running Windows Server 2022: R registry, S security option, P account policy, U user right, "
         + "A audit; suffix A applies with, B without domain membership"),
        ("MS2025-DC-…", new Regex("^MS2025-DC-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Domänencontroller mit Windows Server 2025: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, "
         + "A Überwachung, V Dienst",
         "Setting of the Microsoft Security Baseline for domain controllers running Windows Server 2025: R registry, S security option, P account policy, U user right, "
         + "A audit, V service"),
        ("MS2025-MS-…", new Regex("^MS2025-MS-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
         "Einstellung der Microsoft Security Baseline für Mitgliedsserver mit Windows Server 2025: R Registry, S Sicherheitsoption, P Kontenrichtlinie, U Benutzerrecht, "
         + "A Überwachung",
         "Setting of the Microsoft Security Baseline for member servers running Windows Server 2025: R registry, S security option, P account policy, U user right, A audit")
    };
}
