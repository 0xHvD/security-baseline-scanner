using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Baseline.Core.Reporting;

/// <summary>
/// What the management summary of a baseline run is built from: the numbers of the summary, the counts by implementation (<c>null</c> when the
/// computer's policy sources were not read), and what limits the result (a baseline that does not fit the computer, a run without administrator
/// rights, incomplete policy sources).
/// </summary>
public sealed record BaselineSummaryInput(
    string Grade,
    int CompliancePercent,
    int WeightedCompliancePercent,
    int Coverage,
    int Deviates,
    int DeviatesHigh,
    int NotConfigured,
    int NotAssessable,
    int Manual,
    int Accepted,
    IReadOnlyDictionary<string, int>? ByImplementation,
    bool FitsComputer,
    bool Elevated,
    bool PolicySourcesComplete);

/// <summary>The management summary as it goes into the findings file: the grade it describes and the text in the language of the file.</summary>
public sealed record BaselineSummaryText(string Grade, string Text);

/// <summary>
/// Writes the management summary of the report of a baseline run, graded by the rating: the first sentence follows the grade (A the computer meets
/// the baseline almost completely, B largely, C only partly, D clearly deviates, F does not meet it, N/A too little could be read), then come the
/// numbers (conformity, deviations, settings not configured), how the settings are implemented, the urgency by grade and what limits the result.
/// The scanner writes it into the findings file (<c>baselines[].managementSummary</c>); the report renderer only shows it.
/// </summary>
public static class BaselineManagementSummary
{
    public static BaselineSummaryText Build(BaselineSummaryInput s)
    {
        var text = new List<string> { Level(s) };
        if (s.Grade != "N/A")
        {
            text.Add(T($"{s.CompliancePercent} % der bewerteten Einstellungen erfüllen sie (gewichtet nach Schwere {s.WeightedCompliancePercent} %, Note {s.Grade}).",
                       $"{s.CompliancePercent}% of the assessed settings meet it (weighted by severity {s.WeightedCompliancePercent}%, grade {s.Grade})."));
        }

        if (s.Deviates + s.NotConfigured > 0)
        {
            text.Add(T($"{s.Deviates} weichen ab, davon {s.DeviatesHigh} mit hoher Schwere; {s.NotConfigured} sind nicht konfiguriert.",
                       $"{s.Deviates} deviate, {s.DeviatesHigh} of them of high severity; {s.NotConfigured} are not configured."));
        }

        if (s.ByImplementation is { } by && by.Values.Sum() > 0)
        {
            var parts = Kinds.Where(k => by.GetValueOrDefault(k.Key) > 0).Select(k => $"{by[k.Key]} {T(k.German, k.English)}");
            text.Add(T("Umgesetzt sind die Einstellungen durch: ", "The settings are implemented by: ") + string.Join(", ", parts) + ".");
        }

        if (Action(s.Grade) is { } action)
        {
            text.Add(action);
        }

        if (s.NotAssessable > 0)
        {
            text.Add(T($"{s.NotAssessable} Einstellungen konnten nicht bewertet werden (Daten nicht lesbar).", $"{s.NotAssessable} settings could not be assessed (data not readable)."));
        }

        if (s.Manual > 0)
        {
            text.Add(T($"{s.Manual} Empfehlungen sind von Hand zu prüfen.", $"{s.Manual} recommendations have to be checked by hand."));
        }

        if (s.Accepted > 0)
        {
            text.Add(T($"{s.Accepted} Abweichungen sind als akzeptiertes Risiko erfasst.", $"{s.Accepted} deviations are recorded as accepted risks."));
        }

        if (!s.FitsComputer)
        {
            text.Add(T("Die gewählte Baseline ist nicht für diesen Rechner geschrieben; die Ergebnisse können irreführend sein.",
                       "The chosen baseline is not written for this computer; the results may be misleading."));
        }

        if (!s.Elevated)
        {
            text.Add(T("Das Werkzeug lief ohne Administratorrechte und konnte nicht alles lesen.", "The scanner did not run as administrator and could not read everything."));
        }

        if (!s.PolicySourcesComplete)
        {
            text.Add(T("Die Richtlinienquellen waren unvollständig; bei einigen Einstellungen ist die Umsetzung deshalb nicht ermittelbar.",
                       "The policy sources were incomplete; for some settings the implementation is therefore not determinable."));
        }

        return new BaselineSummaryText(s.Grade, string.Join(" ", text));
    }

    private static string T(string german, string english) => Loc.IsGerman ? german : english;

    /// <summary>The kinds of implementation in the order the documents list them: key of the counts, German and English name.</summary>
    private static readonly (string Key, string German, string English)[] Kinds =
    {
        ("groupPolicy", "Gruppenrichtlinie", "Group Policy"), ("localPolicy", "lokale Richtlinie", "local policy"), ("mdm", "MDM", "MDM"),
        ("localSetting", "lokale Einstellung", "local setting"), ("default", "Windows-Standard", "Windows default"), ("unknown", "nicht ermittelbar", "not determinable")
    };

    private static string Level(BaselineSummaryInput s) => s.Grade switch
    {
        "A" => T("Der Rechner erfüllt die Baseline nahezu vollständig.", "The computer meets the baseline almost completely."),
        "B" => T("Der Rechner entspricht der Baseline weitgehend.", "The computer largely follows the baseline."),
        "C" => T("Der Rechner entspricht der Baseline nur teilweise: In mehreren Bereichen bestehen Abweichungen.", "The computer follows the baseline only partly: several areas deviate."),
        "D" => T("Der Rechner weicht deutlich von der Baseline ab; es besteht Handlungsbedarf.", "The computer clearly deviates from the baseline; action is needed."),
        "F" => T("Der Rechner entspricht der Baseline nicht; es besteht dringender Handlungsbedarf.", "The computer does not follow the baseline; urgent action is required."),
        _ => T($"Es konnten zu wenige Einstellungen gelesen werden (Abdeckung {s.Coverage} %), um eine Note zu bilden.",
               $"Too few settings could be read (coverage {s.Coverage}%) to give a grade.")
    };

    /// <summary>What to do, by the grade: from routine operations (B) to immediately (F); nothing for A and when there is no grade.</summary>
    private static string? Action(string grade) => grade switch
    {
        "B" => T("Die verbleibenden Abweichungen lassen sich im Regelbetrieb beheben.", "The remaining deviations can be fixed in routine operations."),
        "C" => T("Die Abweichungen sollten zeitnah nach den Arbeitspaketen des Maßnahmenplans behoben werden.", "The deviations should be fixed promptly according to the work packages of the action plan."),
        "D" => T("Die Arbeitspakete des Maßnahmenplans sollten priorisiert und kurzfristig umgesetzt werden.", "The work packages of the action plan should be prioritised and carried out in the short term."),
        "F" => T("Die Arbeitspakete mit Abweichungen hoher Schwere sollten umgehend umgesetzt werden.", "The work packages with deviations of high severity should be carried out immediately."),
        _ => null
    };
}
