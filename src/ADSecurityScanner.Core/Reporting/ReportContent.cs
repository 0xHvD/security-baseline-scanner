namespace ADSecurityScanner.Core.Reporting;

/// <summary>A step of the method chapter: title and text.</summary>
public sealed record ReportStep(string Title, string Text);

/// <summary>A row of the identifier table: the identifier family and what it means.</summary>
public sealed record ReportIdentifier(string Id, string Meaning);

/// <summary>The method chapter of the report.</summary>
public sealed record ReportMethod(
    string Title,
    IReadOnlyList<ReportStep> Steps,
    IReadOnlyList<ScaleEntry> Scale,
    IReadOnlyList<string> Notes,
    IReadOnlyList<ReportIdentifier> Identifiers,
    IReadOnlyList<string> IdentifierNotes);

/// <summary>One note for a group of not assessable checks of the same family with the same summary; the findings stay separate.</summary>
public sealed record ReportCollectiveNote(IReadOnlyList<string> Ids, string Text);

/// <summary>
/// The report content as it goes into the findings file (<c>reportContent</c>), in the language of the file. The collective notes (<c>notes</c>), the
/// note under the action plan (<c>actionPlan.note</c>) and the limitations of the run (<c>collection.limitations</c>) are written to other parts of
/// the file.
/// </summary>
public sealed record ReportContentText(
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
    ReportAssessmentNotes AssessmentNotes,
    ReportAttackPaths AttackPaths)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<ReportCollectiveNote> CollectiveNotes { get; init; } = Array.Empty<ReportCollectiveNote>();

    [System.Text.Json.Serialization.JsonIgnore]
    public string PlanNote { get; init; } = string.Empty;

    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<Limitation> Limitations { get; init; } = Array.Empty<Limitation>();
}

/// <summary>The text in place of severity and CVSS of a check that is not rated (not assessable, not applicable), and its explanation.</summary>
public sealed record ReportUnrated(string Label, string Tip);

/// <summary>The notes on the collection of a single check by its assessment, shown next to its status: <c>partial</c>.</summary>
public sealed record ReportAssessmentNotes(string Partial);

/// <summary>
/// The texts of the attack paths: the title (the renderer appends the number), the lead, the name of a step that reaches Tier 0, the name of a
/// broad entry, the text when no path was found and the text when the analysis was not run (Basic).
/// </summary>
public sealed record ReportAttackPaths(string Title, string Lead, string Target, string BroadEntry, string None, string NotRun);
