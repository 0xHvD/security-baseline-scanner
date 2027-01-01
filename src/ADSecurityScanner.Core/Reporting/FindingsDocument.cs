using System.Text.Json;
using System.Text.Json.Serialization;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The parts of the core of a findings file of format 4.0 (<c>docs/schema/findings.schema.json</c>, <c>$defs/core*</c>) that every scanner
/// writes the same way. The records are written with camelCase names; an optional field the schema does not allow to be <c>null</c> is left
/// out when it has no value.
/// </summary>
public static class FindingsDocument
{
    /// <summary>The format of the findings file of every scanner (<c>metadata.schemaVersion</c>).</summary>
    public const string SchemaVersion = "4.0";

    /// <summary>The options of the findings file: indented, camelCase, umlauts and typographic quotes readable.</summary>
    public static JsonSerializerOptions SerializerOptions { get; } = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>The rating scale of a scanner: the given display statuses in the order of <see cref="DisplayStatus.All"/>, each with its label and the text of the scanner.</summary>
    public static IReadOnlyList<ScaleEntry> Scale(IReadOnlyDictionary<string, string> texts) =>
        DisplayStatus.All.Where(texts.ContainsKey).Select(s => new ScaleEntry(s, DisplayStatus.Label(s), texts[s])).ToList();
}

/// <summary>
/// The number of entries by display status (<c>pass + fail + accepted + manual + notAssessable + notApplicable = total</c>) and the number of manual
/// review items of the areas (<c>manualReview</c>, not part of <c>total</c>).
/// </summary>
public sealed record DisplayCounts(int Total, int Pass, int Fail, int Accepted, int Manual, int ManualReview, int NotAssessable, int NotApplicable)
{
    public static DisplayCounts Of(IEnumerable<string> displayStatuses, int manualReview = 0)
    {
        var list = displayStatuses.ToList();
        int Count(string status) => list.Count(s => s == status);
        return new DisplayCounts(list.Count, Count(DisplayStatus.Pass), Count(DisplayStatus.Fail), Count(DisplayStatus.Accepted), Count(DisplayStatus.Manual),
            manualReview, Count(DisplayStatus.NotAssessable), Count(DisplayStatus.NotApplicable));
    }
}

/// <summary>The entries with display status <c>fail</c> by severity (<c>Info</c>, <c>Low</c>, <c>Medium</c>, <c>High</c>, <c>Critical</c>).</summary>
public sealed record FailBySeverity(int Critical, int High, int Medium, int Low, int Info)
{
    public static FailBySeverity Of(IEnumerable<(string DisplayStatus, string Severity)> entries)
    {
        var failed = entries.Where(e => e.DisplayStatus == DisplayStatus.Fail).Select(e => e.Severity).ToList();
        int Count(string severity) => failed.Count(s => string.Equals(s, severity, StringComparison.OrdinalIgnoreCase));
        return new FailBySeverity(Count("Critical"), Count("High"), Count("Medium"), Count("Low"), Count("Info"));
    }
}

/// <summary>A further value of the rating next to the score (<c>rating.secondary[]</c>).</summary>
public sealed record RatingValue(string Key, string Label, object? Value);

/// <summary>A line of the rating scale: the display status, its label and what it means.</summary>
public sealed record ScaleEntry(string Status, string Label, string Text);

/// <summary>A limit of the run as a whole (<c>collection.limitations[]</c>): the key, the whole note, a short form for the banner and the entries it is about.</summary>
public sealed record Limitation(
    string Key,
    string Text,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Banner = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Ids = null);

/// <summary>A note on a group of entries, not rated (<c>notes[]</c>): the key, the entries or their number, the text.</summary>
public sealed record DocumentNote(
    string Key,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Ids,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Count,
    string Text);

/// <summary>A manual review item of an area (<c>areas[].manualReview[]</c>): a stable id, the short item and optional details.</summary>
public sealed record ManualReviewItem(
    string Id,
    string Title,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Text = null);

/// <summary>The action plan (<c>actionPlan</c>): the score of today (<c>null</c> when nothing could be rated), the note under the plan and the phases.</summary>
public sealed record PlanDocument(int? ScoreNow, string Note, IReadOnlyList<PlanPhaseDocument> Phases);

/// <summary>A phase of the action plan: number, title, when it is due (empty: no time), the score after it and its work packages.</summary>
public sealed record PlanPhaseDocument(int Number, string Title, string When, int? ScoreAfter, IReadOnlyList<PlanPackageDocument> Packages);

/// <summary>
/// A work package of the action plan: id, title, goal, the owner and the effort (left out when the scanner has none), the open entries and their
/// affected objects, the score before and after the package, the ids of its entries and, only for a package of the security-baseline-scanner that
/// is changed in one Group Policy object, that object (left out otherwise).
/// </summary>
public sealed record PlanPackageDocument(
    string Id,
    string Title,
    string Goal,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Owner,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Effort,
    int Fail,
    int Objects,
    int? ScoreBefore,
    int? ScoreAfter,
    IReadOnlyList<string> ItemIds,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] PackageGpo? Gpo = null);

/// <summary>
/// The Group Policy object of a work package (<c>actionPlan.phases[].packages[].gpo</c>, security-baseline-scanner): its name, its id (a GUID in braces)
/// and where it is linked (a distinguished name or a site), each <c>null</c> when not known. With <c>--anonymize</c> the name is <c>GPO-n</c> and id and
/// link are <c>null</c>, as in the layer of a setting.
/// </summary>
public sealed record PackageGpo(string Name, string? Id, string? Link);
