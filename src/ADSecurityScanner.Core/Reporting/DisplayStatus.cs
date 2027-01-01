using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The status the documents show for an entry of a findings file of format 4.0 (<c>items[].displayStatus</c>): an entry is met or not met, or it
/// is not rated. There is no third rating ("partly met"): an AD warning and a setting that is not configured are not met. The renderer colours,
/// filters and counts entries only by this status; <c>items[].status</c> keeps the status of the scanner.
/// </summary>
public static class DisplayStatus
{
    public const string Pass = "pass";
    public const string Fail = "fail";
    public const string Accepted = "accepted";
    public const string Manual = "manual";
    public const string NotAssessable = "notAssessable";
    public const string NotApplicable = "notApplicable";

    /// <summary>Every display status in the order of the rating scale (<c>reportContent.method.scale</c>).</summary>
    public static IReadOnlyList<string> All { get; } = new[] { Pass, Fail, Accepted, Manual, NotAssessable, NotApplicable };

    /// <summary>
    /// The display status of a setting of the security-baseline-scanner by its status: Compliant and DefaultCompliant met; Deviates and
    /// NotConfigured not met; Accepted, Manual, NotAssessable and NotApplicable their own; anything else not assessable.
    /// </summary>
    public static string OfSetting(string status) => status switch
    {
        "Compliant" or "DefaultCompliant" => Pass,
        "Deviates" or "NotConfigured" => Fail,
        "Accepted" => Accepted,
        "Manual" => Manual,
        "NotApplicable" => NotApplicable,
        _ => NotAssessable
    };

    /// <summary>The name of a display status in the current language (the label of the rating scale).</summary>
    public static string Label(string status) => status switch
    {
        Pass => T("Erfüllt", "Met"),
        Fail => T("Nicht erfüllt", "Not met"),
        Accepted => T("Risiko akzeptiert", "Risk accepted"),
        Manual => T("Manuell zu prüfen", "Review by hand"),
        NotAssessable => T("Nicht bewertbar", "Not assessable"),
        NotApplicable => T("Nicht zutreffend", "Not applicable"),
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "Not a display status.")
    };

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
