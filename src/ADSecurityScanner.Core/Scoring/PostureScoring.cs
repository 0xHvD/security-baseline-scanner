namespace ADSecurityScanner.Core.Scoring;

/// <summary>The grade of a rating: A from 90, B from 80, C from 70, D from 50, otherwise F.</summary>
public static class PostureScoring
{
    /// <summary>Share of the settings (percent) that must have been assessed for a grade: an index over a few settings would look like a result.</summary>
    public const int MinimumCoverageForGrade = 50;

    public static string Grade(int index) => index switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 50 => "D",
        _ => "F"
    };
}
