namespace ADSecurityScanner.Core.Localization;

/// <summary>
/// Singular or plural by number, so that a sentence never shows "path(s)" or "1 paths". The German report translates whole sentences,
/// so a check builds one sentence per form (<c>n == 1 ? "1 path leads …" : $"{n} paths lead …"</c>) and each has its own template.
/// </summary>
public static class Plural
{
    /// <summary>The singular for exactly one, the plural for every other number (0, 2, …).</summary>
    public static string Of(int n, string singular, string plural) => n == 1 ? singular : plural;

    /// <summary>The number followed by the matching form, for example "1 account" or "3 accounts".</summary>
    public static string Count(int n, string singular, string plural) => $"{n} {Of(n, singular, plural)}";
}
