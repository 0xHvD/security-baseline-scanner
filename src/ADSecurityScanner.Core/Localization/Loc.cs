namespace ADSecurityScanner.Core.Localization;

/// <summary>
/// The language of the texts of a findings file: English is the default, German the second language (<c>--language de</c>, or chosen when the program
/// starts). The texts stand in both languages next to each other in the code and in the catalogs; see docs/LOCALIZATION.md.
/// </summary>
public static class Loc
{
    private static readonly AsyncLocal<string?> Current = new();
    private static string _processLanguage = "en";

    /// <summary>The language of the current run: the one set with <see cref="Use"/>, otherwise the process language.</summary>
    public static string Language => Current.Value ?? _processLanguage;

    public static bool IsGerman => Language == "de";

    /// <summary>Sets the language of the whole process (the program calls this once after the language was chosen).</summary>
    public static void SetProcessLanguage(string? language) => _processLanguage = Normalize(language);

    /// <summary>Uses <paramref name="language"/> in the current asynchronous flow until the result is disposed.</summary>
    public static IDisposable Use(string? language)
    {
        var previous = Current.Value;
        Current.Value = Normalize(language);
        return new Restore(previous);
    }

    private static string Normalize(string? language) => string.Equals(language, "de", StringComparison.OrdinalIgnoreCase) ? "de" : "en";

    private sealed class Restore : IDisposable
    {
        private readonly string? _previous;

        public Restore(string? previous) => _previous = previous;

        public void Dispose() => Current.Value = _previous;
    }
}
