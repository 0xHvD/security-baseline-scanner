namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The names of the files of a run.
/// </summary>
public static class ReportOutput
{
    /// <summary>Findings files end like this; the history of earlier runs looks for this suffix.</summary>
    public const string FindingsSuffix = ".json";

    /// <summary>The file name without its extension, or without the suffix when the path already names a findings file.</summary>
    public static string StemOf(string path)
    {
        var name = Path.GetFileName(path);
        return name.Length > FindingsSuffix.Length && name.EndsWith(FindingsSuffix, StringComparison.OrdinalIgnoreCase)
            ? name[..^FindingsSuffix.Length]
            : Path.GetFileNameWithoutExtension(path);
    }

    /// <summary>
    /// The default name of the files: <c>prefix_target_yyyyMMdd-HHmm</c>, with one or more targets, in local time. The time has no seconds, so a second run in the same minute gets
    /// "-2" instead of overwriting the first one.
    /// </summary>
    public static string DefaultName(string directory, string prefix, params string[] targets)
    {
        var safe = targets.Select(t => string.IsNullOrWhiteSpace(t) ? "unknown" : string.Concat(t.Trim().ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '-')));
        var name = $"{prefix}_{string.Join('_', safe)}_{DateTime.Now:yyyyMMdd-HHmm}";
        bool Taken(string stem) => new[] { "", "-en", "-de" }.Any(language => File.Exists(Path.Combine(directory, stem + language + FindingsSuffix)));
        return Enumerable.Range(1, int.MaxValue).Select(n => n == 1 ? name : $"{name}-{n}").First(stem => !Taken(stem));
    }

    /// <summary>Refuses a run that would write its findings over a file it reads, for example <c>--from-export ws01.json --output ws01.json</c>.</summary>
    public static void EnsureNoInput(IEnumerable<string> outputs, params string?[] inputs)
    {
        var read = inputs.Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => Path.GetFullPath(i!)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (outputs.FirstOrDefault(o => read.Contains(Path.GetFullPath(o))) is { } taken)
        {
            throw new IOException($"'{taken}' is an input file of this run and would be overwritten. Choose another name.");
        }
    }
}
