using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The names and the version that the scanners write to <c>metadata.tool</c> of the findings file: <c>product</c> is the name of the whole
/// project, <c>name</c> the tool that made the file, <c>version</c> the version of the project as <c>vMAJOR.MINOR.PATCH</c>. The report
/// renderer shows all three and builds none of them.
/// </summary>
public static class ToolInfo
{
    /// <summary>The name of the whole project, the same in every findings file (<c>metadata.tool.product</c>).</summary>
    public const string Product = "Security Scanner";

    /// <summary>The name of the tool for Active Directory, Basic and Advanced (<c>metadata.tool.name</c> of its findings files).</summary>
    public const string AdName = "ad-security-scanner";

    /// <summary>The name of the tool for the local computer (<c>metadata.tool.name</c> of its findings files).</summary>
    public const string BaselineName = "security-baseline-scanner";

    private static readonly Regex MajorMinorPatch = new(@"^v?(\d+)\.(\d+)\.(\d+)", RegexOptions.CultureInvariant);

    /// <summary>
    /// The version of the assembly as <c>vMAJOR.MINOR.PATCH</c>. It is set once, in <c>Directory.Build.props</c>; the source revision after a
    /// "+" and a pre-release label after a "-" are not part of it.
    /// </summary>
    public static string Version()
    {
        var assembly = typeof(ToolInfo).Assembly;
        var informational = assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion;
        return Format(informational ?? assembly.GetName().Version?.ToString(3));
    }

    /// <summary>
    /// <paramref name="version"/> as <c>vMAJOR.MINOR.PATCH</c>: "0.9.0", "v0.9.0", "0.9.0.0" and "0.9.0-rc.1+3f2a9c1" all give "v0.9.0".
    /// Text that does not start with three numbers gives "unknown".
    /// </summary>
    public static string Format(string? version)
    {
        var match = MajorMinorPatch.Match(version ?? string.Empty);
        return match.Success ? $"v{match.Groups[1].Value}.{match.Groups[2].Value}.{match.Groups[3].Value}" : "unknown";
    }
}
