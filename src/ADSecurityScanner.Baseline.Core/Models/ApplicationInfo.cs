using System.Globalization;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;

namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>
/// An installation of an application found on the computer: the product and its version (may be empty). An application with more to say (Microsoft
/// Office: the kind of installation, the registry version, the update channel) derives from it and names those fields in <see cref="Details"/>; the
/// findings file writes them next to <c>product</c> and <c>version</c> in <c>applicationBaselines[].installation</c>.
/// </summary>
public record ApplicationInstallation(string Product, string Version)
{
    /// <summary>How the application is installed, as the texts show it in brackets after the product (for example Click-to-Run); <c>null</c> for none.</summary>
    public virtual string? Kind => null;

    /// <summary>The further fields of <c>installation</c> in the findings file, in their order; the names are the ones of the schema.</summary>
    public virtual IEnumerable<KeyValuePair<string, object?>> Details => Array.Empty<KeyValuePair<string, object?>>();

    /// <summary>The product, the version and the kind as one text, for example "Microsoft 365 Apps for enterprise 16.0.18925.20158 (Click-to-Run)".</summary>
    public string Display => $"{Product}{(Version.Length == 0 ? string.Empty : " " + Version)}{(Kind is null ? string.Empty : $" ({Kind})")}";
}

/// <summary>
/// Finds one application on the computer, read only, and decides which of its catalogs fits the installation. The scanner checks every application it
/// finds in addition to the baseline of the operating system (<see cref="ApplicationDetectors.Builtin"/>).
/// </summary>
public interface IApplicationDetector
{
    /// <summary>The id of the application, the value of <c>application</c> in its catalogs and of <c>applicationBaselines[].id</c> (for example microsoft-office).</summary>
    string Id { get; }

    /// <summary>The name of the application (chapter, dashboard, console), for example Microsoft Office.</summary>
    string Title { get; }

    /// <summary>The name in the running text, for example Office.</summary>
    string ShortName => Title;

    /// <summary>
    /// The installation, or <c>null</c> when the application is not installed. <paramref name="readRegistry"/> reads a value of HKEY_LOCAL_MACHINE,
    /// <paramref name="serviceExists"/> says whether a service is installed.
    /// </summary>
    ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists);

    /// <summary>The same with everything the probe reads, for an application that needs more than the registry and the services.</summary>
    ApplicationInstallation? Detect(IMachineProbe probe) => Detect(probe.ReadRegistry, probe.ServiceExists);

    /// <summary>
    /// Whether <paramref name="catalog"/> (a catalog of this application) is written for the installation: by default its <c>minimumVersion</c> and
    /// <c>maximumVersion</c>. A catalog with either bound does not cover an installation whose version is empty or unreadable.
    /// </summary>
    bool Covers(ApplicationInstallation installation, LocalCatalog catalog) =>
        (catalog.MinimumVersion is not { } minimum || ApplicationVersions.AtLeast(installation.Version, minimum))
        && (catalog.MaximumVersion is not { } maximum || ApplicationVersions.AtMost(installation.Version, maximum));

    /// <summary>The warning of the console when no catalog fits the installation (English).</summary>
    string NotCoveredWarning(ApplicationInstallation installation) =>
        $"{installation.Display} is not covered by the included baselines of {Title}; it is not checked.";

    /// <summary>The end of the lead of the chapter when no catalog fits the installation, in the language of the file.</summary>
    string NotCoveredText(ApplicationInstallation installation, bool german) => german
        ? $"Keine der mitgelieferten Baselines für {Title} ist für diese Version geschrieben; die Installation wurde nicht geprüft."
        : $"None of the included baselines of {Title} is written for this version; the installation was not checked.";

    /// <summary>
    /// Why <paramref name="catalog"/> is not used next to the baseline of the system (<paramref name="system"/>), or <c>null</c> when it is, as for
    /// most applications. The end of the lead of the chapter, in the language of the file.
    /// </summary>
    string? NotNextTo(LocalCatalog catalog, LocalCatalog system, bool german) => null;

    /// <summary>
    /// A state of the installation that changes the rating (Defender is switched off), or <c>null</c>. It is a warning on the console and stands in the
    /// lead of the chapter, in the language of the file.
    /// </summary>
    string? StateText(ApplicationInstallation installation, bool german) => null;
}

/// <summary>
/// The applications the scanner looks for, in the order of the findings file: the programs of the user, then Microsoft Defender Antivirus as a part of
/// Windows. It stands last, so the chapters of the other applications keep their place in the report.
/// </summary>
public static class ApplicationDetectors
{
    public static IReadOnlyList<IApplicationDetector> Builtin { get; } = new IApplicationDetector[]
    {
        new OfficeApplication(), new EdgeApplication(), new ChromeApplication(), new FirefoxApplication(), new DefenderApplication()
    };

    /// <summary>The ids of the applications the scanner knows (<c>--skip-app</c>).</summary>
    public static IReadOnlyList<string> Ids => Builtin.Select(d => d.Id).ToList();
}

/// <summary>Compares versions such as 16.0.18925.20158 or 128.0.6613.120 by their numbers.</summary>
public static class ApplicationVersions
{
    /// <summary>Whether <paramref name="version"/> is <paramref name="minimum"/> or later; an empty or unreadable version is not.</summary>
    public static bool AtLeast(string version, string minimum)
    {
        var have = Parts(version);
        var want = Parts(minimum);
        if (have.Count == 0)
        {
            return false;
        }

        for (var i = 0; i < Math.Max(have.Count, want.Count); i++)
        {
            var a = i < have.Count ? have[i] : 0;
            var b = i < want.Count ? want[i] : 0;
            if (a != b)
            {
                return a > b;
            }
        }

        return true;
    }

    /// <summary>
    /// Whether <paramref name="version"/> is <paramref name="maximum"/> or earlier, compared up to the places <paramref name="maximum"/> names: 102
    /// covers 102.0 and 102.15.1, not 103.0; 102.5 covers 102.5.3, not 102.6. An empty or unreadable version is not.
    /// </summary>
    public static bool AtMost(string version, string maximum)
    {
        var have = Parts(version);
        var want = Parts(maximum);
        if (have.Count == 0 || want.Count == 0)
        {
            return false;
        }

        for (var i = 0; i < want.Count; i++)
        {
            var a = i < have.Count ? have[i] : 0;
            if (a != want[i])
            {
                return a < want[i];
            }
        }

        return true;
    }

    /// <summary>Whether <paramref name="text"/> starts with a version number (digits, optionally more parts separated by dots).</summary>
    public static bool IsVersion(string text) => Parts(text).Count > 0;

    private static List<long> Parts(string version)
    {
        var parts = new List<long>();
        foreach (var part in (version ?? string.Empty).Trim().Split('.'))
        {
            var digits = new string(part.TakeWhile(char.IsAsciiDigit).ToArray());
            if (digits.Length == 0 || !long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            {
                break;
            }

            parts.Add(number);
        }

        return parts;
    }
}
