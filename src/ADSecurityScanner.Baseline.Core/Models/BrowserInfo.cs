using System.Globalization;
using System.Text.RegularExpressions;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;

namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>Reads a value of HKEY_LOCAL_MACHINE as text (a number as its decimal digits); <c>null</c> when it does not exist or cannot be read.</summary>
internal static class RegistryText
{
    public static string? Of(Func<string, string, RegistryRead> read, string key, string name)
    {
        var value = read(key, name);
        if (value.State != RegistryReadState.Found)
        {
            return null;
        }

        var text = value.Text ?? value.Number?.ToString(CultureInfo.InvariantCulture);
        return string.IsNullOrWhiteSpace(text) ? null : text.Trim();
    }
}

/// <summary>
/// Microsoft Edge (the Chromium-based Edge) as an application of the scanner, checked against the CIS Microsoft Edge Benchmark v5.0.1
/// (<c>cis-edge</c>). Found by the version that Microsoft Edge Update registers for the stable channel
/// (<c>HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{56EB18F8-…}:pv</c>, also without <c>WOW6432Node</c>), else by the version the
/// browser itself writes (<c>…\Microsoft\Edge\BLBeacon:version</c>, read below HKEY_LOCAL_MACHINE only). The old Edge (EdgeHTML, without support
/// since 2021) has neither and is not found. Windows 10 and 11 come with Edge, so it is found on nearly every client.
/// </summary>
public sealed class EdgeApplication : IApplicationDetector
{
    /// <summary>The application id of Microsoft Edge (stable channel) in Microsoft Edge Update.</summary>
    public const string UpdateClientId = "{56eb18f8-b008-4cbd-b6d2-8c97fe7e9062}";

    /// <summary>The values that are read, in this order: Edge Update (32-bit view, then 64-bit view), then BLBeacon of the browser (both views).</summary>
    public static readonly (string Key, string Name)[] Locations =
    {
        ($@"software\wow6432node\microsoft\edgeupdate\clients\{UpdateClientId}", "pv"),
        ($@"software\microsoft\edgeupdate\clients\{UpdateClientId}", "pv"),
        (@"software\microsoft\edge\blbeacon", "version"),
        (@"software\wow6432node\microsoft\edge\blbeacon", "version")
    };

    public string Id => LocalCatalog.MicrosoftEdge;

    public string Title => "Microsoft Edge";

    public string ShortName => "Edge";

    public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists)
    {
        foreach (var (key, name) in Locations)
        {
            if (RegistryText.Of(readRegistry, key, name) is { } version)
            {
                return new ApplicationInstallation(Title, version);
            }
        }

        return null;
    }
}

/// <summary>
/// Google Chrome as an application of the scanner, checked against the archived CIS Google Chrome Benchmark v3.0.0 (<c>cis-chrome</c>). Found by the
/// version that Google Update registers (<c>HKLM\SOFTWARE\WOW6432Node\Google\Update\Clients\{8A69D345-…}:pv</c>, also without <c>WOW6432Node</c>), else
/// by the uninstall entry of Windows (<c>…\Uninstall\Google Chrome:DisplayVersion</c>). An installation for one user only (below HKEY_CURRENT_USER) is not
/// found; the policies of the benchmark are computer policies anyway.
/// </summary>
public sealed class ChromeApplication : IApplicationDetector
{
    /// <summary>The application id of Chrome (stable channel) in Google Update.</summary>
    public const string UpdateClientId = "{8a69d345-d564-463c-aff1-a69d9e530f96}";

    /// <summary>The keys that are read, in this order: Google Update (32-bit view, then 64-bit view), then the uninstall entry.</summary>
    public static readonly (string Key, string Name)[] Locations =
    {
        ($@"software\wow6432node\google\update\clients\{UpdateClientId}", "pv"),
        ($@"software\google\update\clients\{UpdateClientId}", "pv"),
        (@"software\microsoft\windows\currentversion\uninstall\google chrome", "DisplayVersion"),
        (@"software\wow6432node\microsoft\windows\currentversion\uninstall\google chrome", "DisplayVersion")
    };

    public string Id => LocalCatalog.GoogleChrome;

    public string Title => "Google Chrome";

    public string ShortName => "Chrome";

    public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists)
    {
        foreach (var (key, name) in Locations)
        {
            if (RegistryText.Of(readRegistry, key, name) is { } version)
            {
                return new ApplicationInstallation(Title, version);
            }
        }

        return null;
    }
}

/// <summary>An installation of Mozilla Firefox: the platform (x64, x86) and the channel (ESR or Release) come from <c>CurrentVersion</c>.</summary>
public sealed record FirefoxInstallation(string Product, string Version, string? Platform, string Channel) : ApplicationInstallation(Product, Version)
{
    public const string Esr = "ESR";
    public const string Release = "Release";

    public override IEnumerable<KeyValuePair<string, object?>> Details => new KeyValuePair<string, object?>[]
    {
        new("platform", Platform),
        new("channel", Channel)
    };
}

/// <summary>
/// Mozilla Firefox as an application of the scanner, checked against the CIS Mozilla Firefox ESR GPO Benchmark v1.0.1 (<c>cis-firefox-esr</c>), which
/// is written for the Group Policy templates of Firefox (policies since Firefox 60, the catalog's <c>minimumVersion</c>). Found by
/// <c>HKLM\SOFTWARE\Mozilla\Mozilla Firefox:CurrentVersion</c> or <c>…\Mozilla Firefox ESR:CurrentVersion</c>, also below <c>WOW6432Node</c>
/// (32-bit Firefox on 64-bit Windows). <c>CurrentVersion</c> reads like "128.5.1esr (x64 de)" or "115.6.0 ESR (x64 en-US)".
/// </summary>
public sealed class FirefoxApplication : IApplicationDetector
{
    /// <summary>The keys that are read, the ESR keys first; the 32-bit view says that Firefox is a 32-bit build.</summary>
    public static readonly (string Key, bool Esr, string? Platform)[] Locations =
    {
        (@"software\mozilla\mozilla firefox esr", true, null),
        (@"software\wow6432node\mozilla\mozilla firefox esr", true, "x86"),
        (@"software\mozilla\mozilla firefox", false, null),
        (@"software\wow6432node\mozilla\mozilla firefox", false, "x86")
    };

    private static readonly Regex CurrentVersion = new(@"^(?<version>\d+(?:\.\d+)*)\s*(?<esr>esr)?\s*(?:\((?<platform>x64|x86|aarch64|arm64)\b[^)]*\))?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public string Id => LocalCatalog.MozillaFirefox;

    public string Title => "Mozilla Firefox";

    public string ShortName => "Firefox";

    public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists)
    {
        foreach (var (key, esrKey, view) in Locations)
        {
            if (RegistryText.Of(readRegistry, key, "CurrentVersion") is { } text)
            {
                return Parse(text, esrKey, view);
            }
        }

        return null;
    }

    /// <summary>
    /// The installation folder of the Firefox that <see cref="Detect"/> finds: <c>&lt;key&gt;\&lt;CurrentVersion&gt;\Main:Install Directory</c> of the first
    /// key with a <c>CurrentVersion</c>; <c>null</c> when it is not registered.
    /// </summary>
    public static string? InstallDirectory(Func<string, string, RegistryRead> readRegistry)
    {
        foreach (var (key, _, _) in Locations)
        {
            if (RegistryText.Of(readRegistry, key, "CurrentVersion") is { } current)
            {
                return RegistryText.Of(readRegistry, $@"{key}\{current}\main", "Install Directory");
            }
        }

        return null;
    }

    /// <summary>The installation described by <c>CurrentVersion</c>; <paramref name="esrKey"/>: found below the key of Firefox ESR.</summary>
    public static FirefoxInstallation Parse(string currentVersion, bool esrKey = false, string? view = null)
    {
        var match = CurrentVersion.Match(currentVersion.Trim());
        var version = match.Success ? match.Groups["version"].Value : string.Empty;
        var esr = esrKey || (match.Success && match.Groups["esr"].Success);
        var platform = match.Success && match.Groups["platform"].Success ? match.Groups["platform"].Value.ToLowerInvariant() : view;
        return new FirefoxInstallation(esr ? "Mozilla Firefox ESR" : "Mozilla Firefox", version, platform,
            esr ? FirefoxInstallation.Esr : FirefoxInstallation.Release);
    }
}
