using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;

namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>
/// An installation of Microsoft Office found on the computer. <paramref name="InstallType"/> is <c>ClickToRun</c> (Microsoft 365 Apps, Office 2019,
/// 2021, 2024 and LTSC) or <c>MSI</c> (Office 2016 and older). <paramref name="RegistryVersion"/> is the version of the registry keys and the Group
/// Policy templates (16.0 for Office 2016 and later); <paramref name="Channel"/> the update channel of Click-to-Run, when it is known.
/// </summary>
public sealed record OfficeInstallation(
    string Product,
    string Version,
    string InstallType,
    string RegistryVersion,
    string? Platform,
    string? Channel,
    IReadOnlyList<string> ProductIds) : ApplicationInstallation(Product, Version)
{
    public const string ClickToRun = "ClickToRun";
    public const string Msi = "MSI";

    /// <summary>The CIS catalog of Office is written for the registry version 16.0 (Office 2016, 2019, 2021, 2024, LTSC and Microsoft 365 Apps).</summary>
    public bool Supported => RegistryVersion == "16.0";

    public override string Kind => InstallType == ClickToRun ? "Click-to-Run" : "MSI";

    public override IEnumerable<KeyValuePair<string, object?>> Details => new KeyValuePair<string, object?>[]
    {
        new("installType", InstallType),
        new("registryVersion", RegistryVersion),
        new("platform", Platform),
        new("channel", Channel),
        new("productIds", ProductIds)
    };
}

/// <summary>Microsoft Office as an application of the scanner: found by <see cref="OfficeDetector"/>, checked against the CIS Office catalog.</summary>
public sealed class OfficeApplication : IApplicationDetector
{
    public string Id => LocalCatalog.MicrosoftOffice;

    public string Title => "Microsoft Office";

    public string ShortName => "Office";

    public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists) => OfficeDetector.Detect(readRegistry);

    public bool Covers(ApplicationInstallation installation, LocalCatalog catalog) =>
        installation is OfficeInstallation { Supported: true }
        && (catalog.MinimumVersion is not { } minimum || ApplicationVersions.AtLeast(installation.Version, minimum));

    public string NotCoveredWarning(ApplicationInstallation installation) =>
        $"{installation.Product} (registry version {RegistryVersion(installation)}) is not covered by the included Office baseline, which is written for Office 2016 and later (16.0); it is not checked.";

    public string NotCoveredText(ApplicationInstallation installation, bool german) => german
        ? $"Die mitgelieferte Office-Baseline ist für Office 2016 und neuer (Registrierungsversion 16.0) geschrieben; diese Installation (Version {RegistryVersion(installation)}) wurde nicht geprüft."
        : $"The included Office baseline is written for Office 2016 and later (registry version 16.0); this installation (version {RegistryVersion(installation)}) was not checked.";

    private static string RegistryVersion(ApplicationInstallation installation) => (installation as OfficeInstallation)?.RegistryVersion ?? installation.Version;
}

/// <summary>
/// Finds an installation of Microsoft Office in the registry of the computer, read only: Click-to-Run first
/// (<c>HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration</c>), then an MSI installation (<c>HKLM\SOFTWARE\Microsoft\Office\&lt;version&gt;\Common\InstallRoot</c>,
/// also below <c>WOW6432Node</c> for 32-bit Office on 64-bit Windows).
/// </summary>
public static class OfficeDetector
{
    public const string ClickToRunKey = @"software\microsoft\office\clicktorun\configuration";

    /// <summary>The registry versions of Office that are looked for, the newest first: 16.0 (2016 and later), 15.0 (2013), 14.0 (2010).</summary>
    private static readonly string[] MsiVersions = { "16.0", "15.0", "14.0" };

    private static readonly Dictionary<string, string> Products = new(StringComparer.OrdinalIgnoreCase)
    {
        ["O365ProPlusRetail"] = "Microsoft 365 Apps for enterprise",
        ["O365ProPlusEEANoTeamsRetail"] = "Microsoft 365 Apps for enterprise",
        ["O365BusinessRetail"] = "Microsoft 365 Apps for business",
        ["O365BusinessEEANoTeamsRetail"] = "Microsoft 365 Apps for business",
        ["O365HomePremRetail"] = "Microsoft 365 Family",
        ["O365SmallBusPremRetail"] = "Microsoft 365 Business Premium",
        ["ProPlus2024Volume"] = "Office LTSC Professional Plus 2024",
        ["Standard2024Volume"] = "Office LTSC Standard 2024",
        ["ProPlus2021Volume"] = "Office LTSC Professional Plus 2021",
        ["Standard2021Volume"] = "Office LTSC Standard 2021",
        ["ProPlus2021Retail"] = "Office Professional Plus 2021",
        ["ProPlus2019Volume"] = "Office Professional Plus 2019",
        ["Standard2019Volume"] = "Office Standard 2019",
        ["ProPlus2019Retail"] = "Office Professional Plus 2019",
        ["ProPlusRetail"] = "Office Professional Plus 2016",
        ["StandardRetail"] = "Office Standard 2016",
        ["HomeBusinessRetail"] = "Office Home & Business",
        ["HomeStudentRetail"] = "Office Home & Student"
    };

    /// <summary>The update channels of Click-to-Run by the id in <c>CDNBaseUrl</c> / <c>UpdateChannel</c>.</summary>
    private static readonly Dictionary<string, string> Channels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["492350f6-3a01-4f97-b9c0-c7c6ddf67d60"] = "Current Channel",
        ["64256afe-f5d9-4f86-8936-8840a6a4f5be"] = "Current Channel (Preview)",
        ["55336b82-a18d-4dd6-b5f6-9e5095c314a6"] = "Monthly Enterprise Channel",
        ["7ffbc6bf-bc32-4f92-8982-f9dd17fd3114"] = "Semi-Annual Enterprise Channel",
        ["b8f9b850-328d-4355-9145-c59439a0c4cf"] = "Semi-Annual Enterprise Channel (Preview)",
        ["5440fd1f-7ecb-4221-8110-145efaa6372f"] = "Beta Channel",
        ["f2e724c1-748f-4b47-8fb8-8e0d210e9208"] = "Office 2019 Perpetual Enterprise",
        ["5030841d-c919-4594-8d2d-84ae4f96e58e"] = "Office LTSC 2021 Perpetual Enterprise",
        ["7983bac0-e531-40cf-be00-fd24fe66619c"] = "Office LTSC 2024 Perpetual Enterprise"
    };

    /// <summary>The installation found with <paramref name="read"/> (a value of HKEY_LOCAL_MACHINE), or <c>null</c> when Office is not installed.</summary>
    public static OfficeInstallation? Detect(Func<string, string, RegistryRead> read)
    {
        string? Text(string key, string name)
        {
            var value = read(key, name);
            return value.State == RegistryReadState.Found ? (value.Text ?? value.Number?.ToString(System.Globalization.CultureInfo.InvariantCulture)) : null;
        }

        var c2rVersion = Text(ClickToRunKey, "VersionToReport") ?? Text(ClickToRunKey, "ClientVersionToReport");
        var releaseIds = Text(ClickToRunKey, "ProductReleaseIds");
        if (c2rVersion is not null || releaseIds is not null)
        {
            var ids = (releaseIds ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var main = ids.FirstOrDefault(Products.ContainsKey);
            var product = main is not null ? Products[main] : ids.FirstOrDefault() ?? "Microsoft Office (Click-to-Run)";
            var channelUrl = Text(ClickToRunKey, "UpdateChannel") ?? Text(ClickToRunKey, "CDNBaseUrl") ?? string.Empty;
            var channel = Channels.FirstOrDefault(c => channelUrl.Contains(c.Key, StringComparison.OrdinalIgnoreCase)).Value;
            return new OfficeInstallation(product, c2rVersion ?? string.Empty, OfficeInstallation.ClickToRun, "16.0", Text(ClickToRunKey, "Platform"), channel, ids);
        }

        foreach (var version in MsiVersions)
        {
            foreach (var (prefix, platform) in new[] { (@"software\microsoft\office", (string?)null), (@"software\wow6432node\microsoft\office", "x86") })
            {
                var root = $@"{prefix}\{version}";
                if (Text($@"{root}\common\installroot", "Path") is null)
                {
                    continue;
                }

                var productVersion = Text($@"{root}\common\productversion", "LastProduct") ?? version;
                var name = version switch { "16.0" => "Microsoft Office 2016", "15.0" => "Microsoft Office 2013", _ => "Microsoft Office 2010" };
                return new OfficeInstallation(name, productVersion, OfficeInstallation.Msi, version, platform ?? Text($@"{root}\outlook", "Bitness"), null, Array.Empty<string>());
            }
        }

        return null;
    }
}
