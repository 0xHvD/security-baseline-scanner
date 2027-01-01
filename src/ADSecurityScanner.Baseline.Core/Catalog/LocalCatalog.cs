using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Catalog;

/// <summary>How a setting is read on the local computer (field <c>collector</c> of the catalog).</summary>
public static class CollectorNames
{
    public const string Registry = "registry";
    public const string SecEdit = "secedit";
    public const string AuditPol = "auditpol";

    /// <summary>
    /// The preferences of Mozilla Firefox (about:config): the default preference files and the autoconfig file (mozilla.cfg) in the installation
    /// folder and the prefs.js of the Firefox profiles (<see cref="Models.FirefoxPreferences"/>).
    /// </summary>
    public const string FirefoxPrefs = "firefox-prefs";

    /// <summary>The collectors this version implements. A catalog that names another one is rejected.</summary>
    public static IReadOnlyList<string> Supported { get; } = new[] { Registry, SecEdit, AuditPol, FirefoxPrefs };

    /// <summary>The collector a setting uses when the catalog does not name one.</summary>
    public static string DefaultFor(BaselineGroup group) => group switch
    {
        BaselineGroup.AccountPolicy or BaselineGroup.SecurityOption or BaselineGroup.UserRight => SecEdit,
        BaselineGroup.AuditPolicy => AuditPol,
        BaselineGroup.Preference => FirefoxPrefs,
        _ => Registry
    };
}

/// <summary>
/// A setting of the baseline catalog together with the fields that only the local scanner uses. <paramref name="AbsentMeets"/>: a value that does not
/// exist meets the baseline (catalog field <c>absentMeets</c>), for example the start type of a service that is not installed ("Disabled or Not Installed").
/// <paramref name="Section"/>: the headings of the benchmark below the area (catalog field <c>section</c>, for example "Excel Options &gt; Security"); empty when
/// the catalog has none.
/// </summary>
public sealed record LocalSetting(BaselineSetting Base, string Collector, IReadOnlyList<string> WindowsVersions, bool Automated, bool AbsentMeets = false, string Section = "")
{
    public string Id => Base.Id;

    /// <summary>
    /// The GUID of the audit subcategory (lower case, no braces): the one of the catalog, or for the few catalog entries without a GUID the
    /// one known for the subcategory name (<see cref="AuditSubcategories"/>); empty when there is none.
    /// </summary>
    public string AuditGuid => (Base.SubcategoryGuid ?? AuditSubcategories.GuidFor(Base.Name) ?? string.Empty).Trim('{', '}').ToLowerInvariant();
}

/// <summary>Audit subcategories that the catalogs name without a GUID. The GUIDs are the ones Microsoft documents for <c>auditpol /list /subcategory:* /v</c>.</summary>
public static class AuditSubcategories
{
    private static readonly Dictionary<string, string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Mpssvc Rule-Level Policy Change"] = "0cce9232-69ae-11d9-bed3-505054503030",
        ["Ipsec Driver"] = "0cce9213-69ae-11d9-bed3-505054503030"
    };

    public static string? GuidFor(string subcategoryName) => Known.GetValueOrDefault(subcategoryName);
}

/// <summary>
/// A baseline catalog for the local scanner. The catalogs are embedded resources (<see cref="Builtin"/>); the one of the domain controllers of Server 2022
/// is shared with the Active Directory scanners. Further catalogs are read from a file in the same layout with the optional
/// fields <c>windowsVersions</c>, <c>featureReleases</c> (or <c>windows11Releases</c>), <c>roles</c>, <c>membership</c> (catalog level) and <c>collector</c>, <c>windowsVersions</c>, <c>automated</c>,
/// <c>absentMeets</c> (setting level), see docs/GPO-BASELINE.md. <paramref name="Windows11Releases"/>: the feature updates of Windows 10 or 11 the catalog
/// is written for (for example 20H2 or 25H2); empty for every one. <paramref name="Membership"/>: <c>joined</c> or <c>standalone</c> when the catalog is
/// written for computers with or without domain membership (the CIS Stand-alone benchmarks); it only decides which baseline is taken without a choice.
/// <paramref name="Archived"/> (catalog field <c>archived</c>): the publisher has archived the benchmark and no longer maintains it (CIS Google Chrome
/// v3.0.0); the chapter of an application says so. <paramref name="MaximumVersion"/> (catalog field <c>maximumVersion</c>, only with <c>application</c>):
/// the newest version of the application the catalog is written for, compared up to the places it names (102 covers 102.0 to 102.15.1, not 103).
/// </summary>
public sealed record LocalCatalog(
    string Id,
    string Name,
    string Source,
    int CatalogVersion,
    IReadOnlyList<string> WindowsVersions,
    IReadOnlyList<MachineRole> Roles,
    IReadOnlyList<LocalSetting> Settings,
    bool IsCis,
    IReadOnlyList<string>? Windows11Releases = null,
    string? Membership = null,
    string? Application = null,
    string? MinimumVersion = null,
    bool Archived = false,
    string? MaximumVersion = null,
    bool IsForMdm = false)
{
    /// <summary>The value of <c>management</c> of a catalog that is written for computers managed by MDM, for example Intune (<see cref="IsForMdm"/>).</summary>
    public const string Mdm = "mdm";

    /// <summary>The value of <c>application</c> of the catalog of Microsoft Office.</summary>
    public const string MicrosoftOffice = "microsoft-office";

    /// <summary>The value of <c>application</c> of the catalog of Microsoft Edge.</summary>
    public const string MicrosoftEdge = "microsoft-edge";

    /// <summary>The value of <c>application</c> of the catalog of Google Chrome.</summary>
    public const string GoogleChrome = "google-chrome";

    /// <summary>The value of <c>application</c> of the catalog of Mozilla Firefox.</summary>
    public const string MozillaFirefox = "mozilla-firefox";

    /// <summary>The value of <c>application</c> of the catalog of Microsoft Defender Antivirus.</summary>
    public const string MicrosoftDefenderAntivirus = "microsoft-defender-antivirus";

    /// <summary>
    /// The catalogs of applications (catalog field <c>application</c>). They are no baselines of the operating system and not part of <see cref="Builtin"/>:
    /// the scanner checks an application against the first of its catalogs that fits the installation, in addition to the baseline of the system
    /// (<see cref="Models.IApplicationDetector"/>). At present the CIS Microsoft Office Enterprise Benchmark (tools/extract_baseline_office_pdf.py), the
    /// CIS Microsoft Edge Benchmark v5.0.1, the archived CIS Google Chrome Benchmark v3.0.0, the archived CIS Mozilla Firefox 102 ESR Benchmark (about:config preferences), the CIS Mozilla
    /// Firefox ESR GPO Benchmark and the CIS Microsoft Defender Antivirus Benchmark v1.0.1 (tools/extract_baseline_cis_pdf.py --application). Every installation is checked against one catalog only: the one of
    /// Firefox 102 stands before the GPO catalog, so Firefox 102.x gets the 102 catalog and every other version from 60 on the GPO catalog.
    /// </summary>
    public static IReadOnlyList<LocalCatalog> Applications { get; } = new[]
    {
        Embedded("baseline-cis-office.json"),
        Embedded("baseline-cis-edge.json"),
        Embedded("baseline-cis-chrome.json"),
        Embedded("baseline-cis-firefox102.json"),
        Embedded("baseline-cis-firefox-esr.json"),
        // a computer that is managed by MDM gets the Intune benchmark, every other one the benchmark for Group Policy
        Embedded("baseline-cis-defender-intune.json"),
        Embedded("baseline-cis-defender.json")
    };

    /// <summary>The catalog of Microsoft Office.</summary>
    public static LocalCatalog Office => Applications.First(c => c.Application == MicrosoftOffice);

    /// <summary>
    /// The catalog is a recommendation of the BSI (Bundesamt für Sicherheit in der Informationstechnik, SiSyPHuS Win10): it is never taken for the
    /// Microsoft choice and only for <c>--benchmark bsi</c> or its id. Its profiles are "ND, NE", "ND", "NE" (normal protection need) and "HD" (high).
    /// </summary>
    public bool IsBsi => Source.StartsWith("BSI", StringComparison.OrdinalIgnoreCase) || Id.StartsWith("bsi-", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The catalog is written for an application (catalog field <c>application</c>), not for the operating system. <see cref="MinimumVersion"/> (catalog
    /// field <c>minimumVersion</c>): the oldest version of the application the catalog is written for; <c>null</c> for every one. <see cref="MaximumVersion"/>
    /// (catalog field <c>maximumVersion</c>): the newest one; <c>null</c> for every later one.
    /// </summary>
    public bool IsApplication => Application is not null;


    /// <summary>The catalog is written for computers joined to a domain (CIS Enterprise and domain benchmarks).</summary>
    public const string Joined = "joined";

    /// <summary>The catalog is written for computers that are not joined to a domain (CIS Stand-alone benchmarks).</summary>
    public const string Standalone = "standalone";

    /// <summary>Whether the catalog is written for the domain membership of the computer: <c>null</c> when the catalog names none.</summary>
    public bool? FitsMembership(bool domainJoined) => Membership switch
    {
        Joined => domainJoined,
        Standalone => !domainJoined,
        _ => null
    };

    /// <summary>The feature updates of Windows 10 or 11 the catalog is written for; empty for every one.</summary>
    public IReadOnlyList<string> FeatureReleases => Windows11Releases ?? Array.Empty<string>();

    /// <summary>Whether the catalog is written for the operating system, the feature update of Windows 10 or 11 (<paramref name="featureRelease"/>) and the role.</summary>
    public bool Fits(string? release, MachineRole role, string? featureRelease = null) =>
        release is not null && (WindowsVersions.Count == 0 || WindowsVersions.Contains(release, StringComparer.OrdinalIgnoreCase)) && (Roles.Count == 0 || Roles.Contains(role))
        && (FeatureReleases.Count == 0 || (featureRelease is not null && FeatureReleases.Contains(featureRelease, StringComparer.OrdinalIgnoreCase)));

    /// <summary>
    /// The catalogs that are part of the program, built from the CIS Benchmarks (PDF) by tools/extract_baseline_cis_pdf.py and from the packages of the
    /// Security Compliance Toolkit by tools/extract_baseline_sct.py, and the BSI recommendations SiSyPHuS Win10 by tools/extract_baseline_bsi.py. CIS: Windows 10 and 11 Enterprise, Windows 10 Stand-alone, Windows Server 2022 and
    /// 2025 (domain controllers and member servers in one catalog), Windows Server 2019 and 2022 Stand-alone, and the archived benchmarks of Windows 7
    /// (v3.2.0), Windows 8.1 (v2.4.0) and Windows XP (v3.1.0). Microsoft: Windows Server 2019, 20H2,
    /// 2022 and 2025 (one catalog for domain controllers and one for member servers each), Windows 10 20H2 and 22H2, Windows 11 25H2 and 26H2. The
    /// catalog of the domain controllers of Server 2022 is the one the Active Directory scanners compare with the Group Policy of the domain controllers.
    /// </summary>
    public static IReadOnlyList<LocalCatalog> Builtin { get; } = new[]
    {
        Embedded("baseline-cis-server2022.json"),
        Embedded("baseline-cis-win11.json"),
        // the Microsoft baseline of Server 2022 has one catalog per role: the one of the domain controllers is shared with the Active Directory scanners
        Embedded("gpo-baseline.json", typeof(BaselineCatalog).Assembly),
        Embedded("baseline-microsoft-server2022-ms.json"),
        Embedded("baseline-microsoft-win11-25h2.json"),
        Embedded("baseline-microsoft-server2025-dc.json"),
        Embedded("baseline-microsoft-server2025-ms.json"),
        Embedded("baseline-microsoft-win11-26h2.json"),
        Embedded("baseline-microsoft-server2019-dc.json"),
        Embedded("baseline-microsoft-server2019-ms.json"),
        Embedded("baseline-microsoft-win10-20h2.json"),
        Embedded("baseline-microsoft-server20h2-dc.json"),
        Embedded("baseline-microsoft-server20h2-ms.json"),
        Embedded("baseline-microsoft-win10-22h2.json"),
        Embedded("baseline-cis-win10.json"),
        Embedded("baseline-cis-win10-standalone.json"),
        Embedded("baseline-cis-server2025.json"),
        Embedded("baseline-cis-server2019.json"),
        Embedded("baseline-cis-server2019-standalone.json"),
        Embedded("baseline-cis-server2022-standalone.json"),
        Embedded("baseline-bsi-win10.json"),
        // the archived benchmarks of Windows 7, 8.1 and XP (tools/extract_baseline_cis_pdf.py --legacy); the data come from the legacy collector
        Embedded("baseline-cis-win7.json"),
        Embedded("baseline-cis-win81.json"),
        Embedded("baseline-cis-winxp.json")
    };

    /// <summary>
    /// A CIS recommendation "… is set to 'Disabled' or 'Not Installed'" for a service: the start type of a service that does not exist meets it. The
    /// catalogs of the Active Directory scanners have no field for this, so the title decides.
    /// </summary>
    internal static bool IsServiceNotInstalledAllowed(BaselineSetting setting) =>
        setting.Group == BaselineGroup.Registry && setting.Name.Equals("Start", StringComparison.OrdinalIgnoreCase)
        && setting.Key.StartsWith(@"system\currentcontrolset\services\", StringComparison.OrdinalIgnoreCase)
        && setting.Title.Contains("'Not Installed'", StringComparison.OrdinalIgnoreCase);

    /// <summary>A catalog embedded in this assembly (Resources/*.json, see the .csproj).</summary>
    private static LocalCatalog Embedded(string resourceName, System.Reflection.Assembly? assembly = null)
    {
        using var stream = (assembly ?? typeof(LocalCatalog).Assembly).GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"The embedded catalog '{resourceName}' is missing.");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return Parse(buffer.ToArray(), Path.GetFileNameWithoutExtension(resourceName));
    }

    /// <summary>Reads a catalog file (<c>--catalog</c>).</summary>
    /// <exception cref="InvalidDataException">The file is no valid catalog.</exception>
    public static LocalCatalog Load(string path)
    {
        try
        {
            return Parse(File.ReadAllBytes(path), Path.GetFileNameWithoutExtension(path));
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The catalog '{path}' is not valid JSON: {ex.Message}", ex);
        }
        catch (Exception ex) when (ex is KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new InvalidDataException($"The catalog '{path}' is incomplete: {ex.Message}", ex);
        }
    }

    /// <summary>Reads a catalog from its JSON text; <paramref name="fallbackId"/> is used when the file names no <c>catalogId</c>.</summary>
    public static LocalCatalog Parse(byte[] json, string fallbackId)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var id = root.TryGetProperty("catalogId", out var idElement) ? idElement.GetString() ?? fallbackId : fallbackId;
        using var stream = new MemoryStream(json);
        var benchmark = BaselineCatalog.Load(id, stream);
        var elements = root.GetProperty("settings").EnumerateArray().ToList();
        var settings = new List<LocalSetting>();
        for (var i = 0; i < benchmark.Settings.Count; i++)
        {
            var element = elements[i];
            var setting = benchmark.Settings[i];
            var collector = element.TryGetProperty("collector", out var collectorElement) ? collectorElement.GetString() ?? string.Empty : CollectorNames.DefaultFor(setting.Group);
            if (!CollectorNames.Supported.Contains(collector, StringComparer.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Setting '{setting.Id}' names the unsupported collector '{collector}' (supported: {string.Join(", ", CollectorNames.Supported)}).");
            }

            settings.Add(new LocalSetting(setting, collector.ToLowerInvariant(), ReadList(element, "windowsVersions"),
                !element.TryGetProperty("automated", out var automated) || automated.ValueKind != JsonValueKind.False,
                (element.TryGetProperty("absentMeets", out var absentMeets) && absentMeets.ValueKind == JsonValueKind.True) || IsServiceNotInstalledAllowed(setting),
                element.TryGetProperty("section", out var section) && section.ValueKind == JsonValueKind.String ? section.GetString() ?? string.Empty : string.Empty));
        }

        var duplicate = settings.GroupBy(s => s.Id, StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidDataException($"The setting id '{duplicate.Key}' appears more than once.");
        }

        var roles = ReadList(root, "roles").Select(ParseRole).ToList();
        var version = root.TryGetProperty("version", out var versionElement) && versionElement.ValueKind == JsonValueKind.Number ? versionElement.GetInt32() : 1;
        // "featureReleases" (Windows 10 or 11); the catalogs of Windows 11 name it "windows11Releases"
        var featureReleases = ReadList(root, "featureReleases").Concat(ReadList(root, "windows11Releases")).Select(r => r.ToUpperInvariant()).Distinct().ToList();
        var membership = root.TryGetProperty("membership", out var membershipElement) ? membershipElement.GetString()?.ToLowerInvariant() : null;
        if (membership is not null && membership != Joined && membership != Standalone)
        {
            throw new InvalidDataException($"Unknown membership '{membership}' in the catalog ({Joined} or {Standalone}).");
        }

        var application = root.TryGetProperty("application", out var applicationElement) && applicationElement.ValueKind == JsonValueKind.String
            ? applicationElement.GetString()?.ToLowerInvariant()
            : null;
        var minimumVersion = root.TryGetProperty("minimumVersion", out var minimumElement) && minimumElement.ValueKind == JsonValueKind.String
            ? minimumElement.GetString()?.Trim()
            : null;
        if (minimumVersion is not null && application is null)
        {
            throw new InvalidDataException("The catalog names a minimumVersion but no application.");
        }

        var maximumVersion = root.TryGetProperty("maximumVersion", out var maximumElement) && maximumElement.ValueKind == JsonValueKind.String
            ? maximumElement.GetString()?.Trim()
            : null;
        maximumVersion = string.IsNullOrEmpty(maximumVersion) ? null : maximumVersion;
        minimumVersion = string.IsNullOrEmpty(minimumVersion) ? null : minimumVersion;
        if (maximumVersion is not null && application is null)
        {
            throw new InvalidDataException("The catalog names a maximumVersion but no application.");
        }

        if (maximumVersion is not null && !ApplicationVersions.IsVersion(maximumVersion))
        {
            throw new InvalidDataException($"The maximumVersion '{maximumVersion}' of the catalog is no version.");
        }

        if (maximumVersion is not null && minimumVersion is not null && !ApplicationVersions.AtMost(minimumVersion, maximumVersion))
        {
            throw new InvalidDataException($"The maximumVersion '{maximumVersion}' of the catalog is lower than its minimumVersion '{minimumVersion}'.");
        }

        var archived = root.TryGetProperty("archived", out var archivedElement) && archivedElement.ValueKind == JsonValueKind.True;
        var management = root.TryGetProperty("management", out var managementElement) ? managementElement.GetString()?.ToLowerInvariant() : null;
        if (management is not null && management != Mdm)
        {
            throw new InvalidDataException($"Unknown management '{management}' in the catalog ({Mdm}).");
        }

        return new LocalCatalog(id, benchmark.Name, benchmark.Source, version, ReadList(root, "windowsVersions"), roles, settings,
            benchmark.Name.Contains("CIS", StringComparison.OrdinalIgnoreCase), featureReleases, membership, application,
            minimumVersion, archived, maximumVersion, IsForMdm: management == Mdm);
    }

    private static IReadOnlyList<string> ReadList(JsonElement element, string name) =>
        element.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Select(e => (e.GetString() ?? string.Empty).ToLowerInvariant()).Where(s => s.Length > 0).ToList()
            : Array.Empty<string>();

    private static MachineRole ParseRole(string role) => role switch
    {
        "workstation" => MachineRole.Workstation,
        "member-server" => MachineRole.MemberServer,
        "domain-controller" => MachineRole.DomainController,
        _ => throw new InvalidDataException($"Unknown role '{role}' in the catalog (workstation, member-server or domain-controller).")
    };
}
