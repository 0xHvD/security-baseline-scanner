using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Selection;

/// <summary>Which kind of built-in baseline a run takes when no baseline is named (<c>--benchmark cis|microsoft|bsi</c>).</summary>
public enum BenchmarkChoice
{
    Cis,
    Microsoft,
    Bsi
}

/// <summary>
/// What the user asked for. A run checks <b>one</b> baseline: <see cref="CatalogId"/> names it (the dialog or <c>--benchmark &lt;id&gt;</c>); without it the
/// baseline that fits the computer is taken (<see cref="Benchmark"/> says whether CIS or Microsoft when both fit).
/// </summary>
public sealed record SelectionRequest(BenchmarkChoice Benchmark, int Level, IReadOnlyList<LocalCatalog> CustomCatalogs, string? CatalogId = null);

/// <summary>A catalog with the settings that apply to this computer. <see cref="FitsComputer"/> is <c>false</c> when the baseline was chosen although it is written for another system or role.</summary>
public sealed record SelectedCatalog(LocalCatalog Catalog, IReadOnlyList<LocalSetting> Settings, int ExcludedByLevel, int ExcludedByRole, int ExcludedByVersion, bool FitsComputer = true);

/// <summary>The catalog of a run (at most one), and the reasons why a wanted one is missing or does not fit.</summary>
public sealed record BaselineSelection(IReadOnlyList<SelectedCatalog> Catalogs, IReadOnlyList<string> Messages);

/// <summary>One baseline that the dialog offers: whether it is written for this computer and whether it is the one that is taken without a choice.</summary>
public sealed record BaselineOption(LocalCatalog Catalog, bool Fits, bool IsDefault);

/// <summary>
/// Chooses the baseline and the settings for the operating system, the role and the CIS level. Settings that do not apply are counted, not
/// listed, so the findings file says how many were left out and why.
/// </summary>
public static class BaselineSelector
{
    /// <summary>
    /// The baseline that is taken without a choice: a custom catalog that fits (the user gave it on purpose), else the built-in one of the wanted kind that
    /// fits. When several fit, the one written for the domain membership of the computer wins (CIS Enterprise or domain benchmark on a domain member, CIS
    /// Stand-alone benchmark on a computer without a domain); a stand-alone benchmark is still taken on a domain member when it is the only one.
    /// </summary>
    public static LocalCatalog? PickDefault(OsInfo os, IEnumerable<LocalCatalog> builtin, IReadOnlyList<LocalCatalog> custom, BenchmarkChoice benchmark) =>
        custom.FirstOrDefault(c => Fits(c, os))
        ?? builtin.Where(c => Fits(c, os) && IsKind(c, benchmark))
            .OrderBy(c => c.FitsMembership(os.DomainJoined) switch { true => 0, null => 1, false => 2 })
            .FirstOrDefault();

    /// <summary>All baselines that can be chosen, the built-in ones first, with the default marked; the dialog lists them.</summary>
    public static IReadOnlyList<BaselineOption> Options(OsInfo os, IEnumerable<LocalCatalog> builtin, IReadOnlyList<LocalCatalog> custom, BenchmarkChoice benchmark)
    {
        var all = builtin.Concat(custom).ToList();
        var pick = PickDefault(os, builtin, custom, benchmark);
        return all.Select(c => new BaselineOption(c, Fits(c, os), pick is not null && ReferenceEquals(c, pick))).ToList();
    }

    /// <summary>Whether a catalog is of the kind of <paramref name="benchmark"/>: CIS, BSI, or Microsoft (every other one).</summary>
    public static bool IsKind(LocalCatalog catalog, BenchmarkChoice benchmark) => benchmark switch
    {
        BenchmarkChoice.Cis => catalog.IsCis,
        BenchmarkChoice.Bsi => catalog.IsBsi,
        _ => !catalog.IsCis && !catalog.IsBsi
    };

    /// <summary>
    /// Whether a profile belongs to level 1: none, the CIS profile "L1", or the BSI profiles of normal protection need ("ND, NE", "ND", "NE"; ND and NE
    /// only say with or without domain, which the condition of the setting decides). Everything else (CIS L2, BL, NG; BSI HD) needs level 2.
    /// </summary>
    public static bool IsLevelOne(string profile) =>
        profile.Length == 0
        || profile.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .All(p => p.Equals("L1", StringComparison.OrdinalIgnoreCase) || p.Equals("ND", StringComparison.OrdinalIgnoreCase) || p.Equals("NE", StringComparison.OrdinalIgnoreCase));

    private static bool Fits(LocalCatalog catalog, OsInfo os) =>
        catalog.Fits(os.Release, os.Role, os.FeatureRelease)
        || (os.Release is not null && catalog.WindowsVersions.Count == 0 && catalog.Roles.Count == 0 && catalog.FeatureReleases.Count == 0);

    public static BaselineSelection Select(OsInfo os, IEnumerable<LocalCatalog> builtin, SelectionRequest request)
    {
        var messages = new List<string>();
        var release = os.Release;
        if (release is null)
        {
            messages.Add($"This computer is not a supported Windows version (build {os.BuildText}, product type {os.ProductType}). Supported: {string.Join(", ", OsReleases.All.Select(OsReleases.Title))}.");
        }

        var builtinList = builtin.ToList();
        var all = builtinList.Concat(request.CustomCatalogs).ToList();

        // a baseline that was named is taken, also when it is written for another system: the choice is the user's, the findings file and a warning say so
        if (request.CatalogId is { } id)
        {
            var named = all.FirstOrDefault(c => c.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (named is null)
            {
                messages.Add($"There is no baseline '{id}'. Available: {string.Join(", ", all.Select(c => c.Id))}.");
                return new BaselineSelection(Array.Empty<SelectedCatalog>(), messages);
            }

            var fits = Fits(named, os);
            if (!fits)
            {
                messages.Add($"The baseline '{named.Id}' is written for {Describe(named)}, but this computer is {(release is null ? "not a supported Windows version" : SystemName(os))} ({RoleName(os.Role)}). It was chosen anyway; its results may be misleading.");
            }

            return new BaselineSelection(new[] { Filter(named, release, os.Role, request.Level, fits) }, messages);
        }

        var pick = PickDefault(os, builtinList, request.CustomCatalogs, request.Benchmark);
        if (pick is null && release is not null)
        {
            messages.Add(NoCatalogMessage(request.Benchmark, os, all));
        }

        foreach (var custom in request.CustomCatalogs)
        {
            if (!ReferenceEquals(custom, pick) && !Fits(custom, os))
            {
                messages.Add($"The catalog '{custom.Id}' is written for {Describe(custom)} and is not used on {(release is null ? "this computer" : SystemName(os))} ({RoleName(os.Role)}).");
            }
        }

        if (pick is not null && request.CustomCatalogs.Count(c => Fits(c, os)) > 1)
        {
            messages.Add($"Several custom catalogs fit this computer; '{pick.Id}' is used. Name one with --benchmark <id>.");
        }

        return new BaselineSelection(pick is null ? Array.Empty<SelectedCatalog>() : new[] { Filter(pick, release, os.Role, request.Level, true) }, messages);
    }

    private static string NoCatalogMessage(BenchmarkChoice benchmark, OsInfo os, IEnumerable<LocalCatalog> catalogs)
    {
        var release = os.Release!;
        var kind = benchmark switch { BenchmarkChoice.Cis => "CIS", BenchmarkChoice.Bsi => "BSI", _ => "Microsoft" };
        // a baseline for another feature update of Windows 10 or 11: it can be named, but it is not taken without a choice
        var otherUpdate = catalogs.Where(c => IsKind(c, benchmark) && c.FeatureReleases.Count > 0 && c.Fits(release, os.Role, c.FeatureReleases[0])).ToList();
        if (otherUpdate.Count > 0)
        {
            return $"The included {kind} baseline for {OsReleases.Title(release)} is written for {string.Join(", ", otherUpdate.SelectMany(c => c.FeatureReleases).Distinct())}; this computer runs {SystemName(os)}. "
                + $"Name it with --benchmark {otherUpdate[0].Id} to check it anyway.";
        }

        return $"No {kind} catalog for {OsReleases.Title(release)} is included yet. A catalog file in the same layout can be added with --catalog (see docs/GPO-BASELINE.md).";
    }

    /// <summary>The system with its Windows 10 or 11 feature update when it is known, for example "Windows 11 24H2".</summary>
    private static string SystemName(OsInfo os) =>
        os.Release is null ? "not a supported Windows version" : os.FeatureRelease is { } update ? $"{OsReleases.Title(os.Release)} {update}" : OsReleases.Title(os.Release);

    private static string Describe(LocalCatalog catalog)
    {
        var versions = catalog.WindowsVersions.Count == 0 ? "all supported systems" : string.Join(", ", catalog.WindowsVersions.Select(OsReleases.Title));
        if (catalog.FeatureReleases.Count > 0)
        {
            versions += " " + string.Join(", ", catalog.FeatureReleases);
        }

        return catalog.Roles.Count == 0 ? versions : $"{versions} ({string.Join(", ", catalog.Roles.Select(RoleName))})";
    }

    public static string RoleName(MachineRole role) => role switch
    {
        MachineRole.Workstation => "workstation",
        MachineRole.MemberServer => "member server",
        _ => "domain controller"
    };

    /// <summary>
    /// The settings of an application catalog (Microsoft Office) for the CIS level. It is checked in addition to the baseline of the operating system
    /// and fits every supported system, so only the level and the version of a setting decide.
    /// </summary>
    public static SelectedCatalog ForApplication(LocalCatalog catalog, OsInfo os, int level) => Filter(catalog, os.Release, os.Role, level, true);

    private static SelectedCatalog Filter(LocalCatalog catalog, string? release, MachineRole role, int level, bool fits)
    {
        var settings = new List<LocalSetting>();
        int byLevel = 0, byRole = 0, byVersion = 0;
        foreach (var setting in catalog.Settings)
        {
            if (setting.WindowsVersions.Count > 0 && (release is null || !setting.WindowsVersions.Contains(release, StringComparer.OrdinalIgnoreCase)))
            {
                byVersion++;
                continue;
            }

            // CIS profiles: level 1 is "L1"; level 2 adds "L2" and the add-on profiles (BL = BitLocker, NG = Next Generation Windows Security).
            // BSI profiles: level 1 is the normal protection need ("ND, NE", "ND", "NE"), level 2 adds the high one ("HD").
            if (level < 2 && !IsLevelOne(setting.Base.Profile))
            {
                byLevel++;
                continue;
            }

            var appliesTo = setting.Base.AppliesTo;
            if ((appliesTo.Equals("DC", StringComparison.OrdinalIgnoreCase) && role != MachineRole.DomainController)
                || (appliesTo.Equals("MS", StringComparison.OrdinalIgnoreCase) && role == MachineRole.DomainController))
            {
                byRole++;
                continue;
            }

            settings.Add(setting);
        }

        return new SelectedCatalog(catalog, settings, byLevel, byRole, byVersion, fits);
    }
}

/// <summary>
/// The server role variants of CIS recommendations (<c>condition</c>), for example "IIS Role installed" or "WINS Role Feature and CA Role
/// Service NOT installed". The local scanner knows the installed roles, so it can decide; the Active Directory scanner cannot.
/// </summary>
public static class RoleCondition
{
    /// <summary>The roles the scanner detects, with the service whose presence shows the role.</summary>
    public static IReadOnlyDictionary<string, string> RoleServices { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["iis"] = "w3svc",
        ["hyper-v"] = "vmms",
        ["adfs"] = "adfssrv",
        ["wins"] = "wins",
        ["ca"] = "certsvc"
    };

    /// <summary>The condition of a setting that applies only to a computer joined to a domain (Microsoft Security Baseline).</summary>
    public const string DomainJoined = "Domain-joined";

    /// <summary>The condition of a setting that applies only to a computer that is not joined to a domain (Microsoft Security Baseline, DeltaForNonDomainJoined).</summary>
    public const string NotDomainJoined = "Not domain-joined";

    /// <summary>
    /// <c>true</c> when the condition holds, <c>false</c> when it does not, <c>null</c> when the text cannot be understood.
    /// <paramref name="installed"/> are the detected roles (keys of <see cref="RoleServices"/>); <paramref name="domainJoined"/> decides the conditions
    /// <see cref="DomainJoined"/> and <see cref="NotDomainJoined"/> (<c>null</c>: unknown, so they cannot be decided).
    /// </summary>
    public static bool? Evaluate(string condition, ISet<string> installed, bool? domainJoined = null)
    {
        var text = condition.Trim();
        if (text.Equals(DomainJoined, StringComparison.OrdinalIgnoreCase))
        {
            return domainJoined;
        }

        if (text.Equals(NotDomainJoined, StringComparison.OrdinalIgnoreCase))
        {
            return domainJoined is { } joined ? !joined : null;
        }

        var negated = text.EndsWith("NOT installed", StringComparison.OrdinalIgnoreCase);
        if (!negated && !text.EndsWith("installed", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var subject = text[..^(negated ? "NOT installed".Length : "installed".Length)];
        var roles = new List<string>();
        foreach (var part in subject.Split(" and ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var role = Normalize(part);
            if (role is null)
            {
                return null;
            }

            roles.Add(role);
        }

        if (roles.Count == 0)
        {
            return null;
        }

        // "A and B installed" needs both, "A and B NOT installed" needs both to be absent
        return negated ? roles.All(r => !installed.Contains(r)) : roles.All(installed.Contains);
    }

    private static string? Normalize(string part)
    {
        var p = part.ToLowerInvariant();
        if (p.StartsWith("iis")) return "iis";
        if (p.StartsWith("hyper-v")) return "hyper-v";
        if (p.StartsWith("adfs")) return "adfs";
        if (p.StartsWith("wins")) return "wins";
        if (p.StartsWith("ca ") || p == "ca") return "ca";
        return null;
    }
}
