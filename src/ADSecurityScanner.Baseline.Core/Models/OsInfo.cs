namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>The role of the computer, which decides which recommendations of a server benchmark apply (CIS: domain controller or member server).</summary>
public enum MachineRole
{
    /// <summary>Windows 10 or 11 (product type WinNT).</summary>
    Workstation,

    /// <summary>A server that is not a domain controller, domain member or standalone (product type ServerNT).</summary>
    MemberServer,

    /// <summary>A domain controller (product type LanmanNT).</summary>
    DomainController
}

/// <summary>Identifiers of the supported operating systems, as used in catalogs (<c>windowsVersions</c>) and in the findings file.</summary>
public static class OsReleases
{
    /// <summary>Windows XP (build 2600; XP Professional x64 is build 3790 with product type WinNT). End of support 2014-04-08.</summary>
    public const string WindowsXP = "winxp";

    /// <summary>Windows 7 (build 7600, SP1 7601). End of support 2020-01-14, Extended Security Updates until 2023-01-10.</summary>
    public const string Windows7 = "win7";

    /// <summary>
    /// Windows 8.1 (build 9600, product type WinNT; Windows Server 2012 R2 has the same build as ServerNT). End of support 2023-01-10.
    /// </summary>
    public const string Windows81 = "win81";

    public const string Windows10 = "win10";
    public const string Windows11 = "win11";
    public const string Server2019 = "server2019";

    /// <summary>Windows Server, version 20H2 (Semi-Annual Channel, build 19042, end of support 2022-08-09).</summary>
    public const string Server20H2 = "server20h2";
    public const string Server2022 = "server2022";
    public const string Server2025 = "server2025";

    public static IReadOnlyList<string> All { get; } = new[] { WindowsXP, Windows7, Windows81, Windows10, Windows11, Server2019, Server20H2, Server2022, Server2025 };

    /// <summary>
    /// The operating systems without support by Microsoft: the scanner itself does not run on them, their data come from the legacy collector
    /// (<c>--from-export</c>), and the findings file says that the system gets no security updates (<c>collection.limitations</c>, key <c>unsupportedOs</c>).
    /// </summary>
    public static bool IsOutOfSupport(string? release) => release is WindowsXP or Windows7 or Windows81;

    /// <summary>The end of support of an operating system that has none any more, or <c>null</c>.</summary>
    public static DateOnly? EndOfSupport(string? release) => release switch
    {
        WindowsXP => new DateOnly(2014, 4, 8),
        Windows7 => new DateOnly(2020, 1, 14),
        Windows81 => new DateOnly(2023, 1, 10),
        _ => null
    };

    /// <summary>
    /// The operating system of a build number and product type, or <c>null</c> when it is none of the supported ones. Build 26100 is both
    /// Windows 11 24H2 and Windows Server 2025, so the product type decides: <c>WinNT</c> is a client, <c>ServerNT</c> and <c>LanmanNT</c> a server.
    /// </summary>
    public static string? Identify(int build, string? productType)
    {
        var server = productType is not null && !productType.Equals("WinNT", StringComparison.OrdinalIgnoreCase);
        if (!server)
        {
            return build switch
            {
                >= 22000 => Windows11,
                >= 10240 => Windows10,
                9600 => Windows81,
                7600 or 7601 => Windows7,
                2600 or 3790 => WindowsXP,
                _ => null
            };
        }

        return build switch
        {
            17763 => Server2019,
            19042 => Server20H2,
            20348 => Server2022,
            26100 => Server2025,
            _ => null
        };
    }

    /// <summary>Display name of an operating system identifier.</summary>
    public static string Title(string? release) => release switch
    {
        WindowsXP => "Windows XP",
        Windows7 => "Windows 7",
        Windows81 => "Windows 8.1",
        Windows10 => "Windows 10",
        Windows11 => "Windows 11",
        Server2019 => "Windows Server 2019",
        Server20H2 => "Windows Server, version 20H2",
        Server2022 => "Windows Server 2022",
        Server2025 => "Windows Server 2025",
        _ => "unsupported Windows version"
    };

    /// <summary>The Windows 11 feature update of a build (21H2 to 26H2), or <c>null</c> for other builds.</summary>
    public static string? Windows11Release(int build) => build switch
    {
        22000 => "21H2",
        22621 => "22H2",
        22631 => "23H2",
        26100 => "24H2",
        26200 => "25H2",
        26300 => "26H2",
        _ => null
    };

    /// <summary>The Windows 10 feature update of a build (1507 to 22H2), or <c>null</c> for other builds.</summary>
    public static string? Windows10Release(int build) => build switch
    {
        10240 => "1507",
        10586 => "1511",
        14393 => "1607",
        15063 => "1703",
        16299 => "1709",
        17134 => "1803",
        17763 => "1809",
        18362 => "1903",
        18363 => "1909",
        19041 => "2004",
        19042 => "20H2",
        19043 => "21H1",
        19044 => "21H2",
        19045 => "22H2",
        _ => null
    };

    /// <summary>The feature update of a Windows 10 or Windows 11 build, or <c>null</c> for a server or an unknown build.</summary>
    public static string? FeatureRelease(string? release, int build) => release switch
    {
        Windows10 => Windows10Release(build),
        Windows11 => Windows11Release(build),
        _ => null
    };
}

/// <summary>What is known about the computer that is scanned.</summary>
public sealed record OsInfo
{
    public string Caption { get; init; } = string.Empty;

    public string Edition { get; init; } = string.Empty;

    public int Build { get; init; }

    /// <summary>Update build revision (the part after the dot of 20348.2527).</summary>
    public int? Ubr { get; init; }

    /// <summary><c>WinNT</c> (client), <c>ServerNT</c> (server) or <c>LanmanNT</c> (domain controller), from <c>ProductOptions\ProductType</c>.</summary>
    public string ProductType { get; init; } = "ServerNT";

    public string Hostname { get; init; } = string.Empty;

    /// <summary>DNS name of the domain the computer is joined to; empty for a workgroup.</summary>
    public string Domain { get; init; } = string.Empty;

    public bool DomainJoined { get; init; }

    public string Architecture { get; init; } = string.Empty;

    /// <summary>Role given with <c>--role</c>; <c>null</c> lets the product type decide.</summary>
    public MachineRole? RoleOverride { get; init; }

    /// <summary>The operating system identifier (<see cref="OsReleases"/>), or <c>null</c> when it is not supported.</summary>
    public string? Release => OsReleases.Identify(Build, ProductType);

    /// <summary>The Windows 11 feature update (21H2 to 26H2), or <c>null</c> for another system or an unknown build.</summary>
    public string? Windows11Release => Release == OsReleases.Windows11 ? OsReleases.Windows11Release(Build) : null;

    /// <summary>The feature update of Windows 10 or 11 (for example 20H2 or 25H2), or <c>null</c> for a server or an unknown build.</summary>
    public string? FeatureRelease => OsReleases.FeatureRelease(Release, Build);

    public MachineRole Role => RoleOverride ?? ProductType.ToLowerInvariant() switch
    {
        "winnt" => MachineRole.Workstation,
        "lanmannt" => MachineRole.DomainController,
        _ => MachineRole.MemberServer
    };

    /// <summary>Build as text, for example <c>20348.2527</c>.</summary>
    public string BuildText => Ubr is { } ubr ? $"{Build}.{ubr}" : Build.ToString();
}
