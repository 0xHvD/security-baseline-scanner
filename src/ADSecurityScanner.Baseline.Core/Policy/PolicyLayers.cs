using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Policy;

public enum PolicyLayerKind
{
    /// <summary>A Group Policy object of the domain, read from the policy cache of the computer.</summary>
    DomainGpo,

    /// <summary>The local Group Policy (<c>gpedit.msc</c>).</summary>
    LocalGpo,

    /// <summary>The local security policy (<c>secpol.msc</c>, <c>secedit</c>). It lists every setting, also those that nobody changed.</summary>
    LocalSecurityPolicy
}

/// <summary>
/// A source of policy values: a Group Policy object, the local Group Policy or the local security policy. <c>Kind</c> is <c>domain-gpo</c>,
/// <c>local-gpo</c> or <c>local-security-policy</c>; <c>Precedence</c> 1 is the highest among the sources of the computer.
/// </summary>
public sealed record LayerRef(string Kind, string Name, string? Id, string? Link, int Precedence);

/// <summary>
/// The settings that one source defines: a Group Policy object, the local Group Policy or the local security policy. The values are the ones
/// the directory scanners read from the GPO files in SYSVOL (<see cref="PolicyValue"/>), here read from the copies on the computer.
/// </summary>
public sealed class PolicyLayer
{
    private readonly Dictionary<string, PolicyValue> _values = new(StringComparer.Ordinal);

    public PolicyLayer(PolicyLayerKind kind, string name, string? id, string? link, int precedence, IEnumerable<PolicyValue> values)
    {
        Kind = kind;
        Name = name;
        Id = id;
        Link = link;
        Precedence = precedence;
        foreach (var value in values)
        {
            // the last entry of a file wins, as in the resolution of the directory scanners
            _values[IndexKey(value.Hive, value.Key, value.Name)] = value;
        }
    }

    public PolicyLayerKind Kind { get; }

    public string Name { get; }

    /// <summary>GUID of the Group Policy object with braces, or <c>null</c>.</summary>
    public string? Id { get; }

    /// <summary>Where the Group Policy object is linked (distinguished name of the domain or OU, or the site), when the computer knows it.</summary>
    public string? Link { get; }

    /// <summary>1 is the highest precedence.</summary>
    public int Precedence { get; }

    /// <summary>The local security policy lists settings at their Windows default as well, so a value in it does not prove that somebody set it.</summary>
    public bool ListsDefaults => Kind == PolicyLayerKind.LocalSecurityPolicy;

    public int Count => _values.Count;

    public static string IndexKey(PolicyHive hive, string key, string name) =>
        $"{(int)hive}|{PolicyValue.NormalizeKey(key)}|{name.ToLowerInvariant()}";

    public PolicyValue? Find(PolicyHive hive, string key, string name) => _values.GetValueOrDefault(IndexKey(hive, key, name));

    public LayerRef ToRef() => new(Kind switch
    {
        PolicyLayerKind.DomainGpo => "domain-gpo",
        PolicyLayerKind.LocalGpo => "local-gpo",
        _ => "local-security-policy"
    }, Name, Id, Link, Precedence);
}

/// <summary>
/// The sources of one scope (the computer or one user profile) from the highest precedence down, and whether all of them could be read. When a source
/// could not be read, "nobody claims this value" is no safe conclusion any more.
/// </summary>
public sealed record PolicyLayerScope(IReadOnlyList<PolicyLayer> Layers, bool Complete, string? Problem)
{
    public static PolicyLayerScope Empty { get; } = new(Array.Empty<PolicyLayer>(), true, null);

    public PolicyLayerScope Append(PolicyLayer layer) => this with { Layers = Layers.Append(layer).ToList() };
}

/// <summary>Whether the computer is managed by a mobile device management, and by which provider (the <c>ProviderID</c> of the enrollment).</summary>
public sealed record MdmInfo(bool Enrolled, string? ProviderId)
{
    public static MdmInfo None { get; } = new(false, null);
}

/// <summary>What a probe reads of the policy sources.</summary>
public sealed record PolicyLayerData(
    PolicyLayerScope Machine,
    IReadOnlyDictionary<string, PolicyLayerScope> Users,
    MdmInfo Mdm,
    bool DomainJoined,
    IReadOnlyList<string> Warnings);
