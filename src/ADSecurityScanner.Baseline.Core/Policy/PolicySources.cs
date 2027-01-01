using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Policy;

/// <summary>Which registry keys only a policy writes.</summary>
public static class PolicyKeys
{
    private const string PoliciesPrefix = @"software\policies\";
    private const string PolicyManagerPrefix = @"software\microsoft\policymanager\";

    /// <summary>Whether a registry key is one that only a policy writes (<c>Software\Policies</c>, the MDM policy store); other keys are also written by the system and by the security options.</summary>
    public static bool IsPolicyKey(string key)
    {
        var normalized = PolicyValue.NormalizeKey(key);
        return normalized.StartsWith(PoliciesPrefix, StringComparison.Ordinal) || normalized.StartsWith(PolicyManagerPrefix, StringComparison.Ordinal);
    }
}

/// <summary>How the security policy (account policy, security options, user rights) of the computer was read.</summary>
public enum SecurityPolicyScope
{
    /// <summary>Domain and local policy merged (<c>secedit /export /mergedpolicy</c>): the values in force.</summary>
    Merged,

    /// <summary>Only the local policy could be read; values that a domain policy sets may be missing.</summary>
    LocalOnly,

    Unavailable
}

/// <summary>
/// Everything the scanner knows about the sources of the values on the computer, ready for the attribution: the Group Policy objects and the
/// local Group Policy per scope, the local security policy as the last source of the computer, and the management by MDM.
/// </summary>
public sealed class PolicySources
{
    private PolicySources()
    {
    }

    /// <summary>Why the sources could not be read at all; <c>null</c> when they were read.</summary>
    public string? Unavailable { get; private init; }

    public PolicyLayerScope Machine { get; private init; } = PolicyLayerScope.Empty;

    public IReadOnlyDictionary<string, PolicyLayerScope> Users { get; private init; } = new Dictionary<string, PolicyLayerScope>();

    public MdmInfo Mdm { get; private init; } = MdmInfo.None;

    public bool DomainJoined { get; private init; }

    public SecurityPolicyScope SecurityPolicy { get; private init; } = SecurityPolicyScope.Unavailable;

    public IReadOnlyList<string> Warnings { get; private init; } = Array.Empty<string>();

    public static PolicySources NotRead(string reason) => new() { Unavailable = reason };

    /// <summary>Puts the data of the probe and the local security policy together; the local security policy becomes the last source of the computer.</summary>
    public static PolicySources Compose(Probed<PolicyLayerData> layers, Probed<SecurityPolicyData>? local, SecurityPolicyScope securityPolicy)
    {
        if (layers.Value is not { } data)
        {
            return NotRead(layers.Error ?? "The policy sources could not be read.");
        }

        var machine = data.Machine;
        if (local?.Value is { } policy)
        {
            machine = machine.Append(LocalSecurityLayer(policy, machine.Layers.Count + 1));
        }

        return new PolicySources
        {
            Machine = machine,
            Users = data.Users,
            Mdm = data.Mdm,
            DomainJoined = data.DomainJoined,
            SecurityPolicy = securityPolicy,
            Warnings = data.Warnings
        };
    }

    private static PolicyLayer LocalSecurityLayer(SecurityPolicyData policy, int precedence)
    {
        var values = new List<PolicyValue>();
        foreach (var (name, raw) in policy.SystemAccess)
        {
            var text = raw.Trim().Trim('"');
            values.Add(long.TryParse(text, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var number)
                ? new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.Trim().ToLowerInvariant(), Number = number }
                : new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.Trim().ToLowerInvariant(), Text = text });
        }

        foreach (var (right, accounts) in policy.PrivilegeRights)
        {
            values.Add(new PolicyValue { Key = PolicyValue.UserRightsKey, Name = right.Trim().ToLowerInvariant(), Text = string.Join('|', accounts) });
        }

        if (policy.RegistryValues is { } registry)
        {
            values.AddRange(registry);
        }

        return new PolicyLayer(PolicyLayerKind.LocalSecurityPolicy, "Local security policy", null, null, precedence, values);
    }
}
