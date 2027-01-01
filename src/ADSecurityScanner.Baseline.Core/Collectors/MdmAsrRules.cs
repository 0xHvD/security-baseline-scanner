using System.Globalization;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// The attack surface reduction rules that MDM (Intune) sets. They are one text value with the mode of every rule
/// (<c>&lt;guid&gt;=&lt;mode&gt;|&lt;guid&gt;=&lt;mode&gt;</c>), so a catalog names a rule by its GUID below <see cref="Key"/> and this class reads its mode.
/// The CIS benchmark reads the value of the winning provider of the policy manager; the copy below the policies of Defender can only be read by SYSTEM
/// when tamper protection is on. A value that is there but cannot be read or understood is <see cref="RegistryReadState.Failed"/> (not assessable).
/// </summary>
public static class MdmAsrRules
{
    public const string PolicyKey = @"software\policies\microsoft\windows defender\policy manager";
    public const string PolicyName = "ASRRules";
    public const string Key = PolicyKey + @"\asrrules";
    public const string CurrentKey = @"software\microsoft\policymanager\current\device\defender";
    public const string RulesName = "AttackSurfaceReductionRules";
    public const string WinningProviderName = RulesName + "_WinningProvider";

    public static string ProviderKey(string provider) => $@"software\microsoft\policymanager\providers\{provider}\default\device\defender";

    public static bool IsRule(string key) => key.Equals(Key, StringComparison.OrdinalIgnoreCase);

    public static RegistryRead Read(Func<string, string, RegistryRead> readRegistry, string guid)
    {
        var provider = readRegistry(CurrentKey, WinningProviderName);
        var rules = provider is { State: RegistryReadState.Found, Text: { Length: > 0 } id } ? readRegistry(ProviderKey(id), RulesName) : provider;
        if (rules.State != RegistryReadState.Found || rules == provider)
        {
            var copy = readRegistry(PolicyKey, PolicyName);
            // nothing found, but one of the places could not be read: nothing can be said about the rule
            rules = copy.State == RegistryReadState.NotFound && rules.State == RegistryReadState.Failed ? rules : copy;
        }

        return rules.State == RegistryReadState.Found ? ModeOf(rules.Text, guid) : rules;
    }

    /// <summary>The number of one entry of a list <c>&lt;id&gt;=&lt;number&gt;|&lt;id&gt;=&lt;number&gt;</c>.</summary>
    public static RegistryRead ModeOf(string? text, string guid)
    {
        foreach (var part in (text ?? string.Empty).Split(new[] { '|', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var pair = part.Split('=', 2, StringSplitOptions.TrimEntries);
            if (pair[0].Trim('{', '}').Equals(guid, StringComparison.OrdinalIgnoreCase))
            {
                return pair.Length == 2 && int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out var mode)
                    ? RegistryRead.Dword(mode)
                    : RegistryRead.Failed($"The value of {guid} cannot be read: '{part}'.");
            }
        }

        return RegistryRead.NotFound;
    }
}
