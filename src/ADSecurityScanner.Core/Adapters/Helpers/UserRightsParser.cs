using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Converts the <c>[Privilege Rights]</c> and <c>[Group Membership]</c> sections of a security template into policy values so
/// that the effective-policy resolution (links, enforcement, blocking) applies to them like to registry values.
/// </summary>
internal static class UserRightsParser
{
    public static IReadOnlyList<PolicyValue> FromPrivilegeRights(IEnumerable<KeyValuePair<string, string>> rights) =>
        Convert(PolicyValue.UserRightsKey, rights);

    public static IReadOnlyList<PolicyValue> FromGroupMembership(IEnumerable<KeyValuePair<string, string>> groups) =>
        Convert(PolicyValue.GroupMembershipKey, groups, normalizeName: name => name.TrimStart('*'));

    /// <summary>
    /// Splits a template list such as <c>*S-1-5-32-544,Guest,*S-1-5-21-1-2-3-512</c> into account entries without the SID marker.
    /// </summary>
    public static IReadOnlyList<string> SplitAccounts(string? text) =>
        (text ?? string.Empty).Split('|', ',')
            .Select(a => a.Trim().Trim('"').TrimStart('*'))
            .Where(a => a.Length > 0)
            .ToList();

    private static IReadOnlyList<PolicyValue> Convert(string key, IEnumerable<KeyValuePair<string, string>> entries, Func<string, string>? normalizeName = null)
    {
        var values = new List<PolicyValue>();
        foreach (var (name, raw) in entries)
        {
            var accounts = SplitAccounts(raw);
            var normalized = (normalizeName?.Invoke(name) ?? name).Trim().ToLowerInvariant();
            values.Add(new PolicyValue
            {
                Hive = PolicyHive.Machine,
                Key = key,
                Name = normalized,
                Text = string.Join('|', accounts)
            });
        }

        return values;
    }
}
