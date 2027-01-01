using System.Globalization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Converts the <c>[System Access]</c> section of a security template (password policy, lockout policy, guest and administrator
/// account settings) into policy values under <see cref="PolicyValue.SystemAccessKey"/>.
/// </summary>
internal static class SystemAccessParser
{
    public static IReadOnlyList<PolicyValue> FromSystemAccess(IEnumerable<KeyValuePair<string, string>> items)
    {
        var values = new List<PolicyValue>();
        foreach (var (name, raw) in items)
        {
            var text = raw.Trim().Trim('"');
            values.Add(long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number)
                ? new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.Trim().ToLowerInvariant(), Number = number }
                : new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.Trim().ToLowerInvariant(), Text = text });
        }

        return values;
    }
}
