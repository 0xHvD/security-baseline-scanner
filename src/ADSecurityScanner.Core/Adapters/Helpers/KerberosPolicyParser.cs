using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the <c>[Kerberos Policy]</c> section of a GptTmpl.inf. The values are returned as policy values under
/// <see cref="PolicyValue.KerberosKey"/> so that they take part in the normal GPO precedence handling.
/// </summary>
internal static class KerberosPolicyParser
{
    public static IReadOnlyList<PolicyValue> FromTemplateText(IEnumerable<string> lines)
    {
        var values = new List<PolicyValue>();
        var inSection = false;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inSection = line.Equals("[Kerberos Policy]", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (!inSection || line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 2 && long.TryParse(parts[1], out var number))
            {
                values.Add(new PolicyValue { Key = PolicyValue.KerberosKey, Name = parts[0].ToLowerInvariant(), Number = number });
            }
        }

        return values;
    }
}
