using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// Reads the text file that <c>secedit /export /cfg</c> writes. The sections that matter are <c>[System Access]</c> (account policy and security
/// options, <c>MinimumPasswordLength = 14</c>, <c>NewAdministratorName = "Administrator"</c>) and <c>[Privilege Rights]</c> (user rights,
/// <c>SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544</c>). <c>[Registry Values]</c> holds the security options that live in the registry
/// (<c>MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,1</c>). <c>[Event Audit]</c> holds the nine audit categories of the
/// legacy audit policy (<c>AuditLogonEvents = 3</c>: 1 success, 2 failure), the only audit policy of Windows XP. Section and value names are English on
/// every Windows language.
/// </summary>
public static class SecEditParser
{
    /// <summary>
    /// <paramref name="resolveName"/> turns an account that secedit wrote as a name into its SID (<c>null</c>: unknown, the name is kept).
    /// A right without any account is not written to the file at all; the caller reads a missing right as "no accounts".
    /// </summary>
    public static SecurityPolicyData Parse(string text, Func<string, string?>? resolveName = null)
    {
        var systemAccess = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var rights = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var registryValues = new List<KeyValuePair<string, string>>();
        var eventAudit = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var section = string.Empty;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim().TrimStart('﻿');
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim();
                continue;
            }

            var equals = line.IndexOf('=');
            if (equals <= 0)
            {
                continue;
            }

            var name = line[..equals].Trim();
            var value = line[(equals + 1)..].Trim();
            if (section.Equals("System Access", StringComparison.OrdinalIgnoreCase))
            {
                systemAccess[name] = value.Length >= 2 && value.StartsWith('"') && value.EndsWith('"') ? value[1..^1] : value;
            }
            else if (section.Equals("Event Audit", StringComparison.OrdinalIgnoreCase))
            {
                if (int.TryParse(value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var flags))
                {
                    eventAudit[name] = flags;
                }
            }
            else if (section.Equals("Registry Values", StringComparison.OrdinalIgnoreCase))
            {
                registryValues.Add(new KeyValuePair<string, string>(name, value));
            }
            else if (section.Equals("Privilege Rights", StringComparison.OrdinalIgnoreCase))
            {
                rights[name] = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(a => NormalizeAccount(a, resolveName)).Where(a => a.Length > 0).ToList();
            }
        }

        return new SecurityPolicyData(systemAccess, rights, SecurityTemplateValueParser.Convert(registryValues), eventAudit);
    }

    private static string NormalizeAccount(string account, Func<string, string?>? resolveName)
    {
        var trimmed = account.Trim().Trim('"');
        if (trimmed.StartsWith('*'))
        {
            return trimmed[1..];
        }

        if (trimmed.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        return resolveName?.Invoke(trimmed) ?? trimmed;
    }
}
