using System.Globalization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Converts the audit policy of a GPO into policy values: the Advanced Audit Policy file
/// (<c>Machine\Microsoft\Windows NT\Audit\audit.csv</c>) and the legacy <c>[Event Audit]</c> section of GptTmpl.inf.
/// </summary>
internal static class AuditPolicyParser
{
    /// <summary>
    /// Parses audit.csv: <c>Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value</c>.
    /// Each row yields two values, one named after the GUID and one after the subcategory name, so that checks can look
    /// up whichever they know.
    /// </summary>
    public static IReadOnlyList<PolicyValue> ParseAuditCsv(string text)
    {
        var values = new List<PolicyValue>();
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim().TrimStart('﻿');
            if (line.Length == 0)
            {
                continue;
            }

            var columns = line.Split(',');
            if (columns.Length < 7 || !int.TryParse(columns[^1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var setting)
                                    || setting is < 0 or > 3)
            {
                continue; // header or malformed row
            }

            // per-user overrides ("User:S-1-5-...") are not the machine-wide setting
            if (!columns[1].Trim().Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var guid = columns[3].Trim().Trim('{', '}').ToLowerInvariant();
            var name = NormalizeSubcategory(columns[2]);
            if (guid.Length > 0)
            {
                values.Add(Create(guid, setting));
            }

            if (name.Length > 0)
            {
                values.Add(Create(name, setting));
            }
        }

        return values;
    }

    /// <summary>Converts the <c>[Event Audit]</c> entries such as <c>AuditDSAccess = 3</c>.</summary>
    public static IReadOnlyList<PolicyValue> FromEventAudit(IEnumerable<KeyValuePair<string, string>> eventAudit)
    {
        var values = new List<PolicyValue>();
        foreach (var (key, raw) in eventAudit)
        {
            if (int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var setting) && setting is >= 0 and <= 3)
            {
                values.Add(new PolicyValue
                {
                    Hive = PolicyHive.Machine,
                    Key = PolicyValue.LegacyAuditKey,
                    Name = key.Trim().ToLowerInvariant(),
                    Number = setting
                });
            }
        }

        return values;
    }

    /// <summary>"Audit Directory Service Changes" becomes "directory service changes".</summary>
    public static string NormalizeSubcategory(string subcategory)
    {
        var name = subcategory.Trim().Trim('"').ToLowerInvariant();
        return name.StartsWith("audit ", StringComparison.Ordinal) ? name[6..] : name;
    }

    private static PolicyValue Create(string name, int setting) => new()
    {
        Hive = PolicyHive.Machine,
        Key = PolicyValue.AdvancedAuditKey,
        Name = name,
        Number = setting
    };
}
