using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the registry based policy settings of one GPO folder in SYSVOL: the security template, the advanced audit policy and the
/// Registry.pol files. Plain file access, so it works (and is tested) on every platform.
/// </summary>
internal static class GpoFolderReader
{
    /// <summary>
    /// Reads the three policy files of a GPO; returns <c>false</c> when the GPO folder could not be read at all.
    /// </summary>
    public static bool TryReadValues(string gpoPath, List<PolicyValue> values)
    {
        var anyRead = false;
        try
        {
            var template = Path.Combine(gpoPath, "Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf");
            if (File.Exists(template))
            {
                var parsed = GptTmplParser.Parse(template);
                values.AddRange(SecurityTemplateValueParser.Convert(parsed.RegistryValues));
                values.AddRange(AuditPolicyParser.FromEventAudit(parsed.EventAudit));
                values.AddRange(UserRightsParser.FromPrivilegeRights(parsed.PrivilegeRights));
                values.AddRange(UserRightsParser.FromGroupMembership(parsed.GroupMembership));
                values.AddRange(KerberosPolicyParser.FromTemplateText(File.ReadLines(template)));
                values.AddRange(SystemAccessParser.FromSystemAccess(parsed.SystemAccess));
                anyRead = true;
            }

            var auditCsv = Path.Combine(gpoPath, "Machine", "Microsoft", "Windows NT", "Audit", "audit.csv");
            if (File.Exists(auditCsv))
            {
                values.AddRange(AuditPolicyParser.ParseAuditCsv(File.ReadAllText(auditCsv)));
                anyRead = true;
            }

            foreach (var (folder, hive) in new[] { ("Machine", PolicyHive.Machine), ("User", PolicyHive.User) })
            {
                var pol = Path.Combine(gpoPath, folder, "Registry.pol");
                if (!File.Exists(pol))
                {
                    continue;
                }

                var data = File.ReadAllBytes(pol);
                if (data.Length == 0)
                {
                    continue;   // an empty file sets nothing
                }

                var polValues = RegistryPolParser.Parse(data, hive);
                if (polValues is not null)
                {
                    values.AddRange(polValues);
                    anyRead = true;
                }
                else
                {
                    Console.Error.WriteLine($"[GpoFolderReader] '{pol}' is not a policy file; its settings are not known.");
                }
            }

            return anyRead || Directory.Exists(gpoPath);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[GpoFolderReader] '{gpoPath}' skipped: {ex.Message}");
            return false;
        }
    }
}
