namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Parses GptTmpl.inf files from Group Policy SYSVOL locations.
/// Supports the [System Access], [Registry Values], [Event Audit], [Privilege Rights] and [Group Membership] sections.
/// </summary>
internal sealed class GptTmplParser
{
    private GptTmplParser(
        Dictionary<string, string> systemAccess,
        Dictionary<string, string> registryValues,
        Dictionary<string, string> eventAudit,
        Dictionary<string, string> privilegeRights,
        Dictionary<string, string> groupMembership,
        string detail)
    {
        SystemAccess = systemAccess;
        RegistryValues = registryValues;
        EventAudit = eventAudit;
        PrivilegeRights = privilegeRights;
        GroupMembership = groupMembership;
        Detail = detail;
    }

    /// <summary>
    /// System Access section containing password policy, LDAP settings, LM compatibility, etc.
    /// </summary>
    public IReadOnlyDictionary<string, string> SystemAccess { get; }

    /// <summary>
    /// Registry Values section containing registry-based policy settings.
    /// </summary>
    public IReadOnlyDictionary<string, string> RegistryValues { get; }

    /// <summary>
    /// Event Audit section containing audit policy settings.
    /// </summary>
    public IReadOnlyDictionary<string, string> EventAudit { get; }

    /// <summary>
    /// Privilege Rights section: user right (for example <c>SeInteractiveLogonRight</c>) to a comma separated list of accounts
    /// (<c>*S-1-5-32-544</c> for SIDs, plain names otherwise).
    /// </summary>
    public IReadOnlyDictionary<string, string> PrivilegeRights { get; }

    /// <summary>
    /// Group Membership section (restricted groups): <c>*S-1-5-32-544__Members</c> or <c>__Memberof</c> to a list of accounts.
    /// </summary>
    public IReadOnlyDictionary<string, string> GroupMembership { get; }

    /// <summary>
    /// Parsing details or error messages.
    /// </summary>
    public string Detail { get; }

    /// <summary>
    /// Parses a GptTmpl.inf file from the specified path.
    /// </summary>
    public static GptTmplParser Parse(string path)
    {
        var systemAccess = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var registryValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var eventAudit = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var privilegeRights = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var groupMembership = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? currentSection = null;

        foreach (var rawLine in File.ReadLines(path))
        {
            var line = rawLine.Trim();

            // Skip empty lines and comments
            if (string.IsNullOrEmpty(line) || line.StartsWith(";", StringComparison.Ordinal))
            {
                continue;
            }

            // Section header
            if (line.StartsWith("[", StringComparison.Ordinal) && line.EndsWith("]", StringComparison.Ordinal))
            {
                currentSection = line[1..^1];
                continue;
            }

            // Key-value pair
            var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length != 2 || string.IsNullOrWhiteSpace(currentSection))
            {
                continue;
            }

            // Distribute to appropriate dictionary based on section
            if (currentSection.Equals("System Access", StringComparison.OrdinalIgnoreCase))
            {
                systemAccess[parts[0]] = parts[1];
            }
            else if (currentSection.Equals("Registry Values", StringComparison.OrdinalIgnoreCase))
            {
                registryValues[parts[0]] = parts[1];
            }
            else if (currentSection.Equals("Event Audit", StringComparison.OrdinalIgnoreCase))
            {
                eventAudit[parts[0]] = parts[1];
            }
            else if (currentSection.Equals("Privilege Rights", StringComparison.OrdinalIgnoreCase))
            {
                privilegeRights[parts[0]] = parts[1];
            }
            else if (currentSection.Equals("Group Membership", StringComparison.OrdinalIgnoreCase))
            {
                groupMembership[parts[0]] = parts[1];
            }
        }

        return new GptTmplParser(systemAccess, registryValues, eventAudit, privilegeRights, groupMembership, $"Security template parsed from {path}");
    }
}
