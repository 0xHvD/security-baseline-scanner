namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Registry hive a policy value is written to.
/// </summary>
public enum PolicyHive
{
    /// <summary>Computer configuration (HKLM).</summary>
    Machine,

    /// <summary>User configuration (HKCU).</summary>
    User
}

/// <summary>
/// One registry based policy value of a Group Policy Object, taken from the Security Options of GptTmpl.inf or from Registry.pol.
/// </summary>
public sealed record PolicyValue
{
    public PolicyHive Hive { get; init; } = PolicyHive.Machine;

    /// <summary>
    /// Pseudo registry key under which the Advanced Audit Policy (audit.csv) of a GPO is stored: the value name is the
    /// subcategory GUID (lower case, no braces) or the subcategory name without "Audit " and the number is 0 (none),
    /// 1 (success), 2 (failure) or 3 (success and failure).
    /// </summary>
    public const string AdvancedAuditKey = @"audit\advanced";

    /// <summary>
    /// Pseudo registry key for the legacy audit categories of the <c>[Event Audit]</c> section of GptTmpl.inf
    /// (value name = lower case setting name such as "auditdsaccess", number as for <see cref="AdvancedAuditKey"/>).
    /// </summary>
    public const string LegacyAuditKey = @"audit\legacy";

    /// <summary>
    /// Pseudo registry key for the user rights assignment of a security template (value name = lower case right such as
    /// "seinteractivelogonright", text = the accounts joined by '|': SIDs without the leading '*', names as written).
    /// </summary>
    public const string UserRightsKey = @"rights";

    /// <summary>
    /// Pseudo registry key for restricted groups (value name = lower case group SID or name followed by "__members" or
    /// "__memberof", text = the accounts joined by '|').
    /// </summary>
    public const string GroupMembershipKey = @"groupmembership";

    /// <summary>
    /// Pseudo registry key for the <c>[Kerberos Policy]</c> section of a security template (value name = lower case setting such as
    /// "maxticketage" in hours, "maxrenewage" in days, "maxserviceage" and "maxclockskew" in minutes, "ticketvalidateclient" 0/1).
    /// </summary>
    public const string KerberosKey = @"kerberos";

    /// <summary>
    /// Pseudo registry key for the <c>[System Access]</c> section of a security template (account policy and security options such as
    /// "minimumpasswordlength", "passwordcomplexity", "lockoutbadcount" or "lsaanonymousnamelookup"; numeric values as number, others as text).
    /// </summary>
    public const string SystemAccessKey = @"systemaccess";

    /// <summary>Registry key without hive, lower case, backslash separated (see <see cref="NormalizeKey"/>).</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>Value name, lower case.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>
    /// A "**del.&lt;name&gt;" entry of a Registry.pol: the policy removes the value that a GPO of lower precedence set. It carries
    /// no data and makes the setting "not configured" where it wins.
    /// </summary>
    public bool Deleted { get; init; }

    /// <summary>Numeric data of a DWORD (or QWORD) value.</summary>
    public long? Number { get; init; }

    /// <summary>String data of a REG_SZ / REG_MULTI_SZ value (multi strings joined by '|').</summary>
    public string? Text { get; init; }

    /// <summary>
    /// Normalises a registry path for lookups: lower case, backslashes, no leading/trailing separators.
    /// </summary>
    public static string NormalizeKey(string key) => key.Replace('/', '\\').Trim('\\').ToLowerInvariant();
}
