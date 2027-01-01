namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// SIDs that carry administrative power: when one of them sits in the sIDHistory of an account, the account holds that power in
/// addition to its own groups.
/// </summary>
internal static class PrivilegedSids
{
    private static readonly Dictionary<string, string> BuiltIn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-5-18"] = "SYSTEM",
        ["S-1-5-32-544"] = "Administrators",
        ["S-1-5-32-548"] = "Account Operators",
        ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-550"] = "Print Operators",
        ["S-1-5-32-551"] = "Backup Operators",
        ["S-1-5-32-552"] = "Replicator"
    };

    private static readonly Dictionary<int, string> DomainRids = new()
    {
        [500] = "Administrator",
        [502] = "krbtgt",
        [512] = "Domain Admins",
        [516] = "Domain Controllers",
        [518] = "Schema Admins",
        [519] = "Enterprise Admins",
        [520] = "Group Policy Creator Owners",
        [521] = "Read-only Domain Controllers",
        [526] = "Key Admins",
        [527] = "Enterprise Key Admins"
    };

    /// <summary>
    /// <c>true</c> for the SIDs above (built-in groups, and the well-known privileged RIDs of any domain); the readable name is returned.
    /// </summary>
    public static bool TryDescribe(string sid, out string name)
    {
        if (BuiltIn.TryGetValue(sid, out name!))
        {
            return true;
        }

        if (TryGetDomainRid(sid, out var rid) && DomainRids.TryGetValue(rid, out name!))
        {
            return true;
        }

        name = string.Empty;
        return false;
    }

    /// <summary>The relative id of a SID of a domain (S-1-5-21-...).</summary>
    private static bool TryGetDomainRid(string sid, out int rid)
    {
        rid = 0;
        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var index = sid.LastIndexOf('-');
        return index > 0 && int.TryParse(sid[(index + 1)..], out rid);
    }
}
