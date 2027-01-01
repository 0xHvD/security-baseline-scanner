using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Collectors;

public enum RegistryReadState
{
    Found,
    NotFound,
    /// <summary>The value could not be read (access denied, timeout); nothing can be said about it.</summary>
    Failed
}

/// <summary>One registry value as read from the computer.</summary>
public sealed record RegistryRead(RegistryReadState State, long? Number = null, string? Text = null, string? Kind = null, string? Error = null)
{
    public static RegistryRead NotFound { get; } = new(RegistryReadState.NotFound);

    public static RegistryRead Failed(string error) => new(RegistryReadState.Failed, Error: error);

    public static RegistryRead Dword(long value) => new(RegistryReadState.Found, Number: value, Kind: "REG_DWORD");

    public static RegistryRead String(string value) => new(RegistryReadState.Found, Text: value, Kind: "REG_SZ");

    /// <summary>The value for the comparison: a number or the text (multi strings joined by '|'), like a policy value of the directory scanner.</summary>
    public PolicyValue ToPolicyValue(string key, string name) => new() { Key = key, Name = name, Number = Number, Text = Text };

    /// <summary>The value as text for the report.</summary>
    public string Display => Number?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? Text ?? string.Empty;
}

/// <summary>A value of the registry of one loaded user profile.</summary>
public sealed record UserRegistryRead(string Sid, RegistryRead Read);

/// <summary>
/// The local security policy as <c>secedit /export</c> writes it: the account policy and security options (<c>[System Access]</c>) and the
/// user rights (<c>[Privilege Rights]</c>, accounts as SIDs without the leading '*'), the security options that live in the registry (<c>[Registry Values]</c>)
/// and the legacy audit policy (<c>[Event Audit]</c>: category to flags, 1 success, 2 failure; the audit policy of Windows XP).
/// </summary>
public sealed record SecurityPolicyData(
    IReadOnlyDictionary<string, string> SystemAccess,
    IReadOnlyDictionary<string, IReadOnlyList<string>> PrivilegeRights,
    IReadOnlyList<PolicyValue>? RegistryValues = null,
    IReadOnlyDictionary<string, int>? EventAudit = null);

/// <summary>A collected piece of data or the reason why it is missing; <see cref="Warning"/> says that the data is there, but not complete or not exact.</summary>
public sealed record Probed<T>(T? Value, string? Error, string? Warning = null) where T : class
{
    public static Probed<T> Ok(T value, string? warning = null) => new(value, null, warning);

    public static Probed<T> Fail(string error) => new(null, error);
}

/// <summary>
/// Everything the scanner reads from a computer. The Windows implementation reads the real computer, the simulated one a seed file; the
/// engine only sees a <see cref="MachineSnapshot"/>. Every method only reads.
/// </summary>
public interface IMachineProbe
{
    OsInfo GetOsInfo();

    /// <summary>Whether the process runs elevated (administrator).</summary>
    bool IsElevated();

    /// <summary>A value of HKEY_LOCAL_MACHINE; <paramref name="key"/> without hive, backslash separated.</summary>
    RegistryRead ReadRegistry(string key, string name);

    /// <summary>A value of the registry of every loaded user profile (HKEY_USERS), or an empty list when none is loaded.</summary>
    IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name);

    /// <summary>Whether a service of this name is installed (<c>HKLM\SYSTEM\CurrentControlSet\Services\&lt;name&gt;</c>).</summary>
    bool ServiceExists(string name);

    /// <summary>
    /// The names of the active antivirus products other than Microsoft Defender Antivirus that are registered with the Windows Security Center.
    /// Empty when there is none and on Windows Server, which has no Security Center.
    /// </summary>
    IReadOnlyList<string> ActiveAntivirusProducts() => Array.Empty<string>();

    /// <summary>Whether the computer is managed by MDM, for example Intune.</summary>
    MdmInfo ReadMdm() => MdmInfo.None;

    /// <summary>Whether Microsoft Defender Antivirus says that it is switched on; <c>null</c> when it does not answer.</summary>
    bool? DefenderEnabled() => null;

    /// <summary>
    /// The preferences Microsoft Defender Antivirus says it uses (<see cref="MdmDefender.Preferences"/>) as numbers by name, and the modes of the attack
    /// surface reduction rules by GUID; <c>null</c> when it does not answer.
    /// </summary>
    IReadOnlyDictionary<string, long>? DefenderPreferences() => null;

    /// <summary>
    /// The security policy in force (account policy, security options, user rights): the domain and the local policy merged
    /// (<c>secedit /export /mergedpolicy</c>). A <see cref="Probed{T}.Warning"/> says that only the local policy could be read.
    /// </summary>
    Probed<SecurityPolicyData> ReadSecurityPolicy();

    /// <summary>The local security policy alone, without the domain policy; one source of the attribution of a setting.</summary>
    Probed<SecurityPolicyData> ReadLocalSecurityPolicy() => Probed<SecurityPolicyData>.Fail("The probe does not read the local security policy separately.");

    /// <summary>
    /// The sources of policy values: the applied Group Policy objects, the local Group Policy and the management by MDM, for the computer and
    /// for each of the given user profiles (SIDs). Read only.
    /// </summary>
    Probed<PolicyLayerData> ReadPolicyLayers(IReadOnlyCollection<string> userSids) => Probed<PolicyLayerData>.Fail("The probe does not read the policy sources.");

    /// <summary>The Advanced Audit Policy of the given subcategories: GUID (lower case, no braces) to flags (1 success, 2 failure).</summary>
    Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids);

    /// <summary>
    /// The preferences of Mozilla Firefox (about:config): the default preference files and the autoconfig file in the installation folder and the
    /// prefs.js and user.js of the Firefox profiles (<see cref="FirefoxPreferenceReader"/>). Read only.
    /// </summary>
    Probed<FirefoxPreferences> ReadFirefoxPreferences() => Probed<FirefoxPreferences>.Fail("The probe does not read the preferences of Firefox.");
}

/// <summary>What the collectors read, ready for the engine; the engine does not touch the computer again.</summary>
public sealed class MachineSnapshot
{
    private readonly Dictionary<string, RegistryRead> _registry = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RegistryRead> _effective = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, MdmDefenderValue> _mdmDefender = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IReadOnlyList<UserRegistryRead>> _user = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IReadOnlyList<UserRegistryRead>> _userPolicy = new(StringComparer.OrdinalIgnoreCase);

    public required OsInfo Os { get; init; }

    public bool Elevated { get; init; }

    public Probed<SecurityPolicyData>? SecurityPolicy { get; private set; }

    /// <summary>The local security policy alone (without the domain policy), read only to tell where a value comes from.</summary>
    public Probed<SecurityPolicyData>? LocalSecurityPolicy { get; private set; }

    /// <summary>The sources of the policy values (Group Policy, local policy, MDM) for the attribution of each setting.</summary>
    public PolicySources Policy { get; private set; } = PolicySources.NotRead("The policy sources were not collected.");

    public Probed<IReadOnlyDictionary<string, int>>? AuditPolicy { get; private set; }

    /// <summary>The preferences of Firefox; <c>null</c> when no setting needs them.</summary>
    public Probed<FirefoxPreferences>? FirefoxPreferences { get; private set; }

    /// <summary>What switched Microsoft Defender Antivirus off; <c>null</c> when nothing did or no setting is a policy of Defender.</summary>
    public DefenderOff? DefenderOff { get; private set; }

    /// <summary>The detected server roles (keys of <see cref="RoleCondition.RoleServices"/>).</summary>
    public ISet<string> InstalledRoles { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Problems while collecting (data that could not be read); they end up in <c>metadata.collectionWarnings</c>.</summary>
    public List<string> Warnings { get; } = new();

    /// <summary>How many values each collector read, for <c>--diagnostics</c>: collector to (read, not found, failed).</summary>
    public Dictionary<string, (int Read, int NotFound, int Failed)> Statistics { get; } = new();

    public static string KeyOf(string key, string name) => PolicyValue.NormalizeKey(key) + "|" + name.ToLowerInvariant();

    /// <summary>The value at the policy path of a setting; <c>null</c> when it was not collected.</summary>
    public RegistryRead? Registry(string key, string name) => _registry.GetValueOrDefault(KeyOf(key, name));

    /// <summary>The effective value read from another place than the policy key (see <see cref="EffectiveFallback"/>).</summary>
    public RegistryRead? Effective(string key, string name) => _effective.GetValueOrDefault(KeyOf(key, name));

    /// <summary>Where the value of a Defender setting comes from on a computer managed by MDM (<see cref="MdmDefender"/>); <c>null</c> for any other setting.</summary>
    public MdmDefenderValue? MdmDefenderSetting(string key, string name) => _mdmDefender.GetValueOrDefault(KeyOf(key, name));

    public IReadOnlyList<UserRegistryRead>? UserRegistry(string key, string name) => _user.GetValueOrDefault(KeyOf(key, name));

    /// <summary>
    /// The same policy below HKEY_CURRENT_USER of the loaded profiles, read for a computer policy that does not exist when the application applies user
    /// policies as well (<see cref="UserPolicyFallback"/>); <c>null</c> when it was not read.
    /// </summary>
    public IReadOnlyList<UserRegistryRead>? UserPolicy(string key, string name) => _userPolicy.GetValueOrDefault(KeyOf(key, name));

    /// <summary>
    /// Collects what the selected settings need and nothing else: registry values, user values, the security policy when a setting needs it,
    /// the audit policy when a setting needs it, and the installed server roles. A failure of one collector never stops the others.
    /// </summary>
    public static MachineSnapshot Collect(IMachineProbe probe, OsInfo os, IEnumerable<LocalSetting> settings, Action<string>? progress = null)
    {
        var list = settings.ToList();
        var snapshot = new MachineSnapshot { Os = os, Elevated = probe.IsElevated() };

        progress?.Invoke("Server roles");
        foreach (var (role, service) in RoleCondition.RoleServices)
        {
            if (Safe(snapshot, "service", () => probe.ServiceExists(service), false))
            {
                snapshot.InstalledRoles.Add(role);
            }
        }

        if (list.Any(s => DefenderApplication.IsPolicy(s.Base.Key)))
        {
            snapshot.DefenderOff = Safe(snapshot, "Microsoft Defender", () => DefenderApplication.OffBy(probe), null);
        }

        var mdmDefender = list.Any(s => DefenderApplication.IsPolicy(s.Base.Key)) && Safe(snapshot, "MDM", () => probe.ReadMdm().Enrolled, false);
        var defenderPreferences = mdmDefender ? Safe(snapshot, "Microsoft Defender", probe.DefenderPreferences, null) : null;

        progress?.Invoke("Registry");
        foreach (var setting in list.Where(s => s.Collector == CollectorNames.Registry))
        {
            var hive = setting.Base.Hive;
            if (hive.Equals("User", StringComparison.OrdinalIgnoreCase))
            {
                var userKey = KeyOf(setting.Base.Key, setting.Base.Name);
                if (!snapshot._user.ContainsKey(userKey))
                {
                    snapshot._user[userKey] = Safe(snapshot, "user registry", () => probe.ReadUserRegistry(setting.Base.Key, setting.Base.Name), Array.Empty<UserRegistryRead>());
                    snapshot.Count("user registry", snapshot._user[userKey].Select(r => r.Read.State));
                }

                continue;
            }

            var id = KeyOf(setting.Base.Key, setting.Base.Name);
            if (snapshot._registry.ContainsKey(id))
            {
                continue;
            }

            var read = SafeRead(snapshot, () =>
            {
                if (mdmDefender && MdmDefender.Read(probe.ReadRegistry, defenderPreferences, setting.Base.Key, setting.Base.Name) is { } value)
                {
                    snapshot._mdmDefender[id] = value;
                    return value.Read;
                }

                return probe.ReadRegistry(setting.Base.Key, setting.Base.Name);
            });
            snapshot._registry[id] = read;
            snapshot.Count("registry", new[] { read.State });
            if (read.State == RegistryReadState.NotFound && EffectiveFallback.For(setting.Base.Key) is { } fallbackKey)
            {
                var effective = SafeRead(snapshot, () => probe.ReadRegistry(fallbackKey, setting.Base.Name));
                snapshot._effective[id] = effective;
                snapshot.Count("registry (effective)", new[] { effective.State });
            }

            if (read.State == RegistryReadState.NotFound && UserPolicyFallback.Applies(setting.Base.Key))
            {
                var users = Safe(snapshot, "user registry", () => probe.ReadUserRegistry(setting.Base.Key, setting.Base.Name), Array.Empty<UserRegistryRead>());
                snapshot._userPolicy[id] = users;
                snapshot.Count("user registry (user policy)", users.Select(r => r.Read.State));
            }
        }

        var needsSecurityPolicy = list.Any(s => s.Collector == CollectorNames.SecEdit);
        if (needsSecurityPolicy)
        {
            progress?.Invoke("Security policy (secedit)");
            snapshot.SecurityPolicy = Safe(snapshot, "secedit", probe.ReadSecurityPolicy, Probed<SecurityPolicyData>.Fail("The security policy could not be read."));
            if (snapshot.SecurityPolicy.Error is { } error)
            {
                snapshot.Warnings.Add($"Security policy not readable: {error}");
                snapshot.Statistics["secedit"] = (0, 0, 1);
            }
            else
            {
                var data = snapshot.SecurityPolicy.Value!;
                snapshot.Statistics["secedit"] = (data.SystemAccess.Count + data.PrivilegeRights.Count, 0, 0);
                if (snapshot.SecurityPolicy.Warning is { } warning)
                {
                    snapshot.Warnings.Add(warning);
                }
            }
        }

        // the local policy alone tells a setting of the local security policy from one that a domain policy sets; the security options in the registry
        // (outside the policy keys) are part of it as well
        if (needsSecurityPolicy || list.Any(s => s.Collector == CollectorNames.Registry && !PolicyKeys.IsPolicyKey(s.Base.Key)))
        {
            snapshot.LocalSecurityPolicy = Safe(snapshot, "secedit (local)", probe.ReadLocalSecurityPolicy, Probed<SecurityPolicyData>.Fail("The local security policy could not be read."));
            if (snapshot.LocalSecurityPolicy.Error is { } localError && snapshot.SecurityPolicy?.Error is null)
            {
                snapshot.Warnings.Add($"The local security policy could not be read separately, so it is not shown where security settings come from: {localError}");
            }
        }

        var guids = list.Where(s => s.Collector == CollectorNames.AuditPol && s.AuditGuid.Length > 0).Select(s => s.AuditGuid).Distinct().ToList();
        if (guids.Count > 0)
        {
            progress?.Invoke("Audit policy");
            snapshot.AuditPolicy = Safe(snapshot, "audit policy", () => probe.ReadAuditPolicy(guids), Probed<IReadOnlyDictionary<string, int>>.Fail("The audit policy could not be read."));
            if (snapshot.AuditPolicy.Error is { } error)
            {
                snapshot.Warnings.Add($"Audit policy not readable: {error}");
                snapshot.Statistics["auditpol"] = (0, 0, 1);
            }
            else
            {
                snapshot.Statistics["auditpol"] = (snapshot.AuditPolicy.Value!.Count, 0, 0);
            }
        }

        var preferences = list.Where(s => s.Collector == CollectorNames.FirefoxPrefs).Select(s => s.Base.Name).Distinct(StringComparer.Ordinal).ToList();
        if (preferences.Count > 0)
        {
            progress?.Invoke("Firefox preferences");
            snapshot.FirefoxPreferences = Safe(snapshot, "Firefox preferences", probe.ReadFirefoxPreferences,
                Probed<FirefoxPreferences>.Fail("The preferences of Firefox could not be read."));
            if (snapshot.FirefoxPreferences.Error is { } error)
            {
                snapshot.Warnings.Add($"Firefox preferences not readable: {error}");
                snapshot.Statistics[CollectorNames.FirefoxPrefs] = (0, 0, preferences.Count);
            }
            else
            {
                var data = snapshot.FirefoxPreferences.Value!;
                snapshot.Warnings.AddRange(data.Warnings.Where(w => !snapshot.Warnings.Contains(w)));
                foreach (var profile in data.Profiles.Where(p => p.Error is not null))
                {
                    snapshot.Warnings.Add($"The Firefox profile {profile.Label} could not be read: {profile.Error}");
                }

                // a preference counts as read when any file sets it (the installation or a profile)
                var set = preferences.Count(name => data.Resolve(name, null) is not null || data.Profiles.Any(p => data.Resolve(name, p) is not null));
                snapshot.Statistics[CollectorNames.FirefoxPrefs] = (set, preferences.Count - set, data.Profiles.Count(p => p.Error is not null));
            }
        }

        snapshot.CollectPolicySources(probe);

        if (!snapshot.Elevated)
        {
            snapshot.Warnings.Add("The scanner does not run elevated (as administrator): the security policy, the audit policy and some registry values cannot be read.");
        }

        return snapshot;
    }

    /// <summary>Reads where the values come from: the applied Group Policy objects, the local Group Policy, MDM. A failure leaves the attribution "unknown"; the assessment is not affected.</summary>
    private void CollectPolicySources(IMachineProbe probe)
    {
        var sids = _user.Values.SelectMany(reads => reads.Select(r => r.Sid)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var layers = Safe(this, "policy sources", () => probe.ReadPolicyLayers(sids), Probed<PolicyLayerData>.Fail("The policy sources could not be read."));
        var scope = SecurityPolicy?.Value is null
            ? SecurityPolicyScope.Unavailable
            : SecurityPolicy.Warning is null ? SecurityPolicyScope.Merged : SecurityPolicyScope.LocalOnly;
        Policy = PolicySources.Compose(layers, LocalSecurityPolicy, scope);
        if (layers.Error is { } error)
        {
            Warnings.Add($"The policy sources could not be read, so it is not shown how the settings are implemented: {error}");
            Statistics["policy sources"] = (0, 0, 1);
            return;
        }

        var data = layers.Value!;
        Statistics["policy sources"] = (data.Machine.Layers.Count + data.Users.Values.Sum(u => u.Layers.Count), 0, 0);
        Warnings.AddRange(data.Warnings.Where(w => !Warnings.Contains(w)));
    }

    private void Count(string collector, IEnumerable<RegistryReadState> states)
    {
        var (read, notFound, failed) = Statistics.GetValueOrDefault(collector);
        foreach (var state in states)
        {
            switch (state)
            {
                case RegistryReadState.Found: read++; break;
                case RegistryReadState.NotFound: notFound++; break;
                default: failed++; break;
            }
        }

        Statistics[collector] = (read, notFound, failed);
    }

    private static RegistryRead SafeRead(MachineSnapshot snapshot, Func<RegistryRead> read) =>
        Safe(snapshot, "registry", read, RegistryRead.Failed("The registry could not be read."));

    // a collector that throws must not stop the run: the values of that collector become "not assessable"
    private static T Safe<T>(MachineSnapshot snapshot, string collector, Func<T> read, T fallback)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            var message = $"The {collector} collector failed: {ex.Message}";
            if (!snapshot.Warnings.Contains(message))
            {
                snapshot.Warnings.Add(message);
            }

            return fallback;
        }
    }
}

/// <summary>
/// Microsoft Edge applies a policy below HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Edge when the same policy is not set below
/// HKEY_LOCAL_MACHINE (a computer policy wins over a user policy). The CIS Microsoft Edge Benchmark checks the computer policy only, and so does the
/// scanner: when a computer policy does not exist, it reads the user policy of the loaded profiles and names it in the note of the result; the
/// rating stays the one of the computer policy. Microsoft Edge Update (<c>…\EdgeUpdate</c>) reads computer policies only.
/// </summary>
public static class UserPolicyFallback
{
    private static readonly string[] Keys = { @"software\policies\microsoft\edge" };

    /// <summary>Whether a user policy at the same path can stand in for a missing computer policy below <paramref name="policyKey"/>.</summary>
    public static bool Applies(string policyKey)
    {
        var key = PolicyValue.NormalizeKey(policyKey);
        return Keys.Any(k => key == k || key.StartsWith(k + "\\", StringComparison.Ordinal));
    }
}

/// <summary>
/// For some policies the value that is in force is stored elsewhere than at the policy path: the Windows Firewall writes its state
/// to <c>SharedAccess\Parameters\FirewallPolicy</c> whether a Group Policy, the local policy or <c>netsh</c> set it. When no policy value exists,
/// the scanner reads that place instead and says so in the result (<c>source.note</c>).
/// </summary>
public static class EffectiveFallback
{
    private const string PolicyPrefix = @"software\policies\microsoft\windowsfirewall";
    private const string EffectivePrefix = @"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy";

    /// <summary>The registry key that holds the value in force, or <c>null</c> when the policy key has no such place.</summary>
    public static string? For(string policyKey)
    {
        var key = PolicyValue.NormalizeKey(policyKey);
        if (!key.StartsWith(PolicyPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        // the policy calls the profile "PrivateProfile", the firewall itself "StandardProfile"
        var rest = key[PolicyPrefix.Length..];
        if (rest.StartsWith(@"\privateprofile", StringComparison.Ordinal))
        {
            rest = @"\standardprofile" + rest[@"\privateprofile".Length..];
        }

        return EffectivePrefix + rest;
    }
}
