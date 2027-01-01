using System.Globalization;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Engine;

/// <summary>The result of one setting on the local computer.</summary>
public enum LocalStatus
{
    Compliant,
    /// <summary>Configured, but not as the baseline expects.</summary>
    Deviates,
    /// <summary>Nothing is configured and the Windows default does not meet the baseline (or is not known).</summary>
    NotConfigured,
    /// <summary>Nothing is configured, but the Windows default already meets the baseline.</summary>
    DefaultCompliant,
    /// <summary>The value could not be read, so nothing can be said.</summary>
    NotAssessable,
    /// <summary>The setting does not meet the baseline, but an exception (accepted risk) is in force.</summary>
    Accepted,
    /// <summary>The recommendation cannot be checked automatically (<c>automated: false</c> in the catalog).</summary>
    Manual,
    /// <summary>A server role variant whose condition is not met.</summary>
    NotApplicable
}

/// <summary>Where a value came from: the collector, the place and the type.</summary>
public sealed record LocalSource(string Collector, string Path, string Name, string? Type, string? Note);

/// <summary>
/// The result of one setting. <c>Implementation</c> says how the setting is implemented (Group Policy, local policy, MDM, local setting, default);
/// it is <c>null</c> for settings that are not assessed and does not affect the status or the score. <c>WithoutEffect</c>: the value is as expected, but the
/// component that applies it is switched off, so it deviates; the component has to be fixed, not the value.
/// </summary>
public sealed record LocalResult(LocalSetting Setting, LocalStatus Status, string Expected, string Actual, LocalSource? Source, string? Note, Implementation? Implementation = null,
    bool WithoutEffect = false);

/// <summary>The evaluated catalog: the results and what was left out.</summary>
public sealed record LocalBaselineReport(SelectedCatalog Selected, IReadOnlyList<LocalResult> Results, int Level)
{
    public LocalCatalog Catalog => Selected.Catalog;

    public LocalSummary Summary => LocalSummary.For(Results);
}

/// <summary>
/// Compares the collected state of the computer with the settings of a catalog. A pure function of the snapshot, so it runs without Windows.
/// Honesty rules, as in the Active Directory scanners: a value that could not be read is <see cref="LocalStatus.NotAssessable"/>, never
/// compliant; a missing value is <see cref="LocalStatus.NotConfigured"/> unless the Windows default meets the baseline.
/// </summary>
public static class LocalBaselineEngine
{
    private const string EnterpriseDomainControllers = "S-1-5-9";

    public static LocalBaselineReport Evaluate(SelectedCatalog selected, MachineSnapshot snapshot, int level, RiskExceptionList? exceptions = null, DateOnly? today = null)
    {
        var accepted = (exceptions ?? RiskExceptionList.Empty).ActiveSettings(today ?? DateOnly.FromDateTime(DateTime.Now));
        var results = selected.Settings.Select(setting => Accept(InEffect(EvaluateOne(setting, snapshot), snapshot), accepted)).ToList();
        return new LocalBaselineReport(selected, results, level);
    }

    /// <summary>A policy of Microsoft Defender Antivirus with the expected value deviates while Defender is switched off: nothing applies it.</summary>
    private static LocalResult InEffect(LocalResult result, MachineSnapshot snapshot) =>
        snapshot.DefenderOff is { } off && result.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant && DefenderApplication.IsPolicy(result.Setting.Base.Key)
            ? result with { Status = LocalStatus.Deviates, Note = Join(result.Note, DefenderApplication.OffNote(off)), WithoutEffect = true }
            : result;

    /// <summary>A setting with an active exception that does not meet the baseline is shown as an accepted risk.</summary>
    private static LocalResult Accept(LocalResult result, IReadOnlyDictionary<string, RiskException> accepted)
    {
        if (result.Status is not (LocalStatus.Deviates or LocalStatus.NotConfigured) || !accepted.TryGetValue(result.Setting.Id, out var exception))
        {
            return result;
        }

        var until = exception.Expires is { } end ? $", until {end:yyyy-MM-dd}" : string.Empty;
        var owner = string.IsNullOrWhiteSpace(exception.Owner) ? string.Empty : $", {exception.Owner}";
        return result with { Status = LocalStatus.Accepted, Note = $"Accepted risk: {exception.Reason}{owner}{until}" };
    }

    public static LocalResult EvaluateOne(LocalSetting setting, MachineSnapshot snapshot)
    {
        var expected = BaselineValueComparer.DescribeExpected(setting.Base);
        if (!setting.Automated)
        {
            return new LocalResult(setting, LocalStatus.Manual, expected, string.Empty, null, "This recommendation cannot be checked automatically; review it by hand.");
        }

        if (!string.IsNullOrWhiteSpace(setting.Base.Condition))
        {
            switch (RoleCondition.Evaluate(setting.Base.Condition, snapshot.InstalledRoles, snapshot.Os.DomainJoined))
            {
                case false:
                    return new LocalResult(setting, LocalStatus.NotApplicable, expected, string.Empty, null, $"Not applicable: the condition '{setting.Base.Condition}' is not met on this computer.");
                case null:
                    return new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, null, $"The condition '{setting.Base.Condition}' is not understood, so it cannot be decided whether the setting applies.");
            }
        }

        return setting.Collector switch
        {
            CollectorNames.SecEdit when setting.Base.Group == BaselineGroup.UserRight => EvaluateUserRight(setting, snapshot, expected),
            CollectorNames.SecEdit when setting.Base.Group == BaselineGroup.AuditPolicy => EvaluateEventAudit(setting, snapshot, expected),
            CollectorNames.SecEdit => EvaluateSystemAccess(setting, snapshot, expected),
            CollectorNames.AuditPol => EvaluateAudit(setting, snapshot, expected),
            CollectorNames.FirefoxPrefs => EvaluatePreference(setting, snapshot, expected),
            _ when setting.Base.Hive.Equals("User", StringComparison.OrdinalIgnoreCase) => EvaluateUserRegistry(setting, snapshot, expected),
            _ => EvaluateRegistry(setting, snapshot, expected)
        };
    }

    // ---------------------------------------------------------------- registry

    private static LocalResult EvaluateRegistry(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var path = @"HKLM\" + s.Key;
        var read = snapshot.Registry(s.Key, s.Name);
        if (read is null)
        {
            return NotCollected(setting, expected, "registry");
        }

        if (snapshot.MdmDefenderSetting(s.Key, s.Name) is { } found)
        {
            return EvaluateMdmDefender(setting, snapshot, expected, found);
        }

        string? note = null;
        if (read.State == RegistryReadState.NotFound && snapshot.Effective(s.Key, s.Name) is { } effective)
        {
            if (effective.State == RegistryReadState.Found)
            {
                read = effective;
                path = @"HKLM\" + EffectiveFallback.For(s.Key);
                note = "No policy sets the value; the value in force was read instead.";
            }
            else if (effective.State == RegistryReadState.Failed)
            {
                read = effective;
            }
        }

        var result = Attach(FromRead(setting, read, expected, CollectorNames.Registry, path, note), setting, snapshot, ObservedOf(read, s.Key, s.Name));
        return read.State == RegistryReadState.NotFound && UserPolicyNote(snapshot.UserPolicy(s.Key, s.Name)) is { } userNote
            ? result with { Note = result.Note is null ? userNote : $"{result.Note} {userNote}" }
            : result;
    }

    /// <summary>
    /// A Defender setting on a computer managed by MDM. The attribution looks for the policy at the place where the value was read. A value that no known
    /// place sets is not configured; when Defender itself says it uses the expected value, it counts like a Windows default that meets the baseline.
    /// </summary>
    private static LocalResult EvaluateMdmDefender(LocalSetting setting, MachineSnapshot snapshot, string expected, MdmDefenderValue found)
    {
        if (found.Conflict is { } other && Meets(found.Read) != Meets(other))
        {
            found = found with { Read = RegistryRead.Failed(found.Note!), Raw = RegistryRead.Failed(found.Note!) };
        }

        var result = FromRead(setting, found.Read, expected, CollectorNames.Registry, @"HKLM\" + found.Key, found.Note);
        if (result.Source is { } source)
        {
            result = result with { Source = source with { Name = found.Name } };
        }

        if (result.Status == LocalStatus.NotConfigured && found.InUse is { } inUse)
        {
            result = result with
            {
                Status = Meets(inUse) ? LocalStatus.DefaultCompliant : LocalStatus.NotConfigured,
                Actual = $"not configured, Defender uses {inUse.Display}",
                Note = "Neither MDM nor a Group Policy sets the value at a place the scanner knows; Defender was asked for the value it uses."
            };
        }

        var place = setting with { Base = setting.Base with { Key = found.Key, Name = found.Name } };
        return Attach(result, place, snapshot, ObservedOf(found.Raw, found.Key, found.Name));

        bool Meets(RegistryRead read) => BaselineValueComparer.Compare(setting.Base, read.ToPolicyValue(found.Key, found.Name));
    }

    /// <summary>
    /// The note on a computer policy that does not exist while a user policy at the same path does (<see cref="UserPolicyFallback"/>): the application
    /// applies the user policy to these users, the rating follows the computer policy. <c>null</c> when no loaded profile has the value.
    /// </summary>
    private static string? UserPolicyNote(IReadOnlyList<UserRegistryRead>? users)
    {
        var found = users?.Where(u => u.Read.State == RegistryReadState.Found).ToList();
        if (found is not { Count: > 0 })
        {
            return null;
        }

        var first = found[0];
        var where = found.Count == 1
            ? $"profile {first.Sid}: {first.Read.Display}"
            : $"{found.Count} of {users!.Count} loaded profiles, for example {first.Sid}: {first.Read.Display}";
        return $"A user policy sets the value ({where}); the application applies it to these users only. The benchmark checks the computer policy, "
               + "so the rating follows the computer policy.";
    }

    private static LocalResult EvaluateUserRegistry(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var reads = snapshot.UserRegistry(s.Key, s.Name);
        if (reads is null)
        {
            return NotCollected(setting, expected, "user registry");
        }

        if (reads.Count == 0)
        {
            return new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, new LocalSource(CollectorNames.Registry, @"HKU\<sid>\" + s.Key, s.Name, null, null),
                "No user profile is loaded, so the user setting cannot be read (profiles that are not loaded are not loaded by the scanner).",
                Implementation.Unknown("no-profile-loaded", "No user profile is loaded, so the source of the value cannot be determined."));
        }

        var results = reads.Select(r => (r.Sid, Result: Attach(FromRead(setting, r.Read, expected, CollectorNames.Registry, $@"HKU\{r.Sid}\{s.Key}", null), setting, snapshot, ObservedOf(r.Read, s.Key, s.Name), r.Sid))).ToList();
        var worst = results.OrderBy(r => Rank(r.Result.Status)).First();
        var detail = results.Count > 1
            ? $" ({results.Count(r => r.Result.Status == worst.Result.Status)} of {results.Count} loaded profiles, for example {worst.Sid})"
            : $" (profile {worst.Sid})";
        return worst.Result with { Actual = worst.Result.Actual + detail };
    }

    /// <summary>The worst result first: a deviation outranks a missing value, which outranks an unreadable one.</summary>
    private static int Rank(LocalStatus status) => status switch
    {
        LocalStatus.Deviates => 0,
        LocalStatus.NotConfigured => 1,
        LocalStatus.NotAssessable => 2,
        LocalStatus.Accepted => 3,
        LocalStatus.DefaultCompliant => 4,
        _ => 5
    };

    /// <summary>Adds the attribution to a result. The status stays as it is: how a value came to be does not decide whether it is good.</summary>
    private static LocalResult Attach(LocalResult result, LocalSetting setting, MachineSnapshot snapshot, Observed observed, string? userSid = null) =>
        result with { Implementation = ImplementationClassifier.Classify(setting, snapshot.Policy, observed, userSid, Normalize) };

    private static Observed ObservedOf(RegistryRead read, string key, string name) => read.State switch
    {
        RegistryReadState.Found => Observed.Present(read.ToPolicyValue(key, name)),
        RegistryReadState.NotFound => Observed.Missing,
        _ => Observed.Unreadable
    };

    private static LocalResult FromRead(LocalSetting setting, RegistryRead read, string expected, string collector, string path, string? note)
    {
        var s = setting.Base;
        var source = new LocalSource(collector, path, s.Name, read.Kind, note);
        switch (read.State)
        {
            case RegistryReadState.Failed:
                return new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, read.Error ?? "The value could not be read.");
            case RegistryReadState.NotFound:
                return Missing(setting, expected, source);
            default:
                if (s.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
                {
                    return new LocalResult(setting, LocalStatus.Deviates, expected, read.Display, source, note);
                }

                var compliant = BaselineValueComparer.Compare(s, read.ToPolicyValue(s.Key, s.Name));
                return new LocalResult(setting, compliant ? LocalStatus.Compliant : LocalStatus.Deviates, expected, read.Display, source, note);
        }
    }

    /// <summary>The value does not exist: "not configured" is the right answer, the Windows default decides whether it is enough.</summary>
    private static LocalResult Missing(LocalSetting setting, string expected, LocalSource source)
    {
        var s = setting.Base;
        if (s.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalResult(setting, LocalStatus.Compliant, expected, "not configured", source, null);
        }

        if (setting.AbsentMeets)
        {
            return new LocalResult(setting, LocalStatus.Compliant, expected, "not present", source,
                "The value does not exist (the service is not installed); this meets the baseline.");
        }

        if (BaselineDefaults.For(s) is { } windowsDefault)
        {
            var value = windowsDefault.Value.ValueKind == System.Text.Json.JsonValueKind.Number
                ? new PolicyValue { Number = windowsDefault.Value.GetInt64() }
                : new PolicyValue { Text = windowsDefault.Value.GetString() };
            if (BaselineValueComparer.Compare(s, value))
            {
                return new LocalResult(setting, LocalStatus.DefaultCompliant, expected, $"not configured, Windows default {windowsDefault.Value} meets the baseline", source, windowsDefault.Note);
            }
        }

        return new LocalResult(setting, LocalStatus.NotConfigured, expected, "not configured", source, null);
    }

    private static LocalResult NotCollected(LocalSetting setting, string expected, string collector) =>
        new(setting, LocalStatus.NotAssessable, expected, string.Empty, null, $"The {collector} collector did not read this value.");

    // ---------------------------------------------------------------- preferences of Firefox (about:config)

    /// <summary>
    /// A preference of Firefox. A value that the installation enforces (lockPref, or pref() of the autoconfig file) holds for every profile; otherwise each
    /// profile is judged by its own value, or the default value of the installation, and the worst profile decides, as for a user setting of the registry.
    /// Without a profile the value a new profile gets is judged. A preference that nothing sets has the built-in default of Firefox, which the scanner
    /// does not know: it is not configured.
    /// </summary>
    private static LocalResult EvaluatePreference(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var name = setting.Base.Name;
        if (snapshot.FirefoxPreferences is not { } probed)
        {
            return NotCollected(setting, expected, "Firefox preferences");
        }

        if (probed.Value is not { } prefs)
        {
            return new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, new LocalSource(CollectorNames.FirefoxPrefs, "about:config", name, null, null),
                probed.Error ?? "The preferences of Firefox were not read.", Implementation.Unknown("value-not-readable", "The value could not be read, so its source cannot be determined."));
        }

        if (prefs.IsEnforced(name) || prefs.Profiles.Count == 0)
        {
            var result = PreferenceResult(setting, prefs, prefs.Resolve(name, null), expected, null);
            return prefs.Profiles.Count == 0 && !prefs.IsEnforced(name)
                ? result with { Note = Join(result.Note, "No Firefox profile was found: the value a new profile gets is shown.") }
                : result;
        }

        var results = prefs.Profiles.Select(p => (Profile: p, Result: p.Error is { } error
            ? new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, new LocalSource(CollectorNames.FirefoxPrefs, p.File, name, null, null),
                $"The profile could not be read: {error}", Implementation.Unknown("value-not-readable", "The value could not be read, so its source cannot be determined."))
            : PreferenceResult(setting, prefs, prefs.Resolve(name, p), expected, p))).ToList();
        var worst = results.OrderBy(r => Rank(r.Result.Status)).First();
        var detail = results.Count > 1
            ? $" ({results.Count(r => r.Result.Status == worst.Result.Status)} of {results.Count} Firefox profiles, for example {worst.Profile.Label})"
            : $" (profile {worst.Profile.Label})";
        return worst.Result with { Actual = worst.Result.Actual + detail };
    }

    private static string? Join(string? first, string second) => string.IsNullOrEmpty(first) ? second : first + " " + second;

    private static LocalResult PreferenceResult(LocalSetting setting, FirefoxPreferences prefs, PrefEntry? entry, string expected, FirefoxProfile? profile)
    {
        var s = setting.Base;
        if (entry is null)
        {
            var place = profile?.File ?? (prefs.AutoconfigFile is { } cfg ? $@"{prefs.InstallDirectory}\{cfg}" : $@"{prefs.InstallDirectory}\defaults\pref");
            var missing = Missing(setting, expected, new LocalSource(CollectorNames.FirefoxPrefs, place, s.Name, null, null));
            return missing with
            {
                Actual = missing.Status == LocalStatus.NotConfigured ? "not configured (the built-in default of Firefox applies)" : missing.Actual,
                Implementation = new Implementation(ImplementationKind.Default, ImplementationConfidence.Confirmed, "not-set",
                    Note: "No preference file of the installation and no profile sets the value: the built-in default of Firefox applies.")
            };
        }

        var (note, implementation) = entry.Kind switch
        {
            PrefKind.Locked => ((string?)null, new Implementation(ImplementationKind.LocalPolicy, ImplementationConfidence.Confirmed, "firefox-locked",
                Note: $"Locked in {entry.File} (lockPref): no user can change it.")),
            PrefKind.Autoconfig => ("The autoconfig file sets the value at every start (pref); a user can change it until the next start.",
                new Implementation(ImplementationKind.LocalPolicy, ImplementationConfidence.Confirmed, "firefox-autoconfig", Note: $"Set at every start by {entry.File} (pref).")),
            PrefKind.Default => ("A default value of the installation; a user can change it in the profile.",
                new Implementation(ImplementationKind.LocalPolicy, ImplementationConfidence.Confirmed, "firefox-default", Note: $"Default value of the installation in {entry.File}.")),
            _ => ((string?)null, new Implementation(ImplementationKind.LocalSetting, ImplementationConfidence.Confirmed, "firefox-user-pref",
                Note: $"Set in the profile ({entry.File}): by the user, about:config or a script; nothing in the installation enforces it."))
        };
        var source = new LocalSource(CollectorNames.FirefoxPrefs, entry.File, s.Name, entry.Value.Type, note);
        var actual = entry.Value.Display;
        if (s.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalResult(setting, LocalStatus.Deviates, expected, actual, source, note, implementation);
        }

        var wanted = s.ExpectedNumber is not null || s.ExpectedList.Count > 0 && s.ExpectedList.All(e => long.TryParse(e, out _))
            ? PrefValue.Int
            : s.ExpectedText is "true" or "false" ? PrefValue.Bool : PrefValue.String;
        if (wanted != entry.Value.Type && !s.Operator.Equals("matches", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalResult(setting, LocalStatus.Deviates, expected, $"{actual} ({entry.Value.Type})", source,
                Join(note, $"The preference is set as {entry.Value.Type}, the baseline expects {wanted}: Firefox does not use a value of the wrong type."), implementation);
        }

        var value = new PolicyValue { Key = s.Key, Name = s.Name, Number = entry.Value.Number, Text = entry.Value.Type == PrefValue.Int ? null : entry.Value.Text };
        return new LocalResult(setting, BaselineValueComparer.Compare(s, value) ? LocalStatus.Compliant : LocalStatus.Deviates, expected, actual, source, note, implementation);
    }

    // ---------------------------------------------------------------- security policy (secedit)

    private static LocalResult EvaluateSystemAccess(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var source = new LocalSource(CollectorNames.SecEdit, "secedit [System Access]", s.Name, null, DomainNote(snapshot, s));
        if (snapshot.SecurityPolicy is not { Value: { } policy })
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, snapshot.SecurityPolicy?.Error ?? "The security policy was not read."), setting, snapshot, Observed.Unreadable);
        }

        if (!policy.SystemAccess.TryGetValue(s.Name, out var text))
        {
            return Attach(Missing(setting, expected, source), setting, snapshot, Observed.Missing);
        }

        var value = long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? new PolicyValue { Number = number } : new PolicyValue { Text = text };
        var observed = Observed.Present(value);
        if (s.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
        {
            return Attach(new LocalResult(setting, LocalStatus.Deviates, expected, text, source, source.Note), setting, snapshot, observed);
        }

        return Attach(new LocalResult(setting, BaselineValueComparer.Compare(s, value) ? LocalStatus.Compliant : LocalStatus.Deviates, expected, text, source, source.Note), setting, snapshot, observed);
    }

    /// <summary>On a domain member the domain policy sets the password and lockout policy of domain accounts; the local policy only covers local accounts.</summary>
    private static string? DomainNote(MachineSnapshot snapshot, BaselineSetting setting) =>
        setting.Group == BaselineGroup.AccountPolicy && snapshot.Os.DomainJoined && snapshot.Os.Role != MachineRole.DomainController
            ? "The computer is a domain member: this is the policy of the local accounts; the domain policy applies to domain accounts."
            : null;

    private static LocalResult EvaluateUserRight(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var source = new LocalSource(CollectorNames.SecEdit, "secedit [Privilege Rights]", s.Name, null, null);
        if (snapshot.SecurityPolicy is not { Value: { } policy })
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, snapshot.SecurityPolicy?.Error ?? "The security policy was not read."), setting, snapshot, Observed.Unreadable);
        }

        // secedit does not write a right that no account holds: a missing right means "no accounts"
        var listed = policy.PrivilegeRights.TryGetValue(s.Name, out var list);
        var accounts = listed ? list! : Array.Empty<string>();
        var observed = listed
            ? Observed.Present(new PolicyValue { Key = PolicyValue.UserRightsKey, Name = s.Name.ToLowerInvariant(), Text = string.Join('|', accounts) })
            : Observed.Missing;
        var actual = accounts.Select(Normalize).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var wanted = s.ExpectedList.Select(Normalize).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // domain controllers hold some rights through Enterprise Domain Controllers by design
        var tolerateEnterpriseControllers = snapshot.Os.Role == MachineRole.DomainController;
        // "accountsInclude" (CIS "to include"): further accounts are allowed, only the named ones must hold the right
        var include = s.Operator.Equals("accountsInclude", StringComparison.OrdinalIgnoreCase);
        var unexpected = include ? new List<string>() : actual.Where(a => !wanted.Contains(a) && !(tolerateEnterpriseControllers && a.Equals(EnterpriseDomainControllers, StringComparison.OrdinalIgnoreCase))).OrderBy(a => a, StringComparer.Ordinal).ToList();
        var missing = wanted.Where(a => !actual.Contains(a)).OrderBy(a => a, StringComparer.Ordinal).ToList();
        var text = actual.Count == 0 ? "no accounts" : string.Join(", ", actual.OrderBy(a => a, StringComparer.Ordinal).Select(Display));
        if (unexpected.Count == 0 && missing.Count == 0)
        {
            return Attach(new LocalResult(setting, LocalStatus.Compliant, expected, text, source, null), setting, snapshot, observed);
        }

        var detail = new List<string>();
        if (unexpected.Count > 0)
        {
            detail.Add("unexpected: " + string.Join(", ", unexpected.Select(Display)));
        }

        if (missing.Count > 0)
        {
            detail.Add("missing: " + string.Join(", ", missing.Select(Display)));
        }

        return Attach(new LocalResult(setting, LocalStatus.Deviates, expected, $"{text} ({string.Join("; ", detail)})", source, null), setting, snapshot, observed);
    }

    private static readonly Dictionary<string, string> KnownAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Administrators"] = "S-1-5-32-544", ["BUILTIN\\Administrators"] = "S-1-5-32-544", ["Users"] = "S-1-5-32-545",
        ["Guests"] = "S-1-5-32-546", ["Remote Desktop Users"] = "S-1-5-32-555", ["Backup Operators"] = "S-1-5-32-551",
        ["LOCAL SERVICE"] = "S-1-5-19", ["NT AUTHORITY\\LOCAL SERVICE"] = "S-1-5-19", ["NETWORK SERVICE"] = "S-1-5-20", ["NT AUTHORITY\\NETWORK SERVICE"] = "S-1-5-20",
        ["SERVICE"] = "S-1-5-6", ["Authenticated Users"] = "S-1-5-11", ["NT AUTHORITY\\Authenticated Users"] = "S-1-5-11",
        ["Local account"] = "S-1-5-113", ["Everyone"] = "S-1-1-0", ["NT VIRTUAL MACHINE\\Virtual Machines"] = "S-1-5-83-0",
        ["ENTERPRISE DOMAIN CONTROLLERS"] = EnterpriseDomainControllers
    };

    internal static string Normalize(string account)
    {
        var trimmed = account.Trim().TrimStart('*');
        return KnownAccounts.GetValueOrDefault(trimmed, trimmed);
    }

    /// <summary>Names of well-known SIDs for the report; the privileged ones the directory scanners already name come from <see cref="BaselineValueComparer.DescribeSid"/>.</summary>
    private static readonly Dictionary<string, string> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone", ["S-1-5-11"] = "Authenticated Users", ["S-1-5-32-545"] = "Users", ["S-1-5-32-546"] = "Guests",
        ["S-1-5-32-555"] = "Remote Desktop Users", ["S-1-5-19"] = "LOCAL SERVICE", ["S-1-5-20"] = "NETWORK SERVICE", ["S-1-5-6"] = "SERVICE",
        ["S-1-5-113"] = "Local account", ["S-1-5-9"] = "Enterprise Domain Controllers", ["S-1-5-83-0"] = "Virtual Machines"
    };

    private static string Display(string account) => WellKnown.GetValueOrDefault(account) ?? BaselineValueComparer.DescribeSid(account) ?? account;

    // ---------------------------------------------------------------- audit policy

    /// <summary>
    /// The legacy audit policy (<c>[Event Audit]</c> of <c>secedit /export</c>), the only one of Windows XP: nine categories, 1 success, 2 failure. secedit writes
    /// every category, 0 is "no auditing"; a missing category means the export did not contain it, so nothing can be said.
    /// </summary>
    private static LocalResult EvaluateEventAudit(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var source = new LocalSource(CollectorNames.SecEdit, "secedit [Event Audit]", s.Name, null, null);
        if (snapshot.SecurityPolicy is not { Value: { } policy })
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, snapshot.SecurityPolicy?.Error ?? "The security policy was not read."), setting, snapshot, Observed.Unreadable);
        }

        if (policy.EventAudit is null || !policy.EventAudit.TryGetValue(s.Name, out var flags))
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, "The security policy has no [Event Audit] entry for this category."), setting, snapshot, Observed.Unreadable);
        }

        var wanted = (int)(s.ExpectedNumber ?? 0);
        // "auditFlags": at least the named events; "eq" (CIS "No Auditing"): exactly this value
        var atLeast = s.Operator.Equals("auditFlags", StringComparison.OrdinalIgnoreCase);
        var compliant = atLeast ? (flags & wanted) == wanted : flags == wanted;
        expected = atLeast ? expected : BaselineValueComparer.DescribeAuditFlags(wanted);
        return Attach(new LocalResult(setting, compliant ? LocalStatus.Compliant : LocalStatus.Deviates, expected, BaselineValueComparer.DescribeAuditFlags(flags), source, null), setting, snapshot,
            Observed.Present(new PolicyValue { Key = "eventaudit", Name = s.Name.ToLowerInvariant(), Number = flags }));
    }

    private static LocalResult EvaluateAudit(LocalSetting setting, MachineSnapshot snapshot, string expected)
    {
        var s = setting.Base;
        var source = new LocalSource(CollectorNames.AuditPol, "Advanced Audit Policy", s.Name, null, null);
        var guid = setting.AuditGuid;
        if (guid.Length == 0)
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, "The catalog gives no GUID for this audit subcategory."), setting, snapshot, Observed.Unreadable);
        }

        if (snapshot.AuditPolicy is not { Value: { } policy })
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, snapshot.AuditPolicy?.Error ?? "The audit policy was not read."), setting, snapshot, Observed.Unreadable);
        }

        if (!policy.TryGetValue(guid, out var flags))
        {
            return Attach(new LocalResult(setting, LocalStatus.NotAssessable, expected, string.Empty, source, "The audit policy did not return this subcategory."), setting, snapshot, Observed.Unreadable);
        }

        var wanted = (int)(s.ExpectedNumber ?? 0);
        var actual = BaselineValueComparer.DescribeAuditFlags(flags);
        // the API answers every subcategory: "no auditing" is a value, so a missing setting is a deviation here, not "not configured"
        return Attach(new LocalResult(setting, (flags & wanted) == wanted ? LocalStatus.Compliant : LocalStatus.Deviates, expected, actual, source, null), setting, snapshot,
            Observed.Present(new PolicyValue { Key = PolicyValue.AdvancedAuditKey, Name = guid, Number = flags }));
    }
}

/// <summary>The counters and the score of an evaluated catalog.</summary>
public sealed record LocalSummary(
    int Total, int Compliant, int Deviates, int NotConfigured, int DefaultCompliant, int Accepted, int Manual, int NotAssessable, int NotApplicable,
    int Assessed, int CompliancePercent, int WeightedCompliancePercent, int Coverage, string Grade,
    IReadOnlyDictionary<string, int> DeviatesBySeverity, IReadOnlyList<AreaSummary> Areas, IReadOnlyDictionary<string, int> ByImplementation)
{
    /// <summary>Below this share of readable settings the file gets no grade (the same limit as the Active Directory scanners).</summary>
    public const int MinimumCoverageForGrade = ADSecurityScanner.Core.Scoring.PostureScoring.MinimumCoverageForGrade;

    public static LocalSummary For(IReadOnlyList<LocalResult> results)
    {
        int Count(LocalStatus status) => results.Count(r => r.Status == status);

        // Assessed: settings with a definite answer. Accepted risks, manual and not applicable settings are left out of the score, as in the posture index.
        var assessedResults = results.Where(r => r.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant or LocalStatus.Deviates or LocalStatus.NotConfigured).ToList();
        var good = assessedResults.Count(r => r.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant);
        var weightedAll = assessedResults.Sum(Weight);
        var weightedGood = assessedResults.Where(r => r.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant).Sum(Weight);
        var notAssessable = Count(LocalStatus.NotAssessable);
        var decided = assessedResults.Count + Count(LocalStatus.Accepted);
        var coverage = decided + notAssessable == 0 ? 0 : (int)Math.Round(decided * 100.0 / (decided + notAssessable), MidpointRounding.AwayFromZero);
        var percent = assessedResults.Count == 0 ? 0 : (int)Math.Round(good * 100.0 / assessedResults.Count, MidpointRounding.AwayFromZero);
        var weighted = weightedAll == 0 ? 0 : (int)Math.Round(weightedGood * 100.0 / weightedAll, MidpointRounding.AwayFromZero);
        var grade = assessedResults.Count == 0 || coverage < MinimumCoverageForGrade ? "N/A" : ADSecurityScanner.Core.Scoring.PostureScoring.Grade(weighted);
        var bySeverity = new[] { "High", "Medium", "Low" }.ToDictionary(sev => sev.ToLowerInvariant(),
            sev => results.Count(r => r.Status == LocalStatus.Deviates && r.Setting.Base.Severity.Equals(sev, StringComparison.OrdinalIgnoreCase)));
        var areas = results.GroupBy(r => r.Setting.Base.Area).OrderBy(g => g.Key, StringComparer.Ordinal).Select(AreaSummary.For).ToList();
        return new LocalSummary(results.Count, Count(LocalStatus.Compliant), Count(LocalStatus.Deviates), Count(LocalStatus.NotConfigured), Count(LocalStatus.DefaultCompliant),
            Count(LocalStatus.Accepted), Count(LocalStatus.Manual), notAssessable, Count(LocalStatus.NotApplicable), assessedResults.Count, percent, weighted, coverage, grade, bySeverity, areas,
            CountImplementations(results));
    }

    /// <summary>
    /// How many settings are implemented by Group Policy, local policy, MDM, a local setting or the default, or are not determinable. Only counted for
    /// information: it never enters the score. Settings that are not assessed (manual, not applicable) have no implementation and are not counted.
    /// </summary>
    public static IReadOnlyDictionary<string, int> CountImplementations(IEnumerable<LocalResult> results)
    {
        var counts = Enum.GetValues<ImplementationKind>().ToDictionary(kind => ImplementationName(kind), _ => 0);
        foreach (var result in results)
        {
            if (result.Implementation is { } implementation)
            {
                counts[ImplementationName(implementation.Kind)]++;
            }
        }

        return counts;
    }

    /// <summary>The name of a kind in the findings file: <c>groupPolicy</c>, <c>localPolicy</c>, <c>mdm</c>, <c>localSetting</c>, <c>default</c>, <c>unknown</c>.</summary>
    public static string ImplementationName(ImplementationKind kind) => System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(kind.ToString());

    /// <summary>High 3, Medium 2, Low 1: a deviation of a high-impact setting costs more than one of a low-impact setting.</summary>
    private static int Weight(LocalResult result) => result.Setting.Base.Severity.ToLowerInvariant() switch
    {
        "high" => 3,
        "medium" => 2,
        _ => 1
    };
}

/// <summary>The result of one topic ("Account policy", "User rights", ...).</summary>
public sealed record AreaSummary(string Name, int Assessed, int Compliant, int Deviates, int CompliancePercent, IReadOnlyDictionary<string, int> ByImplementation)
{
    public static AreaSummary For(IGrouping<string, LocalResult> group)
    {
        var assessed = group.Where(r => r.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant or LocalStatus.Deviates or LocalStatus.NotConfigured).ToList();
        var good = assessed.Count(r => r.Status is LocalStatus.Compliant or LocalStatus.DefaultCompliant);
        return new AreaSummary(group.Key, assessed.Count, good, group.Count(r => r.Status == LocalStatus.Deviates),
            assessed.Count == 0 ? 0 : (int)Math.Round(good * 100.0 / assessed.Count, MidpointRounding.AwayFromZero), LocalSummary.CountImplementations(group));
    }
}
