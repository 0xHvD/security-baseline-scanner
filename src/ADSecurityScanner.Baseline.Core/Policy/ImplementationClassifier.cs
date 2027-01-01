using System.Globalization;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Policy;

public enum ObservedState
{
    /// <summary>The value exists on the computer.</summary>
    Present,

    /// <summary>The value does not exist (nothing is configured).</summary>
    Missing,

    /// <summary>The value could not be read.</summary>
    Unreadable
}

/// <summary>What the scanner found on the computer for one setting, in the form of a policy value so that it can be compared with the sources.</summary>
public sealed record Observed(ObservedState State, PolicyValue? Value = null)
{
    public static Observed Missing { get; } = new(ObservedState.Missing);

    public static Observed Unreadable { get; } = new(ObservedState.Unreadable);

    public static Observed Present(PolicyValue value) => new(ObservedState.Present, value);
}

/// <summary>
/// Works out how a setting is implemented: it compares the value in force with what the sources define (Group Policy objects, local Group Policy,
/// local security policy). A pure function of the collected data, so it runs without Windows. The rules follow the honesty of the assessment:
/// a source that cannot be read is never replaced by a guess ("unknown"), and what follows only from the absence of any other source is marked
/// as inferred.
/// </summary>
public static class ImplementationClassifier
{
    /// <summary>
    /// The attribution of one setting. <paramref name="userSid"/> is the profile of a user setting (<c>null</c> for a setting of the computer);
    /// <paramref name="normalizeAccount"/> turns account names into SIDs for the comparison of user rights.
    /// </summary>
    public static Implementation Classify(LocalSetting setting, PolicySources sources, Observed observed, string? userSid = null, Func<string, string>? normalizeAccount = null)
    {
        var (hive, key, name) = LayerKeyOf(setting, userSid);
        var isRights = key == PolicyValue.UserRightsKey;
        normalizeAccount ??= account => account;

        if (observed.State == ObservedState.Unreadable)
        {
            return Implementation.Unknown("value-not-readable", "The value could not be read, so its source cannot be determined.");
        }

        var scope = userSid is null ? sources.Machine : sources.Users.GetValueOrDefault(userSid);
        if (sources.Unavailable is not null || scope is null)
        {
            // a value that does not exist is not configured, whatever the sources say; anything else needs them
            return observed.State == ObservedState.Missing
                ? new Implementation(ImplementationKind.Default, ImplementationConfidence.Inferred, "not-set")
                : Implementation.Unknown("policy-sources-not-readable", sources.Unavailable ?? $"The policy sources of the profile {userSid} were not read.");
        }

        var claims = scope.Layers
            .Select(layer => (Layer: layer, Value: layer.Find(hive, key, name)))
            .Where(c => c.Value is not null)
            .Select(c => (c.Layer, Value: c.Value!))
            .ToList();

        // a user right that nobody holds is not in the export; a policy that sets it for nobody is the same answer
        if (isRights && observed.State == ObservedState.Missing && claims.Any(c => !c.Value.Deleted))
        {
            observed = Observed.Present(new PolicyValue { Key = key, Name = name, Text = string.Empty });
        }

        if (observed.State == ObservedState.Missing)
        {
            return ClassifyMissing(claims);
        }

        var value = observed.Value!;
        var active = claims.Where(c => !c.Value.Deleted).ToList();
        var matching = active.Where(c => Matches(c.Value, value, isRights, normalizeAccount)).ToList();
        if (matching.Count > 0)
        {
            return FromMatch(setting, scope, matching[0].Layer, active.Where(c => !matching.Contains(c)).ToList(), value);
        }

        var strong = active.Where(c => !c.Layer.ListsDefaults).ToList();
        if (strong.Count > 0)
        {
            // a policy defines the setting, but the value in force is another one: it was changed after the policy was applied, or another source wins
            var note = $"'{strong[0].Layer.Name}' sets {Display(strong[0].Value, isRights)}, but {Display(value, isRights)} is in force: the value was changed after the policy was applied, or a source that is not read (MDM, a script) wins.";
            return new Implementation(ImplementationKind.LocalSetting, ImplementationConfidence.Inferred, "differs-from-policy", null, Overridden(active), note);
        }

        return ClassifyUnclaimed(setting, sources, scope, value, key);
    }

    /// <summary>The value does not exist: it is the Windows default, unless a source says it should be there.</summary>
    private static Implementation ClassifyMissing(List<(PolicyLayer Layer, PolicyValue Value)> claims)
    {
        var sets = claims.FirstOrDefault(c => !c.Value.Deleted && !c.Layer.ListsDefaults);
        if (sets.Layer is not null)
        {
            return Implementation.Unknown("policy-not-in-force",
                $"'{sets.Layer.Name}' defines the setting, but the value does not exist on the computer: the policy may not be applied yet.");
        }

        var deletes = claims.FirstOrDefault(c => c.Value.Deleted);
        return new Implementation(ImplementationKind.Default, ImplementationConfidence.Confirmed, "not-set", Note: deletes.Layer is null ? null : $"'{deletes.Layer.Name}' removes the value (it is not configured).");
    }

    private static Implementation FromMatch(LocalSetting setting, PolicyLayerScope scope, PolicyLayer winner, List<(PolicyLayer Layer, PolicyValue Value)> others, PolicyValue value)
    {
        var overridden = Overridden(others);
        switch (winner.Kind)
        {
            case PolicyLayerKind.DomainGpo:
                return new Implementation(ImplementationKind.GroupPolicy, ImplementationConfidence.Confirmed, "policy-cache", winner.ToRef(), overridden);
            case PolicyLayerKind.LocalGpo:
                return new Implementation(ImplementationKind.LocalPolicy, ImplementationConfidence.Confirmed, "local-gpo", winner.ToRef(), overridden);
        }

        // the local security policy lists every setting, also those that nobody changed: the Windows default tells them apart
        if (!scope.Complete)
        {
            return Implementation.Unknown("policy-sources-incomplete", scope.Problem);
        }

        if (WindowsDefault(setting, value) == true)
        {
            return new Implementation(ImplementationKind.Default, ImplementationConfidence.Inferred, "windows-default", Note: "The value is the Windows default (the local security policy lists it like every other setting).");
        }

        if (WindowsDefault(setting, value) == false)
        {
            return new Implementation(ImplementationKind.LocalPolicy, ImplementationConfidence.Inferred, "local-security-policy", winner.ToRef(), overridden,
                "The value is in the local security policy and differs from the Windows default.");
        }

        return Implementation.Unknown("local-security-policy",
            "The local security policy lists every setting, also those at their Windows default; the Windows default of this setting is not known, so it cannot be told whether somebody set the value.");
    }

    /// <summary>The value exists, but no source defines it.</summary>
    private static Implementation ClassifyUnclaimed(LocalSetting setting, PolicySources sources, PolicyLayerScope scope, PolicyValue value, string key)
    {
        if (!scope.Complete)
        {
            return Implementation.Unknown("policy-sources-incomplete", scope.Problem);
        }

        var isPolicyKey = PolicyKeys.IsPolicyKey(key);
        if (!isPolicyKey && WindowsDefault(setting, value) == true)
        {
            return new Implementation(ImplementationKind.Default, ImplementationConfidence.Inferred, "windows-default", Note: "The value exists and equals the Windows default.");
        }

        // an audit subcategory without a policy is "No Auditing", the default
        if (setting.Collector == CollectorNames.AuditPol && value.Number == 0)
        {
            return new Implementation(ImplementationKind.Default, ImplementationConfidence.Inferred, "not-set");
        }

        if (sources.Mdm.Enrolled && isPolicyKey)
        {
            var provider = string.IsNullOrWhiteSpace(sources.Mdm.ProviderId) ? string.Empty : $" ({sources.Mdm.ProviderId})";
            return new Implementation(ImplementationKind.Mdm, ImplementationConfidence.Inferred, "mdm-enrollment",
                Note: $"The computer is managed by MDM{provider} and no Group Policy sets this policy value, so MDM is the likely source. This is inferred: the scanner does not read the MDM policy store.");
        }

        var mdmHint = sources.Mdm.Enrolled ? " The computer is MDM-enrolled: the value may come from MDM." : string.Empty;
        return new Implementation(ImplementationKind.LocalSetting, ImplementationConfidence.Inferred, "no-policy-claims",
            Note: "No Group Policy and no local policy defines this value; it was set directly (script, settings app, netsh, installer)." + mdmHint);
    }

    // ---------------------------------------------------------------- helpers

    /// <summary>Where the setting lives in the sources: the pseudo keys of the directory scanners for security policy and audit, the registry path otherwise.</summary>
    private static (PolicyHive Hive, string Key, string Name) LayerKeyOf(LocalSetting setting, string? userSid)
    {
        var s = setting.Base;
        if (setting.Collector == CollectorNames.AuditPol)
        {
            return (PolicyHive.Machine, PolicyValue.AdvancedAuditKey, setting.AuditGuid);
        }

        if (setting.Collector == CollectorNames.SecEdit)
        {
            return s.Group == BaselineGroup.UserRight
                ? (PolicyHive.Machine, PolicyValue.UserRightsKey, s.Name.ToLowerInvariant())
                : (PolicyHive.Machine, PolicyValue.SystemAccessKey, s.Name.ToLowerInvariant());
        }

        return (userSid is null ? PolicyHive.Machine : PolicyHive.User, PolicyValue.NormalizeKey(s.Key), s.Name.ToLowerInvariant());
    }

    private static bool Matches(PolicyValue layer, PolicyValue observed, bool isRights, Func<string, string> normalizeAccount)
    {
        if (isRights)
        {
            var wanted = Accounts(layer.Text).Select(normalizeAccount).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var actual = Accounts(observed.Text).Select(normalizeAccount).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return wanted.SetEquals(actual);
        }

        if (layer.Number is { } number)
        {
            return observed.Number == number || (observed.Number is null && long.TryParse(observed.Text?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed == number);
        }

        var text = layer.Text?.Trim();
        var other = observed.Text?.Trim() ?? observed.Number?.ToString(CultureInfo.InvariantCulture);
        return text is not null && other is not null && string.Equals(text, other, StringComparison.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> Accounts(string? text) =>
        (text ?? string.Empty).Split('|', ',').Select(a => a.Trim().Trim('"').TrimStart('*')).Where(a => a.Length > 0);

    /// <summary><c>true</c> when the value equals the known Windows default of the setting, <c>false</c> when it differs, <c>null</c> when no default is known.</summary>
    private static bool? WindowsDefault(LocalSetting setting, PolicyValue value)
    {
        if (BaselineDefaults.For(setting.Base) is not { } windowsDefault)
        {
            return null;
        }

        return windowsDefault.Value.ValueKind == System.Text.Json.JsonValueKind.Number
            ? value.Number == windowsDefault.Value.GetInt64() || (value.Number is null && long.TryParse(value.Text?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n == windowsDefault.Value.GetInt64())
            : string.Equals(value.Text?.Trim(), windowsDefault.Value.GetString(), StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<OverriddenValue> Overridden(List<(PolicyLayer Layer, PolicyValue Value)> others) =>
        others.Where(o => !o.Layer.ListsDefaults).Select(o => new OverriddenValue(o.Layer.ToRef(), Display(o.Value, o.Value.Key == PolicyValue.UserRightsKey))).ToList();

    private static string Display(PolicyValue value, bool isRights) =>
        isRights ? (string.IsNullOrEmpty(value.Text) ? "no accounts" : value.Text.Replace("|", ", ")) : value.Number?.ToString(CultureInfo.InvariantCulture) ?? value.Text ?? string.Empty;
}
