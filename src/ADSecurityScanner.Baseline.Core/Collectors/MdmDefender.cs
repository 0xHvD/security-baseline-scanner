using System.Globalization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// The value of a Defender setting on a computer managed by MDM. <paramref name="Read"/> is in the terms of the catalog; <paramref name="Key"/> and
/// <paramref name="Name"/> say where it was read, <paramref name="Raw"/> is the value as it stands there. <paramref name="InUse"/>: no place sets the
/// value, this is the one Defender says it uses. <paramref name="Conflict"/>: MDM sets this other value, and it is not known which of the two applies.
/// </summary>
public sealed record MdmDefenderValue(RegistryRead Read, string Key, string Name, RegistryRead Raw, string? Note = null, RegistryRead? InUse = null,
    RegistryRead? Conflict = null);

/// <summary>
/// Reads the settings of Microsoft Defender Antivirus on a computer managed by MDM (Intune). A Group Policy can set them there as well, below another key
/// and partly with the opposite meaning, and by default it wins over MDM
/// (https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings). So both places are read, and the preferences of Defender itself
/// (WMI class MSFT_MpPreference) decide when the two differ or one cannot be read. Without that answer the setting is only assessed when both values lead to the same result.
/// </summary>
public static class MdmDefender
{
    private const string Policies = @"software\policies\microsoft\windows defender";
    private const string Realtime = Policies + @"\real-time protection";
    private const string Scan = Policies + @"\scan";
    private const string AsrKey = Policies + @"\windows defender exploit guard\asr\rules";
    private const string ThreatKey = Policies + @"\threats\threatseveritydefaultaction";
    private const string ThreatName = "ThreatSeverityDefaultAction";
    private const string RemoteEncryption = Policies + @"\remediation\behavioral network blocks\remote encryption protection";

    /// <summary>The names of the preferences that hold the rules and their modes, two lists of the same length.</summary>
    public const string RuleIds = "AttackSurfaceReductionRules_Ids";
    public const string RuleActions = "AttackSurfaceReductionRules_Actions";

    private enum Meaning
    {
        Same,
        /// <summary>"Disable…" in the Group Policy and the preferences, "Allow…" in Intune.</summary>
        Opposite,
        /// <summary>A level where 0 is off, on or off in Intune.</summary>
        AnyLevel
    }

    private sealed record Place(string Intune, string Key, string Name, string? Preference = null, Meaning Meaning = Meaning.Same);

    /// <summary>
    /// The same setting in Intune, in a Group Policy and in the preferences of Defender. The places of the Group Policy are the ones of the catalog
    /// <c>cis-defender</c>. Without a preference: Microsoft documents none, or not its format (the times).
    /// </summary>
    private static readonly Place[] Places =
    {
        new("AllowArchiveScanning", Scan, "DisableArchiveScanning", "DisableArchiveScanning", Meaning.Opposite),
        new("AllowBehaviorMonitoring", Realtime, "DisableBehaviorMonitoring", "DisableBehaviorMonitoring", Meaning.Opposite),
        new("AllowCloudProtection", Policies + @"\spynet", "SpynetReporting", "MAPSReporting", Meaning.AnyLevel),
        new("AllowEmailScanning", Scan, "DisableEmailScanning", "DisableEmailScanning", Meaning.Opposite),
        new("AllowFullScanRemovableDriveScanning", Scan, "DisableRemovableDriveScanning", "DisableRemovableDriveScanning", Meaning.Opposite),
        new("AllowOnAccessProtection", Realtime, "DisableOnAccessProtection", null, Meaning.Opposite),
        new("AllowRealtimeMonitoring", Realtime, "DisableRealtimeMonitoring", "DisableRealtimeMonitoring", Meaning.Opposite),
        new("AllowIOAVProtection", Realtime, "DisableIOAVProtection", "DisableIOAVProtection", Meaning.Opposite),
        new("AllowScriptScanning", Realtime, "DisableScriptScanning", "DisableScriptScanning", Meaning.Opposite),
        new("CheckForSignaturesBeforeRunningScan", Scan, "CheckForSignaturesBeforeRunningScan", "CheckForSignaturesBeforeRunningScan"),
        new("CloudBlockLevel", Policies + @"\mpengine", "MpCloudBlockLevel", "CloudBlockLevel"),
        new("CloudExtendedTimeout", Policies + @"\mpengine", "MpBafsExtendedTimeout", "CloudExtendedTimeout"),
        new("DaysUntilAggressiveCatchupQuickScan", Scan, "DaysUntilAggressiveCatchupQuickScan"),
        new("EnableConvertWarnToBlock", Policies + @"\nis", "EnableConvertWarnToBlock"),
        new("EnableDynamicSignatureDroppedEventReporting", Policies + @"\reporting", "EnableDynamicSignatureDroppedEventReporting"),
        new("EnableFileHashComputation", Policies + @"\mpengine", "EnableFileHashComputation", "EnableFileHashComputation"),
        new("EnableNetworkProtection", Policies + @"\windows defender exploit guard\network protection", "EnableNetworkProtection", "EnableNetworkProtection"),
        new("HideExclusionsFromLocalUsers", Policies, "HideExclusionsFromLocalUsers"),
        new("OobeEnableRtpAndSigUpdate", Realtime, "OobeEnableRtpAndSigUpdate", "OobeEnableRtpAndSigUpdate"),
        new("PUAProtection", Policies, "PUAProtection", "PUAProtection"),
        new("QuickScanIncludeExclusions", Scan, "QuickScanIncludeExclusions"),
        new("RealtimeScanDirection", Realtime, "RealtimeScanDirection", "RealTimeScanDirection"),
        new("RemoteEncryptionProtectionAggressiveness", RemoteEncryption, "RemoteEncryptionProtectionAggressiveness"),
        new("RemoteEncryptionProtectionConfiguredState", RemoteEncryption, "RemoteEncryptionProtectionConfiguredState"),
        new("ScanParameter", Scan, "ScanParameters", "ScanParameters"),
        new("ScheduleQuickScanTime", Scan, "ScheduleQuickScanTime"),
        new("ScheduleScanTime", Scan, "ScheduleTime"),
        new("ScheduleScanDay", Scan, "ScheduleDay", "ScanScheduleDay"),
        new("SignatureUpdateInterval", Policies + @"\signature updates", "SignatureUpdateInterval", "SignatureUpdateInterval"),
        new("SubmitSamplesConsent", Policies + @"\spynet", "SubmitSamplesConsent", "SubmitSamplesConsent"),
        new(ThreatName, ThreatKey, "4", "HighThreatDefaultAction"),
        new(ThreatName, ThreatKey, "5", "SevereThreatDefaultAction")
    };

    /// <summary>The preferences a probe reads; the rules (<see cref="RuleIds"/>, <see cref="RuleActions"/>) come on top, by their GUID.</summary>
    public static IEnumerable<string> Preferences => Places.Select(p => p.Preference).OfType<string>();

    /// <summary>
    /// The value of a setting that a catalog names by its place in Intune or in a Group Policy, or <c>null</c> when it is not in the table. <paramref name="preferences"/> are the numbers of
    /// the preferences by name, and the modes of the rules by GUID; <c>null</c> when Defender does not answer.
    /// </summary>
    public static MdmDefenderValue? Read(Func<string, string, RegistryRead> readRegistry, IReadOnlyDictionary<string, long>? preferences, string key, string name)
    {
        key = PolicyValue.NormalizeKey(key);
        var rule = MdmAsrRules.IsRule(key) || key == AsrKey;
        var byGroup = key != MdmAsrRules.PolicyKey && !MdmAsrRules.IsRule(key);
        var place = rule
            ? new Place(MdmAsrRules.PolicyName, AsrKey, name, name)
            : Places.FirstOrDefault(p => byGroup ? p.Key == key && Is(p.Name, name) : Is(p.Intune, name) && p.Intune != ThreatName);
        if (place is null)
        {
            return null;
        }

        var raw = readRegistry(place.Key, place.Name);
        var group = NotConfigured(rule, byGroup ? raw : Translate(raw, place.Meaning));
        var rawIntune = NotConfigured(rule, rule ? MdmAsrRules.Read(readRegistry, name)
            : place.Intune == ThreatName ? InThreatList(readRegistry(MdmAsrRules.PolicyKey, ThreatName), name)
            : readRegistry(MdmAsrRules.PolicyKey, place.Intune));
        // "allowed" in MDM does not say which level; the preferences do
        var intune = !byGroup ? rawIntune
            : place.Meaning == Meaning.AnyLevel && rawIntune.Display is not "0" ? (rawIntune.State == RegistryReadState.Failed ? rawIntune : RegistryRead.NotFound)
            : Translate(rawIntune, place.Meaning);
        var inUse = place.Preference is { } preference && preferences is not null && preferences.TryGetValue(preference, out var number)
            ? NotConfigured(rule, byGroup ? RegistryRead.Dword(number) : Translate(RegistryRead.Dword(number), place.Meaning))
            : RegistryRead.NotFound;

        var fromGroup = new MdmDefenderValue(group, place.Key, place.Name, raw,
            byGroup || place.Meaning == Meaning.Same ? null : $"Read from the policy {place.Name}, which is {raw.Display}.");
        var fromIntune = new MdmDefenderValue(intune, MdmAsrRules.PolicyKey, place.Intune, rawIntune);
        var groupFound = group.State == RegistryReadState.Found;
        var intuneFound = intune.State == RegistryReadState.Found;
        var known = inUse.State == RegistryReadState.Found;

        if (groupFound && intuneFound && !Same(group, intune))
        {
            var both = $"The key of the Group Policies has {group.Display}, the one of MDM has {intune.Display}";
            return known && Same(inUse, group) ? fromGroup with { Note = $"{both}; Defender says it uses the first one." }
                : known && Same(inUse, intune) ? fromIntune with { Note = $"{both}; Defender says it uses the second one." }
                : fromGroup with { Conflict = intune, Note = $"{both}. Which one applies could not be determined; remove one of the two." };
        }

        // a place that cannot be read may hold another value than the one that was found
        var failed = group.State == RegistryReadState.Failed ? group : intune.State == RegistryReadState.Failed ? intune : null;
        if (failed is not null && known)
        {
            return groupFound && Same(inUse, group) ? fromGroup
                : intuneFound && Same(inUse, intune) ? fromIntune
                : fromIntune with { Read = inUse, Raw = inUse, Note = "The policy value could not be read; this is the value that Defender says it uses." };
        }

        if (failed is not null && !groupFound)
        {
            return Unknown(fromIntune, failed.Error ?? "The value could not be read.");
        }

        return groupFound ? fromGroup
            : intuneFound ? fromIntune
            : new MdmDefenderValue(RegistryRead.NotFound, key, name, RegistryRead.NotFound, InUse: known ? inUse : null);
    }

    private static MdmDefenderValue Unknown(MdmDefenderValue value, string reason) => value with { Read = RegistryRead.Failed(reason), Raw = RegistryRead.Failed(reason) };

    private static bool Is(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    private static bool Same(RegistryRead a, RegistryRead b) => a.Display.Trim() == b.Display.Trim();

    /// <summary>The mode 5 of a rule means "not configured".</summary>
    private static RegistryRead NotConfigured(bool rule, RegistryRead read) => rule && read.Display.Trim() == "5" ? RegistryRead.NotFound : read;

    /// <summary>MDM sets the actions of all threat levels in one text: <c>level=action|level=action</c>.</summary>
    private static RegistryRead InThreatList(RegistryRead read, string level) => read.State == RegistryReadState.Found ? MdmAsrRules.ModeOf(read.Text, level) : read;

    /// <summary>Between the terms of a Group Policy (or the preferences) and the ones of Intune.</summary>
    private static RegistryRead Translate(RegistryRead read, Meaning meaning)
    {
        if (meaning == Meaning.Same || read.State != RegistryReadState.Found)
        {
            return read;
        }

        return long.TryParse(read.Display, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number)
            ? RegistryRead.Dword((number != 0) == (meaning == Meaning.AnyLevel) ? 1 : 0)
            : RegistryRead.Failed($"The value '{read.Display}' is not a number.");
    }
}
