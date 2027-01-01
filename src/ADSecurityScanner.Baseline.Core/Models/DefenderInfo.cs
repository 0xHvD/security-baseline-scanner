using System.Text.RegularExpressions;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>What switched Microsoft Defender Antivirus off: its service is disabled, a policy says so, or Defender reports it itself.</summary>
public enum DefenderOff
{
    Service,
    Policy,
    Reported
}

/// <summary>
/// Microsoft Defender Antivirus as found on the computer. <paramref name="EngineOnly"/>: <c>Version</c> is the one of the engine, because the platform
/// version is not registered. <paramref name="Passive"/>: Defender runs in passive mode; <paramref name="OtherAntivirus"/>: another product is the active
/// antivirus of the computer. In both cases another product protects the computer and the policies of Defender say little about it.
/// <paramref name="MdmManaged"/>: the computer is enrolled in MDM, for example Intune.
/// <paramref name="Off"/>: Defender is switched off and no other product is known; its policies then have no effect (<see cref="DefenderApplication.OffBy"/>).
/// </summary>
public sealed record DefenderInstallation(string Product, string Version, bool EngineOnly, bool Passive, string? OtherAntivirus, DefenderOff? Off = null, bool MdmManaged = false) : ApplicationInstallation(Product, Version)
{
    public override string? Kind => EngineOnly ? "Engine" : null;
}

/// <summary>
/// Microsoft Defender Antivirus as an application of the scanner, checked against the CIS Microsoft Defender Antivirus Benchmark v1.0.1
/// (<c>cis-defender</c>), or on a computer managed by MDM against the CIS Intune benchmark of Defender (<c>cis-defender-intune</c>). It is a part of Windows and there when its service (<c>WinDefend</c>) is; on Windows Server the feature can be removed.
/// The version is the one of the platform (<c>4.18.…</c>) in the path <c>HKLM\SOFTWARE\Microsoft\Windows Defender:InstallLocation</c>, else the
/// one of the engine (<c>…\Signature Updates:EngineVersion</c>): the copy of Defender that Windows brings along has no version in its path.
/// It is not assessed in passive mode or next to another active antivirus, and its CIS catalog is only used next to a CIS baseline of the system.
/// </summary>
public sealed partial class DefenderApplication : IApplicationDetector
{
    public const string Service = "WinDefend";
    public const string ProductKey = @"software\microsoft\windows defender";

    /// <summary>
    /// The values that say "passive mode" when they are 1: the state Defender keeps itself, and the switch for servers. Microsoft documents the
    /// switch below <c>Policies\Microsoft\Windows Advanced Threat Protection</c>, not below the key of Defender.
    /// </summary>
    public static readonly (string Key, string Name)[] PassiveModeValues =
    {
        (ProductKey, "PassiveMode"),
        (@"software\policies\microsoft\windows advanced threat protection", "ForceDefenderPassiveMode")
    };

    /// <summary>The policies of Defender; "Windows Defender Security Center" is another key (the Windows Security app).</summary>
    private const string PolicyKey = @"software\policies\microsoft\windows defender";

    private const string ServiceKey = @"system\currentcontrolset\services\windefend";

    /// <summary>The two names of the policy "Turn off Microsoft Defender Antivirus".</summary>
    private static readonly string[] OffPolicies = { "DisableAntiSpyware", "DisableAntiVirus" };

    /// <summary>Whether a setting is a policy of Defender, which has no effect while Defender is switched off.</summary>
    public static bool IsPolicy(string key)
    {
        var normalized = PolicyValue.NormalizeKey(key);
        return normalized == PolicyKey || normalized.StartsWith(PolicyKey + "\\", StringComparison.Ordinal);
    }

    /// <summary>
    /// What switched Defender off, or <c>null</c> when it runs, is not installed, or another product protects the computer (passive mode, another active
    /// antivirus). A disabled service always counts. The policy "Turn off Microsoft Defender Antivirus" does not: current versions ignore it on clients
    /// and on computers with Defender for Endpoint, so it only counts when Defender does not report that it runs.
    /// </summary>
    public static DefenderOff? OffBy(IMachineProbe probe)
    {
        if (!probe.ServiceExists(Service) || IsPassive(probe.ReadRegistry) || probe.ActiveAntivirusProducts().Count > 0)
        {
            return null;
        }

        if (RegistryText.Of(probe.ReadRegistry, ServiceKey, "Start") == "4")
        {
            return DefenderOff.Service;
        }

        var enabled = probe.DefenderEnabled();
        if (enabled == true)
        {
            return null;
        }

        return OffPolicies.Any(name => RegistryText.Of(probe.ReadRegistry, PolicyKey, name) == "1") ? DefenderOff.Policy
            : enabled == false ? DefenderOff.Reported : null;
    }

    /// <summary>The note of a setting that has the expected value while Defender is switched off (English, like every note of a result).</summary>
    public static string OffNote(DefenderOff off) =>
        $"Microsoft Defender Antivirus is switched off ({Reason(off, german: false)}): the value is as expected, but the policy has no effect. "
        + "If another product protects this computer, record the deviation as an accepted risk.";

    private static string Reason(DefenderOff off, bool german) => off switch
    {
        DefenderOff.Service => german ? "der Dienst WinDefend ist deaktiviert" : "the service WinDefend is disabled",
        DefenderOff.Policy => german ? "Richtlinie DisableAntiSpyware oder DisableAntiVirus" : "policy DisableAntiSpyware or DisableAntiVirus",
        _ => german ? "Defender meldet es selbst" : "Defender reports it itself"
    };

    private static bool IsPassive(Func<string, string, RegistryRead> readRegistry) =>
        PassiveModeValues.Any(v => RegistryText.Of(readRegistry, v.Key, v.Name) == "1");

    [GeneratedRegex(@"\\Platform\\(\d+(?:\.\d+)+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PlatformVersion();

    public string Id => LocalCatalog.MicrosoftDefenderAntivirus;

    public string Title => "Microsoft Defender Antivirus";

    public string ShortName => "Defender";

    public ApplicationInstallation? Detect(IMachineProbe probe) =>
        Detect(probe.ReadRegistry, probe.ServiceExists) is DefenderInstallation found
            ? found with { OtherAntivirus = probe.ActiveAntivirusProducts().FirstOrDefault(), Off = OffBy(probe), MdmManaged = probe.ReadMdm().Enrolled }
            : null;

    public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists)
    {
        if (!serviceExists(Service))
        {
            return null;
        }

        var platform = PlatformVersion().Match(RegistryText.Of(readRegistry, ProductKey, "InstallLocation") ?? string.Empty);
        var engine = platform.Success ? null : RegistryText.Of(readRegistry, ProductKey + @"\signature updates", "EngineVersion");
        return new DefenderInstallation(Title, platform.Success ? platform.Groups[1].Value : engine ?? string.Empty, engine is not null, IsPassive(readRegistry), null);
    }

    public bool Covers(ApplicationInstallation installation, LocalCatalog catalog) =>
        installation is not DefenderInstallation { Passive: true } and not DefenderInstallation { OtherAntivirus: not null }
        && (!catalog.IsForMdm || installation is DefenderInstallation { MdmManaged: true })
        && (catalog.MinimumVersion is not { } minimum || ApplicationVersions.AtLeast(installation.Version, minimum))
        && (catalog.MaximumVersion is not { } maximum || ApplicationVersions.AtMost(installation.Version, maximum));

    public string NotCoveredWarning(ApplicationInstallation installation) => $"{installation.Display}: {NotCoveredText(installation, german: false)}";

    public string NotCoveredText(ApplicationInstallation installation, bool german) => installation switch
    {
        DefenderInstallation { OtherAntivirus: { } other } => german
            ? $"Der aktive Virenschutz dieses Computers ist {other}. Die Richtlinien von Defender schützen ihn dann nicht; sie wurden nicht geprüft."
            : $"The active antivirus of this computer is {other}. The policies of Defender do not protect it then; they were not checked.",
        DefenderInstallation { Passive: true } => german
            ? "Defender ist auf den passiven Modus gestellt: Den Echtzeitschutz übernimmt ein anderes Produkt. Die Richtlinien von Defender wurden nicht geprüft."
            : "Defender is set to passive mode: another product provides the real-time protection. The policies of Defender were not checked.",
        _ => german
            ? "Keine der mitgelieferten Baselines für Defender ist für dieses Windows und diese Version geschrieben; Defender wurde nicht geprüft."
            : "None of the included baselines of Defender is written for this Windows and this version; Defender was not checked."
    };

    public string? StateText(ApplicationInstallation installation, bool german) => installation is not DefenderInstallation { Off: { } off }
        ? null
        : german
            ? $"Defender ist abgeschaltet ({Reason(off, german)}): Seine Richtlinien wirken nicht. Jede geprüfte Defender-Richtlinie zählt deshalb als Abweichung, auch mit dem richtigen Wert."
            : $"Defender is switched off ({Reason(off, german)}): its policies have no effect. Every Defender policy that is checked therefore counts as a deviation, even with the expected value.";

    public string? NotNextTo(LocalCatalog catalog, LocalCatalog system, bool german)
    {
        // a catalog of another source (--catalog) was given on purpose
        if (!catalog.IsCis || system.IsCis)
        {
            return null;
        }

        var own = system.Settings.Count(s => IsPolicy(s.Base.Key));
        if (german)
        {
            return $"{catalog.Name} wird nur zusammen mit einer CIS-Baseline des Betriebssystems geprüft. " + (own > 0
                ? $"Die gewählte Baseline {system.Name} enthält selbst {Plural.Count(own, "Einstellung", "Einstellungen")} für Defender."
                : $"Die gewählte Baseline {system.Name} enthält keine Einstellungen für Defender; Defender wurde nicht geprüft.");
        }

        return $"{catalog.Name} is only checked together with a CIS baseline of the operating system. " + (own > 0
            ? $"The chosen baseline {system.Name} has {Plural.Count(own, "setting", "settings")} for Defender itself."
            : $"The chosen baseline {system.Name} has no settings for Defender; Defender was not checked.");
    }
}
