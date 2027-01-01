using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Compliance;

/// <summary>
/// Relates every setting of the GPO baseline to the CIS Controls safeguards it provides evidence for. The relation follows the kind of
/// setting and its area, not the single value, in the same spirit as <c>CisControlMap</c> of the ad-security-scanner (indicative, most relevant first).
/// </summary>
public static class BaselineControlMap
{
    private static readonly Dictionary<string, string[]> ByArea = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Authentication and network protocols"] = new[] { "4.1", "3.10" },
        ["Security options"] = new[] { "4.1", "5.4" },
        ["Credentials and logon"] = new[] { "5.4", "4.1" },
        ["Credentials delegation"] = new[] { "5.4", "4.1" },
        ["Credentials"] = new[] { "5.4", "4.1" },
        ["LAPS"] = new[] { "5.2", "5.4" },
        ["Windows logon"] = new[] { "4.1", "5.4" },
        ["Device Guard / VBS"] = new[] { "10.5", "4.1" },
        ["Windows Firewall"] = new[] { "4.4", "4.1" },
        ["Remote Desktop"] = new[] { "12.6", "4.1" },
        ["Remote management (WinRM)"] = new[] { "12.6", "4.1" },
        ["PowerShell"] = new[] { "8.8", "8.5" },
        ["Event logs"] = new[] { "8.3", "8.2" },
        ["Microsoft Defender"] = new[] { "10.1", "10.5" },
        ["Attack surface reduction"] = new[] { "10.5", "10.1" },
        ["Windows Update"] = new[] { "7.3", "4.1" },
        ["Windows Update and telemetry"] = new[] { "7.3", "4.1" },
        ["Printing"] = new[] { "4.8", "4.1" },
        ["Network stack"] = new[] { "12.2", "4.1" },
        ["Network stack (MSS legacy)"] = new[] { "12.2", "4.1" },
        ["Network provider (UNC paths)"] = new[] { "3.10", "12.6" },
        ["Network provider (UNC paths, SMB client)"] = new[] { "3.10", "12.6" },
        ["SMB / LanMan"] = new[] { "3.10", "4.1" },
        ["Account policy"] = new[] { "5.2", "4.1" },
        ["User rights"] = new[] { "5.4", "6.8" },
        ["Advanced audit policy"] = new[] { "8.2", "8.5" }
    };

    private static readonly string[] Default = { "4.1" };

    public static IReadOnlyList<string> For(BaselineSetting setting) => setting.Group switch
    {
        BaselineGroup.UserRight => ByArea["User rights"],
        BaselineGroup.AuditPolicy => ByArea["Advanced audit policy"],
        BaselineGroup.AccountPolicy => ByArea["Account policy"],
        _ => ByArea.GetValueOrDefault(setting.Area) ?? Default
    };
}
