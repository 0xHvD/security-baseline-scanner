using System.Globalization;
using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Baseline.Core.Reporting;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// A computer read from the export of the legacy collector (<c>--from-export</c>): the collector runs on Windows XP, 7 or 8.1, where the scanner itself
/// does not start, and writes the values it read into a file in the layout of the simulation seed (<see cref="SimulatedMachineProbe"/>), with three more
/// fields at the top: <c>"source": "legacy-collector"</c>, <c>"collectorVersion"</c> and <c>"collectedAt"</c> (ISO 8601). The run counts as live, not
/// as a simulation. Without a <c>policy</c> section the sources of the values are not known, so the implementation of a setting is "not determinable".
/// <c>securityPolicyWarning</c> says that <c>secedit /export /mergedpolicy</c> failed and only the local security policy was read.
/// <para>
/// The collector does not parse the security policy: it writes the text of <c>secedit /export</c> to <c>secedit</c>, and the scanner reads it with
/// <see cref="SecEditParser"/> like on a current Windows. <c>accounts</c> maps the SIDs of the local accounts (<c>S-1-5-21-…</c> of the computer) to their
/// names, because a catalog can only name such an account (Windows XP: <c>Support_388945a0</c>). Without <c>secedit</c> the seed fields
/// <c>systemAccess</c>, <c>privilegeRights</c> and <c>eventAudit</c> are used.
/// </para>
/// </summary>
public sealed class ExportedMachineProbe : IMachineProbe
{
    /// <summary>The value of <c>source</c> that marks a file of the legacy collector.</summary>
    public const string Source = "legacy-collector";

    /// <summary>The name of the collector in the findings file.</summary>
    public const string CollectorName = "Legacy-Collector";

    private const string NoPolicySources =
        "The export of the legacy collector does not contain the sources of the policy values (Group Policy, local policy).";

    private readonly SimulatedMachineProbe _values;
    private readonly bool _hasPolicy;
    private readonly string? _securityPolicyWarning;
    private readonly string? _secedit;
    private readonly Dictionary<string, string> _accounts;

    private ExportedMachineProbe(SimulatedMachineProbe values, bool hasPolicy, string? securityPolicyWarning, string? secedit,
        Dictionary<string, string> accounts, ExportOrigin origin)
    {
        _values = values;
        _hasPolicy = hasPolicy;
        _securityPolicyWarning = securityPolicyWarning;
        _secedit = secedit;
        _accounts = accounts;
        Origin = origin;
    }

    /// <summary>The collector, its version and the time of the collection.</summary>
    public ExportOrigin Origin { get; }

    /// <summary>Reads an export file.</summary>
    /// <exception cref="InvalidDataException">The file is no export of the legacy collector.</exception>
    public static ExportedMachineProbe FromFile(string path, MachineRole? roleOverride = null)
    {
        try
        {
            return FromJson(File.ReadAllText(path), roleOverride);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The export '{path}' is not valid JSON: {ex.Message}", ex);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidDataException($"The export '{path}' cannot be used: {ex.Message}", ex);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or KeyNotFoundException)
        {
            throw new InvalidDataException($"The export '{path}' is not a valid export of the legacy collector: {ex.Message}", ex);
        }
    }

    /// <exception cref="InvalidDataException">The text is no export of the legacy collector.</exception>
    public static ExportedMachineProbe FromJson(string json, MachineRole? roleOverride = null)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || Text(root, "source") != Source)
        {
            throw new InvalidDataException($"it has no \"source\": \"{Source}\"; a simulation seed is read with --simulate --data-seed.");
        }

        if (!root.TryGetProperty("os", out var os) || os.ValueKind != JsonValueKind.Object || !os.TryGetProperty("build", out _))
        {
            throw new InvalidDataException("it does not say which operating system was read (os.build).");
        }

        DateTimeOffset? collectedAt = DateTimeOffset.TryParse(Text(root, "collectedAt"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
            ? at
            : null;
        var origin = new ExportOrigin(CollectorName, Text(root, "collectorVersion") ?? "?", collectedAt);
        var hasPolicy = root.TryGetProperty("policy", out var policy) && policy.ValueKind == JsonValueKind.Object;
        var accounts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("accounts", out var map) && map.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in map.EnumerateObject().Where(e => e.Value.ValueKind == JsonValueKind.String))
            {
                accounts[entry.Name] = entry.Value.GetString()!;
            }
        }

        return new ExportedMachineProbe(SimulatedMachineProbe.FromJson(json, roleOverride), hasPolicy, Text(root, "securityPolicyWarning"),
            Text(root, "secedit"), accounts, origin);
    }

    public OsInfo GetOsInfo() => _values.GetOsInfo();

    public bool IsElevated() => _values.IsElevated();

    public RegistryRead ReadRegistry(string key, string name) => _values.ReadRegistry(key, name);

    public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) => _values.ReadUserRegistry(key, name);

    public bool ServiceExists(string name) => _values.ServiceExists(name);

    public Probed<SecurityPolicyData> ReadSecurityPolicy()
    {
        var read = _secedit is null ? _values.ReadSecurityPolicy() : Probed<SecurityPolicyData>.Ok(ParseSecEdit(_secedit));
        return read.Value is { } value && _securityPolicyWarning is { } warning && read.Warning is null ? Probed<SecurityPolicyData>.Ok(value, warning) : read;
    }

    public Probed<SecurityPolicyData> ReadLocalSecurityPolicy() =>
        _hasPolicy ? _values.ReadLocalSecurityPolicy() : Probed<SecurityPolicyData>.Fail(NoPolicySources);

    public Probed<PolicyLayerData> ReadPolicyLayers(IReadOnlyCollection<string> userSids) =>
        _hasPolicy ? _values.ReadPolicyLayers(userSids) : Probed<PolicyLayerData>.Fail(NoPolicySources);

    public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids) => _values.ReadAuditPolicy(subcategoryGuids);

    public Probed<FirefoxPreferences> ReadFirefoxPreferences() => _values.ReadFirefoxPreferences();

    /// <summary>The text of <c>secedit /export</c>, with the SIDs of local accounts replaced by their names.</summary>
    private SecurityPolicyData ParseSecEdit(string text)
    {
        var data = SecEditParser.Parse(text);
        if (_accounts.Count == 0)
        {
            return data;
        }

        var rights = data.PrivilegeRights.ToDictionary(
            r => r.Key, r => (IReadOnlyList<string>)r.Value.Select(a => _accounts.TryGetValue(a, out var name) ? name : a).ToList(), StringComparer.OrdinalIgnoreCase);
        return data with { PrivilegeRights = rights };
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
