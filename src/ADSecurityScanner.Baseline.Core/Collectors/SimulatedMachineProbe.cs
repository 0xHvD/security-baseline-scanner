using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// A computer made of a seed file (<c>--simulate</c>, <c>--data-seed</c>), for trying the tool and for the tests on any platform.
/// Seed layout (all parts optional):
/// <code>
/// { "os": { "build": 20348, "ubr": 2527, "edition": "ServerStandard", "productType": "ServerNT", "hostname": "SRV01", "domain": "corp.example.com", "domainJoined": true },
///   "elevated": true,
///   "registry": { "system\\currentcontrolset\\control\\lsa|LimitBlankPasswordUse": 1, "software\\x|Name": "text", "software\\y|List": ["a", "b"] },
///   "userRegistry": { "S-1-5-21-1-2-3-1001": { "software\\z|Name": 1 } },
///   "systemAccess": { "MinimumPasswordLength": "14" },
///   "privilegeRights": { "SeNetworkLogonRight": ["S-1-5-32-544"] },
///   "audit": { "0cce923f-69ae-11d9-bed3-505054503030": 3 },
///   "eventAudit": { "AuditLogonEvents": 3 },
///   "services": ["w3svc"], "antivirus": ["name of another active antivirus"], "defenderEnabled": false,
///   "defenderPreferences": { "DisableArchiveScanning": 0, "<GUID of a rule>": 1 }, "securityPolicyError": "text", "auditPolicyError": "text",
///   "policy": { "mdm": { "enrolled": true, "provider": "MS DM Server" }, "securityPolicy": "merged",
///               "layers": [ { "kind": "gpo", "name": "Server Hardening", "id": "{GUID}", "link": "OU=Server,DC=corp,DC=example,DC=com",
///                             "registry": { "software\\policies\\x|Name": 1, "software\\policies\\y|Gone": null },
///                             "systemAccess": { "MinimumPasswordLength": "14" }, "privilegeRights": { "SeNetworkLogonRight": [] }, "audit": { "0cce923f-...": 3 } },
///                           { "kind": "local", "name": "Local Group Policy", "registry": { } } ],
///               "userLayers": { "S-1-5-21-1-2-3-1001": [ { "kind": "gpo", "name": "User Settings", "registry": { } } ] },
///               "localSecurityPolicy": { "systemAccess": { }, "privilegeRights": { }, "registry": { } },
///               "unavailable": "text", "incomplete": "text" },
///   "firefoxPrefs": { "installDirectory": "C:\\Program Files\\Mozilla Firefox",
///                     "defaults": { "general.config.filename": "mozilla.cfg", "general.config.obscure_value": 0 },
///                     "lockPref": { "app.update.enabled": true }, "pref": { }, "defaultPref": { },
///                     "profiles": [ { "user": "S-1-5-21-1-2-3-1001", "name": "abcd1234.default-esr", "prefs": { "signon.rememberSignons": true } } ],
///                     "error": "text" } }
/// </code>
/// A number is a REG_DWORD, a text a REG_SZ, a list a REG_MULTI_SZ; an object names the type (<c>{ "kind": "REG_EXPAND_SZ", "value": "%SystemRoot%" }</c>,
/// also REG_QWORD and REG_BINARY as hex text) or a value that could not be read (<c>{ "error": "access denied" }</c>, the export of the legacy collector).
/// Registry keys are written as "key|value name". The sources of the policy
/// (<c>policy</c>) are optional: without them the computer has no Group Policy and no local policy. The layers are listed from the highest precedence
/// down; a <c>null</c> registry value is a "delete" entry of the Registry.pol. <c>localSecurityPolicy</c> is what the local policy alone says (default: the
/// values in force); <c>unavailable</c> makes the policy sources unreadable, <c>incomplete</c> makes one Group Policy object unreadable.
/// <c>firefoxPrefs</c> are the preferences of Firefox (about:config): <c>defaults</c> are the <c>pref()</c> calls of <c>defaults\pref\local-settings.js</c>,
/// <c>lockPref</c>, <c>pref</c> and <c>defaultPref</c> the calls of the autoconfig file, <c>prefs</c> of a profile its <c>user_pref()</c> calls in prefs.js;
/// a value is a boolean, a number or a text. <c>error</c> makes the preferences unreadable, <c>error</c> of a profile that profile.
/// </summary>
public sealed class SimulatedMachineProbe : IMachineProbe
{
    private readonly OsInfo _os;
    private readonly bool _elevated;
    private readonly Dictionary<string, RegistryRead> _registry = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Dictionary<string, RegistryRead>> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly bool? _defenderEnabled;
    private readonly Dictionary<string, long>? _defenderPreferences;
    private readonly HashSet<string> _services = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _antivirus = new();
    private readonly Dictionary<string, string> _systemAccess = new(StringComparer.OrdinalIgnoreCase);

    // the legacy audit policy ([Event Audit] of secedit, Windows XP): category to flags
    private readonly Dictionary<string, int> _eventAudit = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IReadOnlyList<string>> _rights = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _audit = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _securityPolicyError;
    private readonly string? _auditPolicyError;
    private readonly JsonElement _policy;
    private readonly JsonElement _firefox;

    private SimulatedMachineProbe(JsonElement root, MachineRole? roleOverride)
    {
        var os = root.TryGetProperty("os", out var osElement) ? osElement : default;
        var build = Int(os, "build") ?? 20348;
        var productType = Text(os, "productType") ?? "ServerNT";
        var release = OsReleases.Identify(build, productType);
        var edition = Text(os, "edition") ?? "ServerStandard";
        _os = new OsInfo
        {
            Caption = Text(os, "caption") ?? $"{OsReleases.Title(release)} {edition}".Trim(),
            Edition = edition,
            Build = build,
            Ubr = Int(os, "ubr"),
            ProductType = productType,
            Hostname = Text(os, "hostname") ?? "SIM-HOST",
            Domain = Text(os, "domain") ?? string.Empty,
            DomainJoined = Bool(os, "domainJoined") ?? !string.IsNullOrEmpty(Text(os, "domain")),
            Architecture = Text(os, "architecture") ?? "X64",
            RoleOverride = roleOverride
        };
        _elevated = Bool(root, "elevated") ?? true;
        _securityPolicyError = Text(root, "securityPolicyError");
        _auditPolicyError = Text(root, "auditPolicyError");
        _policy = root.TryGetProperty("policy", out var policy) && policy.ValueKind == JsonValueKind.Object ? policy.Clone() : default;
        _firefox = root.TryGetProperty("firefoxPrefs", out var firefox) && firefox.ValueKind == JsonValueKind.Object ? firefox.Clone() : default;

        if (root.TryGetProperty("registry", out var registry) && registry.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in registry.EnumerateObject())
            {
                _registry[KeyOfEntry(entry.Name)] = ToRead(entry.Value);
            }
        }

        if (root.TryGetProperty("userRegistry", out var users) && users.ValueKind == JsonValueKind.Object)
        {
            foreach (var user in users.EnumerateObject())
            {
                var values = new Dictionary<string, RegistryRead>(StringComparer.OrdinalIgnoreCase);
                foreach (var entry in user.Value.EnumerateObject())
                {
                    values[KeyOfEntry(entry.Name)] = ToRead(entry.Value);
                }

                _users[user.Name] = values;
            }
        }

        if (root.TryGetProperty("systemAccess", out var access) && access.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in access.EnumerateObject())
            {
                _systemAccess[entry.Name] = entry.Value.ValueKind == JsonValueKind.String ? entry.Value.GetString() ?? string.Empty : entry.Value.ToString();
            }
        }

        if (root.TryGetProperty("privilegeRights", out var rights) && rights.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in rights.EnumerateObject())
            {
                _rights[entry.Name] = entry.Value.EnumerateArray().Select(a => a.GetString() ?? string.Empty).ToList();
            }
        }

        if (root.TryGetProperty("audit", out var audit) && audit.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in audit.EnumerateObject())
            {
                _audit[entry.Name.Trim('{', '}').ToLowerInvariant()] = entry.Value.GetInt32();
            }
        }

        if (root.TryGetProperty("eventAudit", out var eventAudit) && eventAudit.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in eventAudit.EnumerateObject())
            {
                _eventAudit[entry.Name] = entry.Value.GetInt32();
            }
        }

        if (root.TryGetProperty("services", out var services) && services.ValueKind == JsonValueKind.Array)
        {
            foreach (var service in services.EnumerateArray())
            {
                _services.Add(service.GetString() ?? string.Empty);
            }
        }

        if (root.TryGetProperty("antivirus", out var antivirus) && antivirus.ValueKind == JsonValueKind.Array)
        {
            _antivirus.AddRange(antivirus.EnumerateArray().Select(a => a.GetString() ?? string.Empty));
        }

        if (root.TryGetProperty("defenderEnabled", out var enabled) && enabled.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            _defenderEnabled = enabled.GetBoolean();
        }

        if (root.TryGetProperty("defenderPreferences", out var preferences) && preferences.ValueKind == JsonValueKind.Object)
        {
            _defenderPreferences = preferences.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt64(), StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>Reads a seed file.</summary>
    /// <exception cref="InvalidDataException">The file is no valid seed.</exception>
    public static SimulatedMachineProbe FromFile(string path, MachineRole? roleOverride = null)
    {
        try
        {
            return FromJson(File.ReadAllText(path), roleOverride);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The seed '{path}' is not valid JSON: {ex.Message}", ex);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or KeyNotFoundException)
        {
            throw new InvalidDataException($"The seed '{path}' is not a valid simulation seed: {ex.Message}", ex);
        }
    }

    public static SimulatedMachineProbe FromJson(string json, MachineRole? roleOverride = null)
    {
        using var document = JsonDocument.Parse(json);
        return new SimulatedMachineProbe(document.RootElement, roleOverride);
    }

    /// <summary>A small demo computer (a Windows Server 2022 member server) with a few compliant and a few deviating settings.</summary>
    public static SimulatedMachineProbe Default(MachineRole? roleOverride = null) => FromJson(DemoSeed, roleOverride);

    private const string DemoSeed = """
        {
          "os": { "build": 20348, "ubr": 2527, "edition": "ServerStandard", "productType": "ServerNT", "hostname": "SIM-SRV01", "domain": "corp.example.com", "domainJoined": true },
          "elevated": true,
          "registry": {
            "system\\currentcontrolset\\control\\lsa|LimitBlankPasswordUse": 1,
            "system\\currentcontrolset\\control\\lsa|LmCompatibilityLevel": 3,
            "system\\currentcontrolset\\control\\lsa|NoLMHash": 1,
            "system\\currentcontrolset\\services\\lanmanserver\\parameters|RequireSecuritySignature": 0,
            "software\\policies\\microsoft\\windows nt\\terminal services|fDenyTSConnections": 1
          },
          "systemAccess": { "MinimumPasswordLength": "8", "PasswordComplexity": "1", "PasswordHistorySize": "24", "LockoutBadCount": "0", "EnableGuestAccount": "0" },
          "privilegeRights": { "SeTrustedCredManAccessPrivilege": [], "SeNetworkLogonRight": ["S-1-5-32-544", "S-1-1-0"] },
          "audit": { "0cce923f-69ae-11d9-bed3-505054503030": 3, "0cce9216-69ae-11d9-bed3-505054503030": 1 },
          "services": []
        }
        """;

    // ---------------------------------------------------------------- IMachineProbe

    public OsInfo GetOsInfo() => _os;

    public bool IsElevated() => _elevated;

    public RegistryRead ReadRegistry(string key, string name) =>
        _registry.GetValueOrDefault(MachineSnapshot.KeyOf(key, name), RegistryRead.NotFound);

    public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) =>
        _users.Select(u => new UserRegistryRead(u.Key, u.Value.GetValueOrDefault(MachineSnapshot.KeyOf(key, name), RegistryRead.NotFound))).ToList();

    public bool ServiceExists(string name) => _services.Contains(name);

    public IReadOnlyList<string> ActiveAntivirusProducts() => _antivirus;

    public bool? DefenderEnabled() => _defenderEnabled;

    public IReadOnlyDictionary<string, long>? DefenderPreferences() => _defenderPreferences;

    public Probed<SecurityPolicyData> ReadSecurityPolicy() =>
        _securityPolicyError is { } error
            ? Probed<SecurityPolicyData>.Fail(error)
            : Probed<SecurityPolicyData>.Ok(new SecurityPolicyData(_systemAccess, _rights, null, _eventAudit),
                Text(_policy, "securityPolicy") == "localOnly" ? "The merged security policy could not be read; the local security policy is used instead, so settings that a domain policy sets may be missing or wrong." : null);

    public Probed<SecurityPolicyData> ReadLocalSecurityPolicy()
    {
        if (_securityPolicyError is { } error)
        {
            return Probed<SecurityPolicyData>.Fail(error);
        }

        if (_policy.ValueKind == JsonValueKind.Object && _policy.TryGetProperty("localSecurityPolicy", out var local) && local.ValueKind == JsonValueKind.Object)
        {
            return Probed<SecurityPolicyData>.Ok(ReadSecurityPolicyData(local, includeRegistry: true));
        }

        // no separate local policy in the seed: the computer has only a local policy, so it is the one in force
        return Probed<SecurityPolicyData>.Ok(new SecurityPolicyData(_systemAccess, _rights, null, _eventAudit));
    }

    public MdmInfo ReadMdm() =>
        _policy.ValueKind == JsonValueKind.Object && _policy.TryGetProperty("mdm", out var m) && m.ValueKind == JsonValueKind.Object
            ? new MdmInfo(Bool(m, "enrolled") ?? false, Text(m, "provider"))
            : MdmInfo.None;

    public Probed<PolicyLayerData> ReadPolicyLayers(IReadOnlyCollection<string> userSids)
    {
        if (Text(_policy, "unavailable") is { } unavailable)
        {
            return Probed<PolicyLayerData>.Fail(unavailable);
        }

        var incomplete = Text(_policy, "incomplete");
        var layers = ReadLayers(_policy, "layers", PolicyHive.Machine);
        var machine = new PolicyLayerScope(layers, incomplete is null, incomplete);
        var users = new Dictionary<string, PolicyLayerScope>(StringComparer.OrdinalIgnoreCase);
        var userLayers = _policy.ValueKind == JsonValueKind.Object && _policy.TryGetProperty("userLayers", out var ul) && ul.ValueKind == JsonValueKind.Object ? ul : default;
        foreach (var sid in userSids)
        {
            users[sid] = userLayers.ValueKind == JsonValueKind.Object && userLayers.TryGetProperty(sid, out _)
                ? new PolicyLayerScope(ReadLayers(userLayers, sid, PolicyHive.User), true, null)
                : PolicyLayerScope.Empty;
        }

        var warnings = incomplete is null ? Array.Empty<string>() : new[] { incomplete };
        return Probed<PolicyLayerData>.Ok(new PolicyLayerData(machine, users, ReadMdm(), _os.DomainJoined, warnings));
    }

    private static IReadOnlyList<PolicyLayer> ReadLayers(JsonElement parent, string property, PolicyHive hive)
    {
        var layers = new List<PolicyLayer>();
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(property, out var list) || list.ValueKind != JsonValueKind.Array)
        {
            return layers;
        }

        foreach (var layer in list.EnumerateArray())
        {
            var local = Text(layer, "kind") == "local";
            var values = new List<PolicyValue>();
            if (layer.TryGetProperty("registry", out var registry))
            {
                values.AddRange(ReadPolicyValues(registry, hive));
            }

            var data = ReadSecurityPolicyData(layer, includeRegistry: false);
            foreach (var (name, raw) in data.SystemAccess)
            {
                values.Add(long.TryParse(raw, out var number)
                    ? new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.ToLowerInvariant(), Number = number }
                    : new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = name.ToLowerInvariant(), Text = raw });
            }

            foreach (var (right, accounts) in data.PrivilegeRights)
            {
                values.Add(new PolicyValue { Key = PolicyValue.UserRightsKey, Name = right.ToLowerInvariant(), Text = string.Join('|', accounts) });
            }

            if (layer.TryGetProperty("audit", out var audit) && audit.ValueKind == JsonValueKind.Object)
            {
                foreach (var entry in audit.EnumerateObject())
                {
                    values.Add(new PolicyValue { Key = PolicyValue.AdvancedAuditKey, Name = entry.Name.Trim('{', '}').ToLowerInvariant(), Number = entry.Value.GetInt32() });
                }
            }

            layers.Add(new PolicyLayer(local ? PolicyLayerKind.LocalGpo : PolicyLayerKind.DomainGpo, Text(layer, "name") ?? (local ? "Local Group Policy" : "Group Policy"),
                local ? null : Text(layer, "id"), local ? null : Text(layer, "link"), layers.Count + 1, values));
        }

        return layers;
    }

    /// <summary>The registry values of a source: a number is a DWORD, a text a string, a list a multi string, <c>null</c> a "delete" entry.</summary>
    private static List<PolicyValue> ReadPolicyValues(JsonElement registry, PolicyHive hive = PolicyHive.Machine)
    {
        var values = new List<PolicyValue>();
        if (registry.ValueKind != JsonValueKind.Object)
        {
            return values;
        }

        foreach (var entry in registry.EnumerateObject())
        {
            var bar = entry.Name.LastIndexOf('|');
            if (bar <= 0)
            {
                throw new InvalidDataException($"The registry entry '{entry.Name}' must be written as \"key|value name\".");
            }

            var key = PolicyValue.NormalizeKey(entry.Name[..bar]);
            var name = entry.Name[(bar + 1)..].ToLowerInvariant();
            values.Add(entry.Value.ValueKind switch
            {
                JsonValueKind.Null => new PolicyValue { Hive = hive, Key = key, Name = name, Deleted = true },
                JsonValueKind.Number => new PolicyValue { Hive = hive, Key = key, Name = name, Number = entry.Value.GetInt64() },
                JsonValueKind.Array => new PolicyValue { Hive = hive, Key = key, Name = name, Text = string.Join("|", entry.Value.EnumerateArray().Select(e => e.GetString() ?? string.Empty)) },
                _ => new PolicyValue { Hive = hive, Key = key, Name = name, Text = entry.Value.GetString() ?? string.Empty }
            });
        }

        return values;
    }

    private static SecurityPolicyData ReadSecurityPolicyData(JsonElement element, bool includeRegistry)
    {
        var access = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (element.TryGetProperty("systemAccess", out var sa) && sa.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in sa.EnumerateObject())
            {
                access[entry.Name] = entry.Value.ValueKind == JsonValueKind.String ? entry.Value.GetString() ?? string.Empty : entry.Value.ToString();
            }
        }

        var rights = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        if (element.TryGetProperty("privilegeRights", out var pr) && pr.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in pr.EnumerateObject())
            {
                rights[entry.Name] = entry.Value.EnumerateArray().Select(a => a.GetString() ?? string.Empty).ToList();
            }
        }

        var registry = includeRegistry && element.TryGetProperty("registry", out var reg) ? ReadPolicyValues(reg) : new List<PolicyValue>();
        return new SecurityPolicyData(access, rights, registry);
    }

    public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids)
    {
        if (_auditPolicyError is { } error)
        {
            return Probed<IReadOnlyDictionary<string, int>>.Fail(error);
        }

        // like the real API, every asked subcategory is answered; one that the seed does not know is "No Auditing"
        return Probed<IReadOnlyDictionary<string, int>>.Ok(subcategoryGuids.ToDictionary(g => g, g => _audit.GetValueOrDefault(g, 0), StringComparer.OrdinalIgnoreCase));
    }

    public Probed<FirefoxPreferences> ReadFirefoxPreferences()
    {
        if (_firefox.ValueKind != JsonValueKind.Object)
        {
            return Probed<FirefoxPreferences>.Fail("Firefox is not installed in the simulation, or the seed has no firefoxPrefs.");
        }

        if (Text(_firefox, "error") is { } error)
        {
            return Probed<FirefoxPreferences>.Fail(error);
        }

        var directory = (Text(_firefox, "installDirectory") ?? @"C:\Program Files\Mozilla Firefox").TrimEnd('\\');
        var installation = new List<PrefEntry>();
        installation.AddRange(Prefs(_firefox, "defaults", PrefKind.Default, $@"{directory}\defaults\pref\local-settings.js"));
        var autoconfig = installation.LastOrDefault(e => e.Name == "general.config.filename")?.Value.Text;
        var cfgName = autoconfig ?? "mozilla.cfg";
        var cfg = $@"{directory}\{cfgName}";
        var hasAutoconfig = new[] { "lockPref", "pref", "defaultPref" }.Any(p => _firefox.TryGetProperty(p, out _));
        installation.AddRange(Prefs(_firefox, "defaultPref", PrefKind.Default, cfg));
        installation.AddRange(Prefs(_firefox, "pref", PrefKind.Autoconfig, cfg));
        installation.AddRange(Prefs(_firefox, "lockPref", PrefKind.Locked, cfg));
        var warnings = new List<string>();
        if (hasAutoconfig && autoconfig is null)
        {
            warnings.Add("The seed sets autoconfig values, but the default preferences name no autoconfig file (general.config.filename): Firefox does not read them.");
            installation.RemoveAll(e => e.File == cfg);
        }

        var profiles = new List<FirefoxProfile>();
        if (_firefox.TryGetProperty("profiles", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var profile in list.EnumerateArray())
            {
                var user = Text(profile, "user") ?? "S-1-5-21-1-2-3-1001";
                var name = Text(profile, "name") ?? "default";
                var file = $@"{FirefoxPreferenceReader.AppDataLabel}\Profiles\{name}\prefs.js";
                profiles.Add(new FirefoxProfile(user, name, file, Prefs(profile, "prefs", PrefKind.User, file), Text(profile, "error")));
            }
        }

        return Probed<FirefoxPreferences>.Ok(new FirefoxPreferences(directory, installation, profiles, autoconfig, warnings));
    }

    private static List<PrefEntry> Prefs(JsonElement parent, string property, PrefKind kind, string file)
    {
        var entries = new List<PrefEntry>();
        if (!parent.TryGetProperty(property, out var values) || values.ValueKind != JsonValueKind.Object)
        {
            return entries;
        }

        foreach (var entry in values.EnumerateObject())
        {
            var value = entry.Value.ValueKind switch
            {
                JsonValueKind.True => PrefValue.Of(true),
                JsonValueKind.False => PrefValue.Of(false),
                JsonValueKind.Number => PrefValue.Of(entry.Value.GetInt64()),
                JsonValueKind.String => PrefValue.Of(entry.Value.GetString() ?? string.Empty),
                _ => throw new InvalidDataException($"The Firefox preference '{entry.Name}' must be a boolean, a number or a text.")
            };
            entries.Add(new PrefEntry(entry.Name, value, kind, file));
        }

        return entries;
    }

    // ---------------------------------------------------------------- seed reading

    private static string KeyOfEntry(string entry)
    {
        var bar = entry.LastIndexOf('|');
        if (bar <= 0)
        {
            throw new InvalidDataException($"The registry entry '{entry}' must be written as \"key|value name\".");
        }

        return MachineSnapshot.KeyOf(entry[..bar], entry[(bar + 1)..]);
    }

    private static RegistryRead ToRead(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Object => TypedRead(value),
        JsonValueKind.Number => RegistryRead.Dword(value.GetInt64()),
        JsonValueKind.Array => new RegistryRead(RegistryReadState.Found, Text: string.Join("|", value.EnumerateArray().Select(e => e.GetString() ?? string.Empty)), Kind: "REG_MULTI_SZ"),
        JsonValueKind.Null => RegistryRead.NotFound,
        _ => RegistryRead.String(value.GetString() ?? string.Empty)
    };

    /// <summary>A value with its type, or one that could not be read.</summary>
    private static RegistryRead TypedRead(JsonElement value)
    {
        if (Text(value, "error") is { } error)
        {
            return RegistryRead.Failed(error);
        }

        var kind = Text(value, "kind") ?? throw new InvalidDataException("A registry value written as an object needs \"kind\" and \"value\", or \"error\".");
        if (!value.TryGetProperty("value", out var raw))
        {
            throw new InvalidDataException($"The registry value of kind {kind} has no \"value\".");
        }

        return kind.ToUpperInvariant() switch
        {
            "REG_DWORD" or "REG_QWORD" => new RegistryRead(RegistryReadState.Found, Number: raw.GetInt64(), Kind: kind.ToUpperInvariant()),
            "REG_MULTI_SZ" => new RegistryRead(RegistryReadState.Found, Text: string.Join("|", raw.EnumerateArray().Select(e => e.GetString() ?? string.Empty)), Kind: "REG_MULTI_SZ"),
            "REG_SZ" or "REG_EXPAND_SZ" or "REG_BINARY" => new RegistryRead(RegistryReadState.Found, Text: raw.GetString() ?? string.Empty, Kind: kind.ToUpperInvariant()),
            _ => throw new InvalidDataException($"Unknown registry type '{kind}'.")
        };
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? Int(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number ? value.GetInt32() : null;

    private static bool? Bool(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : null;
}
