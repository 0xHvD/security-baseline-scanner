using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Baseline.Core.Selection;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>How a setting is implemented: Group Policy, local policy, MDM, local setting, default or not determinable. The status and the score do not depend on it.</summary>
public class ImplementationTests : IDisposable
{
    private const string PolicyKey = @"software\\policies\\t";
    private const string Guid1 = "0cce9215-69ae-11d9-bed3-505054503030";
    private const string Sid = "S-1-5-21-1-2-3-1001";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "implementation-tests-" + Guid.NewGuid().ToString("N"));

    public ImplementationTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Registry(string id, string name = "V", string key = PolicyKey, string hive = "Machine", string expected = "1") =>
        $$"""{ "id": "{{id}}", "group": "Registry", "area": "A", "title": "t", "severity": "Medium", "operator": "eq", "expected": {{expected}}, "hive": "{{hive}}", "key": "{{key}}", "name": "{{name}}" }""";

    private static string Other(string id, string group, string name, string op, string expected, string extra = "") =>
        $$"""{ "id": "{{id}}", "group": "{{group}}", "area": "A", "title": "t", "severity": "Medium", "operator": "{{op}}", "expected": {{expected}}, "hive": "Machine", "key": "k", "name": "{{name}}"{{extra}} }""";

    private static LocalBaselineReport Run(string seed, params string[] settings) => Run(SimulatedMachineProbe.FromJson(seed), settings);

    private static LocalBaselineReport Run(IMachineProbe probe, params string[] settings)
    {
        var catalog = CollectorAndSelectionTests.Parse($$"""{ "catalogId": "t", "source": "s", "benchmark": "CIS Test", "settings": [ {{string.Join(",", settings)}} ] }""");
        var os = probe.GetOsInfo();
        var selected = Assert.Single(BaselineSelector.Select(os, new[] { catalog }, new SelectionRequest(BenchmarkChoice.Cis, 2, Array.Empty<LocalCatalog>())).Catalogs);
        var snapshot = MachineSnapshot.Collect(probe, os, selected.Settings);
        return LocalBaselineEngine.Evaluate(selected, snapshot, 2, null, new DateOnly(2026, 11, 20));
    }

    private static Implementation One(string seed, string setting) => Assert.IsType<Implementation>(Assert.Single(Run(seed, setting).Results).Implementation);

    private static string Gpo(string name, string registry, string id = "{8E3A5B21-4C7D-4F0A-9B1E-2D6F7A8C9E01}", string extra = "") =>
        $$"""{ "kind": "gpo", "name": "{{name}}", "id": "{{id}}", "link": "OU=Servers,DC=corp,DC=example,DC=com", "registry": { {{registry}} }{{extra}} }""";

    private static string Local(string registry) => $$"""{ "kind": "local", "registry": { {{registry}} } }""";

    private static string Seed(string registry, string layers = "", string policyExtra = "") =>
        $$"""{ "os": { "domain": "corp.example.com", "domainJoined": true }, "registry": { {{registry}} }, "policy": { "layers": [ {{layers}} ]{{policyExtra}} } }""";

    // ---------------------------------------------------------------- Group Policy and local policy

    [Fact]
    public void A_value_that_the_strongest_group_policy_object_sets_is_group_policy()
    {
        var implementation = One(Seed($"\"{PolicyKey}|V\": 1", Gpo("CIS Hardening", $"\"{PolicyKey}|V\": 1")), Registry("T1"));
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
        Assert.Equal(ImplementationConfidence.Confirmed, implementation.Confidence);
        Assert.Equal("policy-cache", implementation.Basis);
        Assert.Equal("CIS Hardening", implementation.Layer!.Name);
        Assert.Equal("{8E3A5B21-4C7D-4F0A-9B1E-2D6F7A8C9E01}", implementation.Layer.Id);
        Assert.Equal("OU=Servers,DC=corp,DC=example,DC=com", implementation.Layer.Link);
        Assert.Equal(1, implementation.Layer.Precedence);
        Assert.Empty(implementation.Overridden!);
    }

    [Fact]
    public void A_weaker_group_policy_object_with_another_value_is_listed_as_overridden()
    {
        var layers = string.Join(",", Gpo("Strong", $"\"{PolicyKey}|V\": 1"), Gpo("Weak", $"\"{PolicyKey}|V\": 0", "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}"));
        var implementation = One(Seed($"\"{PolicyKey}|V\": 1", layers), Registry("T1"));
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
        Assert.Equal("Strong", implementation.Layer!.Name);
        var overridden = Assert.Single(implementation.Overridden!);
        Assert.Equal("Weak", overridden.Layer.Name);
        Assert.Equal(2, overridden.Layer.Precedence);
        Assert.Equal("0", overridden.Value);
    }

    [Fact]
    public void The_value_decides_between_two_group_policy_objects_not_the_order_of_the_list()
    {
        // the list says "Strong" first, but the computer shows what "Weak" sets: the value in force is attributed to the one that sets it
        var layers = string.Join(",", Gpo("Strong", $"\"{PolicyKey}|V\": 1"), Gpo("Weak", $"\"{PolicyKey}|V\": 0", "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}"));
        var implementation = One(Seed($"\"{PolicyKey}|V\": 0", layers), Registry("T1"));
        Assert.Equal("Weak", implementation.Layer!.Name);
        Assert.Equal("Strong", Assert.Single(implementation.Overridden!).Layer.Name);
    }

    [Fact]
    public void A_value_that_only_the_local_group_policy_sets_is_local_policy()
    {
        var implementation = One(Seed($"\"{PolicyKey}|V\": 1", Local($"\"{PolicyKey}|V\": 1")), Registry("T1"));
        Assert.Equal(ImplementationKind.LocalPolicy, implementation.Kind);
        Assert.Equal(ImplementationConfidence.Confirmed, implementation.Confidence);
        Assert.Equal("local-gpo", implementation.Basis);
        Assert.Equal("local-gpo", implementation.Layer!.Kind);
    }

    [Fact]
    public void A_group_policy_object_wins_over_the_local_group_policy()
    {
        var layers = string.Join(",", Gpo("Domain", $"\"{PolicyKey}|V\": 1"), Local($"\"{PolicyKey}|V\": 0"));
        var implementation = One(Seed($"\"{PolicyKey}|V\": 1", layers), Registry("T1"));
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
        Assert.Equal("local-gpo", Assert.Single(implementation.Overridden!).Layer.Kind);
    }

    // ---------------------------------------------------------------- local setting, default, MDM

    [Fact]
    public void A_policy_value_that_no_source_claims_is_a_local_setting()
    {
        var implementation = One(Seed($"\"{PolicyKey}|V\": 1", Gpo("Other", $"\"{PolicyKey}|Else\": 1")), Registry("T1"));
        Assert.Equal(ImplementationKind.LocalSetting, implementation.Kind);
        Assert.Equal(ImplementationConfidence.Inferred, implementation.Confidence);
        Assert.Equal("no-policy-claims", implementation.Basis);
        Assert.Null(implementation.Layer);
    }

    [Fact]
    public void A_value_that_differs_from_the_policy_is_a_local_setting_and_names_the_policy()
    {
        var implementation = One(Seed($"\"{PolicyKey}|V\": 0", Gpo("CIS Hardening", $"\"{PolicyKey}|V\": 1")), Registry("T1"));
        Assert.Equal(ImplementationKind.LocalSetting, implementation.Kind);
        Assert.Equal("differs-from-policy", implementation.Basis);
        Assert.Equal("CIS Hardening", Assert.Single(implementation.Overridden!).Layer.Name);
        Assert.Contains("CIS Hardening", implementation.Note);
    }

    [Fact]
    public void A_missing_value_is_the_default_whatever_the_status()
    {
        var report = Run(Seed(""), Registry("T1", "NoSuchValue"));
        var result = Assert.Single(report.Results);
        Assert.Equal(LocalStatus.NotConfigured, result.Status);
        Assert.Equal(ImplementationKind.Default, result.Implementation!.Kind);
        Assert.Equal("not-set", result.Implementation.Basis);
    }

    [Fact]
    public void A_value_outside_the_policy_keys_that_equals_the_windows_default_is_the_default()
    {
        // NoLMHash is 1 by default (Resources/gpo-baseline-defaults.json)
        var setting = Registry("T1", "NoLMHash", @"system\\currentcontrolset\\control\\lsa");
        Assert.Equal(ImplementationKind.Default, One(Seed("\"system\\\\currentcontrolset\\\\control\\\\lsa|NoLMHash\": 1"), setting).Kind);
        Assert.Equal(ImplementationKind.LocalSetting, One(Seed("\"system\\\\currentcontrolset\\\\control\\\\lsa|NoLMHash\": 0"), setting).Kind);
    }

    [Fact]
    public void A_deleting_policy_leaves_the_setting_at_its_default()
    {
        var implementation = One(Seed("", Gpo("Cleaner", $"\"{PolicyKey}|V\": null")), Registry("T1"));
        Assert.Equal(ImplementationKind.Default, implementation.Kind);
        Assert.Contains("Cleaner", implementation.Note);
    }

    [Fact]
    public void A_policy_that_defines_a_missing_value_is_not_in_force_and_not_a_default()
    {
        var implementation = One(Seed("", Gpo("Waiting", $"\"{PolicyKey}|V\": 1")), Registry("T1"));
        Assert.Equal(ImplementationKind.Unknown, implementation.Kind);
        Assert.Equal("policy-not-in-force", implementation.Basis);
    }

    [Fact]
    public void An_unclaimed_policy_value_on_a_managed_computer_is_mdm_and_a_claimed_one_is_not()
    {
        const string mdm = ", \"mdm\": { \"enrolled\": true, \"provider\": \"MS DM Server\" }";
        var unclaimed = One(Seed($"\"{PolicyKey}|V\": 1", "", mdm), Registry("T1"));
        Assert.Equal(ImplementationKind.Mdm, unclaimed.Kind);
        Assert.Equal(ImplementationConfidence.Inferred, unclaimed.Confidence);
        Assert.Equal("mdm-enrollment", unclaimed.Basis);
        Assert.Contains("MS DM Server", unclaimed.Note);

        Assert.Equal(ImplementationKind.GroupPolicy, One(Seed($"\"{PolicyKey}|V\": 1", Gpo("Domain", $"\"{PolicyKey}|V\": 1"), mdm), Registry("T1")).Kind);
        Assert.Equal(ImplementationKind.LocalSetting, One(Seed($"\"{PolicyKey}|V\": 1", ""), Registry("T1")).Kind);
    }

    [Fact]
    public void A_value_outside_the_policy_keys_stays_a_local_setting_on_a_managed_computer_with_a_hint()
    {
        const string mdm = ", \"mdm\": { \"enrolled\": true }";
        var implementation = One(Seed("\"software\\\\x|V\": 1", "", mdm), Registry("T1", "V", @"software\\x"));
        Assert.Equal(ImplementationKind.LocalSetting, implementation.Kind);
        Assert.Contains("MDM", implementation.Note);
    }

    // ---------------------------------------------------------------- not determinable

    [Fact]
    public void A_value_that_cannot_be_read_has_no_determinable_source()
    {
        var result = Assert.Single(Run(new RegistryFailsProbe(), Registry("T1")).Results);
        Assert.Equal(LocalStatus.NotAssessable, result.Status);
        Assert.Equal(ImplementationKind.Unknown, result.Implementation!.Kind);
        Assert.Equal("value-not-readable", result.Implementation.Basis);
    }

    [Fact]
    public void When_the_sources_cannot_be_read_a_missing_value_is_still_the_default_and_a_present_one_is_unknown()
    {
        var unavailable = ", \"unavailable\": \"access denied\"";
        var present = One(Seed($"\"{PolicyKey}|V\": 1", "", unavailable), Registry("T1"));
        Assert.Equal(ImplementationKind.Unknown, present.Kind);
        Assert.Equal("policy-sources-not-readable", present.Basis);
        Assert.Equal(ImplementationKind.Default, One(Seed("", "", unavailable), Registry("T1")).Kind);
    }

    [Fact]
    public void A_probe_that_reads_no_sources_leaves_every_setting_unknown_and_the_status_alone()
    {
        var result = Assert.Single(Run(new RegistryOnlyProbe(), Registry("T1")).Results);
        Assert.Equal(LocalStatus.Compliant, result.Status);
        Assert.Equal(ImplementationKind.Unknown, result.Implementation!.Kind);
    }

    [Fact]
    public void An_unreadable_group_policy_object_turns_the_absence_of_a_claim_into_unknown_but_not_a_found_claim()
    {
        const string incomplete = ", \"incomplete\": \"The cached policy files of 'Broken' were not found.\"";
        var unclaimed = One(Seed($"\"{PolicyKey}|V\": 1", "", incomplete), Registry("T1"));
        Assert.Equal(ImplementationKind.Unknown, unclaimed.Kind);
        Assert.Equal("policy-sources-incomplete", unclaimed.Basis);
        Assert.Contains("Broken", unclaimed.Note);

        var claimed = One(Seed($"\"{PolicyKey}|V\": 1", Gpo("Readable", $"\"{PolicyKey}|V\": 1"), incomplete), Registry("T1"));
        Assert.Equal(ImplementationKind.GroupPolicy, claimed.Kind);
    }

    // ---------------------------------------------------------------- security policy, user rights, audit, user settings

    [Fact]
    public void An_account_policy_that_a_group_policy_object_sets_is_group_policy()
    {
        var layers = Gpo("Password policy", "", extra: ", \"systemAccess\": { \"MinimumPasswordLength\": \"14\" }");
        var implementation = One($$"""{ "systemAccess": { "MinimumPasswordLength": "14" }, "policy": { "layers": [ {{layers}} ] } }""", Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"));
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
        Assert.Equal("Password policy", implementation.Layer!.Name);
    }

    [Fact]
    public void An_account_policy_in_the_local_security_policy_only_is_not_attributed_without_a_known_default()
    {
        // the local security policy lists every setting, also those that nobody changed
        var implementation = One("""{ "systemAccess": { "MinimumPasswordLength": "8" }, "policy": { "localSecurityPolicy": { "systemAccess": { "MinimumPasswordLength": "8" } } } }""",
            Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"));
        Assert.Equal(ImplementationKind.Unknown, implementation.Kind);
        Assert.Equal("local-security-policy", implementation.Basis);
    }

    [Fact]
    public void A_registry_security_option_in_the_local_security_policy_is_the_default_when_it_equals_the_windows_default_and_local_policy_when_it_does_not()
    {
        var setting = Registry("T1", "NoLMHash", @"system\\currentcontrolset\\control\\lsa");
        string Seed(int value) => $$"""{ "registry": { "system\\currentcontrolset\\control\\lsa|NoLMHash": {{value}} }, "policy": { "localSecurityPolicy": { "registry": { "system\\currentcontrolset\\control\\lsa|NoLMHash": {{value}} } } } }""";
        Assert.Equal(ImplementationKind.Default, One(Seed(1), setting).Kind);
        var local = One(Seed(0), setting);
        Assert.Equal(ImplementationKind.LocalPolicy, local.Kind);
        Assert.Equal(ImplementationConfidence.Inferred, local.Confidence);
        Assert.Equal("local-security-policy", local.Layer!.Kind);
    }

    [Fact]
    public void User_rights_are_compared_as_sets_of_accounts_and_names_count_as_their_sids()
    {
        var setting = Other("T1", "UserRight", "SeNetworkLogonRight", "accountsExactly", "[\"S-1-5-32-544\", \"S-1-5-11\"]");
        var layer = Gpo("Rights", "", extra: ", \"privilegeRights\": { \"SeNetworkLogonRight\": [\"Authenticated Users\", \"Administrators\"] }");
        var implementation = One($$"""{ "privilegeRights": { "SeNetworkLogonRight": ["S-1-5-32-544", "S-1-5-11"] }, "policy": { "layers": [ {{layer}} ] } }""", setting);
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
    }

    [Fact]
    public void A_policy_that_grants_a_right_to_nobody_is_group_policy_although_the_export_has_no_line()
    {
        var setting = Other("T1", "UserRight", "SeTrustedCredManAccessPrivilege", "accountsExactly", "[]");
        var layer = Gpo("Rights", "", extra: ", \"privilegeRights\": { \"SeTrustedCredManAccessPrivilege\": [] }");
        Assert.Equal(ImplementationKind.GroupPolicy, One($$"""{ "policy": { "layers": [ {{layer}} ] } }""", setting).Kind);
        Assert.Equal(ImplementationKind.Default, One("{ }", setting).Kind);
    }

    [Fact]
    public void An_audit_subcategory_is_group_policy_when_a_policy_sets_it_and_a_local_setting_or_the_default_when_not()
    {
        var setting = Other("T1", "AuditPolicy", "Logon", "auditFlags", "3", $$""", "subcategoryGuid": "{{Guid1}}" """);
        var layer = Gpo("Audit", "", extra: $$""", "audit": { "{{Guid1}}": 3 }""");
        Assert.Equal(ImplementationKind.GroupPolicy, One($$"""{ "audit": { "{{Guid1}}": 3 }, "policy": { "layers": [ {{layer}} ] } }""", setting).Kind);
        Assert.Equal(ImplementationKind.LocalSetting, One($$"""{ "audit": { "{{Guid1}}": 1 } }""", setting).Kind);
        Assert.Equal(ImplementationKind.Default, One("{ }", setting).Kind);
    }

    [Fact]
    public void A_user_setting_is_attributed_per_profile()
    {
        var setting = Registry("T1", "V", PolicyKey, "User");
        var userLayer = Gpo("User policy", $"\"{PolicyKey}|V\": 1");
        var implementation = One($$"""{ "userRegistry": { "{{Sid}}": { "{{PolicyKey}}|V": 1 } }, "policy": { "userLayers": { "{{Sid}}": [ {{userLayer}} ] } } }""", setting);
        Assert.Equal(ImplementationKind.GroupPolicy, implementation.Kind);
        Assert.Equal("User policy", implementation.Layer!.Name);

        // the same value without a user policy: nobody claims it
        Assert.Equal(ImplementationKind.LocalSetting, One($$"""{ "userRegistry": { "{{Sid}}": { "{{PolicyKey}}|V": 1 } } }""", setting).Kind);
    }

    [Fact]
    public void Settings_that_are_not_assessed_have_no_implementation()
    {
        var report = Run(Seed(""), Other("T1", "Registry", "V", "eq", "1", """, "automated": false"""), Registry("T2", "V", PolicyKey, "Machine", "1").Replace("\"id\": \"T2\"", "\"id\": \"T2\", \"condition\": \"Role installed\""));
        Assert.All(report.Results, r => Assert.Null(r.Implementation));
    }

    // ---------------------------------------------------------------- the score does not depend on it

    [Fact]
    public void The_implementation_does_not_change_status_or_score()
    {
        var registry = $"\"{PolicyKey}|A\": 1, \"{PolicyKey}|B\": 0, \"{PolicyKey}|C\": 1";
        var settings = new[] { Registry("T1", "A"), Registry("T2", "B"), Registry("T3", "C"), Registry("T4", "Missing") };
        var withoutSources = Run(Seed(registry), settings);
        var withSources = Run(Seed(registry, Gpo("G", $"\"{PolicyKey}|A\": 1, \"{PolicyKey}|B\": 0"), ", \"mdm\": { \"enrolled\": true }"), settings);
        var unreadable = Run(Seed(registry, "", ", \"unavailable\": \"denied\""), settings);

        Assert.Equal(withoutSources.Results.Select(r => r.Status), withSources.Results.Select(r => r.Status));
        Assert.Equal(withoutSources.Results.Select(r => r.Status), unreadable.Results.Select(r => r.Status));
        foreach (var report in new[] { withSources, unreadable })
        {
            Assert.Equal((withoutSources.Summary.CompliancePercent, withoutSources.Summary.WeightedCompliancePercent, withoutSources.Summary.Grade, withoutSources.Summary.Coverage),
                (report.Summary.CompliancePercent, report.Summary.WeightedCompliancePercent, report.Summary.Grade, report.Summary.Coverage));
        }
    }

    [Fact]
    public void The_summary_counts_the_settings_by_implementation()
    {
        var layers = Gpo("G", $"\"{PolicyKey}|A\": 1");
        var report = Run(Seed($"\"{PolicyKey}|A\": 1, \"{PolicyKey}|B\": 1", layers), Registry("T1", "A"), Registry("T2", "B"), Registry("T3", "Missing"));
        var by = report.Summary.ByImplementation;
        Assert.Equal(new[] { "groupPolicy", "localPolicy", "mdm", "localSetting", "default", "unknown" }, by.Keys);
        Assert.Equal((1, 0, 0, 1, 1, 0), (by["groupPolicy"], by["localPolicy"], by["mdm"], by["localSetting"], by["default"], by["unknown"]));
        Assert.Equal(3, by.Values.Sum());
        Assert.Equal(3, Assert.Single(report.Summary.Areas).ByImplementation.Values.Sum());
    }

    // ---------------------------------------------------------------- the findings file

    private async Task<JsonElement> ExportAsync(string seed, params string[] extraArgs)
    {
        var path = Path.Combine(_folder, "seed.json");
        File.WriteAllText(path, seed);
        var args = new[] { "--simulate", "--data-seed", path, "--output", Path.Combine(_folder, "out") }.Concat(extraArgs).ToArray();
        var exit = await new BaselineRunner(new StringWriter(), new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(args);
        Assert.True(exit is 0 or 3, $"exit code {exit}");
        using var document = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(_folder, "out.json").Single()));
        return document.RootElement.Clone();
    }

    /// <summary>The data of a setting in the file (<c>items[].setting</c>).</summary>
    private static JsonElement SettingOf(JsonElement root, string id) =>
        root.GetProperty("items").EnumerateArray().First(r => r.GetProperty("id").GetString() == id).GetProperty("setting");

    [Fact]
    public async Task The_findings_file_names_the_group_policy_object_and_lists_the_sources()
    {
        // CIS-2.3.11.7 is a registry setting of the built-in catalog; the simulated computer gets it from the Group Policy object
        var key = "system\\\\currentcontrolset\\\\control\\\\lsa";
        var layer = Gpo("CIS Hardening", $"\"{key}|LmCompatibilityLevel\": 5");
        var root = await ExportAsync($$"""{ "os": { "build": 20348, "domainJoined": true, "domain": "corp.example.com" }, "registry": { "{{key}}|LmCompatibilityLevel": 5 }, "policy": { "layers": [ {{layer}} ], "mdm": { "enrolled": false } } }""");

        Assert.Equal("4.0", root.GetProperty("metadata").GetProperty("schemaVersion").GetString());
        var implementation = SettingOf(root, "CIS-2.3.11.7").GetProperty("implementation");
        Assert.Equal("GroupPolicy", implementation.GetProperty("kind").GetString());
        Assert.Equal("confirmed", implementation.GetProperty("confidence").GetString());
        Assert.Equal("CIS Hardening", implementation.GetProperty("layer").GetProperty("name").GetString());
        Assert.Equal("OU=Servers,DC=corp,DC=example,DC=com", implementation.GetProperty("layer").GetProperty("link").GetString());

        var policy = root.GetProperty("scannerData").GetProperty("policy");
        Assert.True(policy.GetProperty("readable").GetBoolean());
        Assert.True(policy.GetProperty("complete").GetBoolean());
        Assert.Equal("merged", policy.GetProperty("securityPolicy").GetString());
        Assert.False(policy.GetProperty("mdm").GetProperty("enrolled").GetBoolean());
        Assert.Equal("CIS Hardening", Assert.Single(policy.GetProperty("appliedGpos").EnumerateArray()).GetProperty("layer").GetProperty("name").GetString());

        var summary = root.GetProperty("scannerData").GetProperty("summary").GetProperty("byImplementation");
        Assert.Equal(1, summary.GetProperty("groupPolicy").GetInt32());
        Assert.All(root.GetProperty("areas").EnumerateArray(), a => Assert.True(a.TryGetProperty("byImplementation", out _)));
    }

    [Fact]
    public async Task The_findings_file_follows_the_schema_for_the_implementation()
    {
        var root = await ExportAsync("""{ "os": { "build": 20348 }, "policy": { "mdm": { "enrolled": true, "provider": "MS DM Server" } } }""");
        // format 4.0: the data of a setting ($defs/baselineSetting, items[].setting) and of the scanner ($defs/baselineScannerData, scannerData)
        var definitions = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json"))).RootElement.GetProperty("$defs");
        var implementationSchema = definitions.GetProperty("baselineSetting").GetProperty("properties").GetProperty("implementation");
        var kinds = implementationSchema.GetProperty("properties").GetProperty("kind").GetProperty("enum").EnumerateArray().Select(e => e.GetString()).ToList();
        var confidences = implementationSchema.GetProperty("properties").GetProperty("confidence").GetProperty("enum").EnumerateArray().Select(e => e.GetString()).ToList();
        var required = implementationSchema.GetProperty("required").EnumerateArray().Select(e => e.GetString()!).ToList();
        var policyRequired = definitions.GetProperty("baselineScannerData").GetProperty("properties").GetProperty("policy").GetProperty("required").EnumerateArray().Select(e => e.GetString()!).ToList();
        var byImplementation = definitions.GetProperty("byImplementation").GetProperty("required").EnumerateArray().Select(e => e.GetString()!).ToList();
        var kindLabels = definitions.GetProperty("baselineSecurityScanner").GetProperty("properties").GetProperty("reportContent").GetProperty("properties")
            .GetProperty("implementationKinds").GetProperty("required").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Equal(kinds, kindLabels);

        var withImplementation = 0;
        foreach (var item in root.GetProperty("items").EnumerateArray())
        {
            var implementation = item.GetProperty("setting").GetProperty("implementation");
            if (implementation.ValueKind == JsonValueKind.Null)
            {
                continue;
            }

            withImplementation++;
            Assert.All(required, name => Assert.True(implementation.TryGetProperty(name, out _), $"{item.GetProperty("id").GetString()} lacks {name}"));
            Assert.Contains(implementation.GetProperty("kind").GetString(), kinds);
            Assert.Contains(implementation.GetProperty("confidence").GetString(), confidences);
            Assert.True(root.GetProperty("reportContent").GetProperty("implementationKinds").TryGetProperty(implementation.GetProperty("kind").GetString()!, out _));
        }

        Assert.True(withImplementation > 0);
        var data = root.GetProperty("scannerData");
        Assert.All(policyRequired, name => Assert.True(data.GetProperty("policy").TryGetProperty(name, out _), $"scannerData.policy lacks {name}"));
        Assert.All(byImplementation, name => Assert.True(data.GetProperty("summary").GetProperty("byImplementation").TryGetProperty(name, out _), $"scannerData.summary.byImplementation lacks {name}"));
        Assert.Equal("MS DM Server", data.GetProperty("policy").GetProperty("mdm").GetProperty("provider").GetString());
    }

    [Fact]
    public async Task Anonymize_hides_the_names_links_and_ids_of_the_group_policy_objects()
    {
        var key = "system\\\\currentcontrolset\\\\control\\\\lsa";
        var layer = """{ "kind": "gpo", "name": "SECRET-GPO Finance Servers", "id": "{ABCDEF01-2345-6789-ABCD-EF0123456789}", "link": "OU=Finance,DC=secret,DC=example,DC=com", "registry": { "SYSTEM_KEY|LmCompatibilityLevel": 5 } }""".Replace("SYSTEM_KEY", key);
        var weak = """{ "kind": "gpo", "name": "SECRET-WEAK", "id": "{11111111-2345-6789-ABCD-EF0123456789}", "link": "DC=secret,DC=example,DC=com", "registry": { "SYSTEM_KEY|LmCompatibilityLevel": 3 } }""".Replace("SYSTEM_KEY", key);
        var root = await ExportAsync($$"""{ "os": { "build": 20348, "hostname": "HOST", "domain": "secret.example.com", "domainJoined": true }, "registry": { "{{key}}|LmCompatibilityLevel": 5 }, "policy": { "layers": [ {{layer}}, {{weak}} ] } }""", "--anonymize");
        var text = root.GetRawText();

        Assert.DoesNotContain("SECRET-GPO", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SECRET-WEAK", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DC=secret", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Finance", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ABCDEF01", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret.example.com", text, StringComparison.OrdinalIgnoreCase);

        var implementation = SettingOf(root, "CIS-2.3.11.7").GetProperty("implementation");
        Assert.Equal("GPO-1", implementation.GetProperty("layer").GetProperty("name").GetString());
        Assert.Equal(JsonValueKind.Null, implementation.GetProperty("layer").GetProperty("link").ValueKind);
        Assert.Equal("GPO-2", Assert.Single(implementation.GetProperty("overridden").EnumerateArray()).GetProperty("layer").GetProperty("name").GetString());
    }

    [Fact]
    public async Task A_merged_security_policy_that_could_not_be_read_is_said_in_the_findings_file()
    {
        var root = await ExportAsync("""{ "os": { "build": 20348 }, "systemAccess": { "MinimumPasswordLength": "14" }, "policy": { "securityPolicy": "localOnly" } }""");
        Assert.Equal("localOnly", root.GetProperty("scannerData").GetProperty("policy").GetProperty("securityPolicy").GetString());
        Assert.Contains(root.GetProperty("collection").GetProperty("warnings").EnumerateArray(), w => w.GetString()!.Contains("merged security policy could not be read"));
    }

    [Fact]
    public async Task The_console_shows_the_counts_and_the_diagnostics_show_the_sources()
    {
        var path = Path.Combine(_folder, "seed.json");
        var layer = Gpo("CIS Hardening", "\"software\\\\x|V\": 1");
        File.WriteAllText(path, $$"""{ "os": { "build": 20348, "domainJoined": true, "domain": "corp.example.com" }, "policy": { "layers": [ {{layer}} ], "mdm": { "enrolled": true, "provider": "MS DM Server" } } }""");

        var run = new StringWriter();
        await new BaselineRunner(run, new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(new[] { "--simulate", "--data-seed", path, "--output", Path.Combine(_folder, "out") });
        Assert.Contains("implemented by:", run.ToString());
        Assert.Contains("Group Policy,", run.ToString());

        var diagnostics = new StringWriter();
        await new BaselineRunner(diagnostics, new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(new[] { "--simulate", "--data-seed", path, "--diagnostics" });
        var text = diagnostics.ToString();
        Assert.Contains("Policy sources", text);
        Assert.Contains("1 Group Policy object(s)", text);
        Assert.Contains("MDM enrolled (MS DM Server)", text);
        Assert.Contains("CIS Hardening", text);
        Assert.Contains("Security policy", text);
    }

    // ---------------------------------------------------------------- probes

    /// <summary>Reads the registry as "found" and nothing else; the sources of the policy are not supported (the default of the interface).</summary>
    private sealed class RegistryOnlyProbe : IMachineProbe
    {
        public OsInfo GetOsInfo() => new() { Build = 20348, ProductType = "ServerNT" };

        public bool IsElevated() => true;

        public RegistryRead ReadRegistry(string key, string name) => RegistryRead.Dword(1);

        public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) => Array.Empty<UserRegistryRead>();

        public bool ServiceExists(string name) => false;

        public Probed<SecurityPolicyData> ReadSecurityPolicy() => Probed<SecurityPolicyData>.Fail("n/a");

        public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids) => Probed<IReadOnlyDictionary<string, int>>.Fail("n/a");
    }

    /// <summary>The registry cannot be read, the sources can.</summary>
    private sealed class RegistryFailsProbe : IMachineProbe
    {
        public OsInfo GetOsInfo() => new() { Build = 20348, ProductType = "ServerNT" };

        public bool IsElevated() => false;

        public RegistryRead ReadRegistry(string key, string name) => RegistryRead.Failed("access denied");

        public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) => Array.Empty<UserRegistryRead>();

        public bool ServiceExists(string name) => false;

        public Probed<SecurityPolicyData> ReadSecurityPolicy() => Probed<SecurityPolicyData>.Fail("n/a");

        public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids) => Probed<IReadOnlyDictionary<string, int>>.Fail("n/a");

        public Probed<PolicyLayerData> ReadPolicyLayers(IReadOnlyCollection<string> userSids) =>
            Probed<PolicyLayerData>.Ok(new PolicyLayerData(PolicyLayerScope.Empty, new Dictionary<string, PolicyLayerScope>(), MdmInfo.None, false, Array.Empty<string>()));
    }
}
