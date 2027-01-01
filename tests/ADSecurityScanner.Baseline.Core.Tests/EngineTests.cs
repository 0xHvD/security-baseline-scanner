using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Exceptions;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The engine: every kind of setting, the honesty rules and the score.</summary>
public class EngineTests
{
    private static string Registry(string id, string op, string expected, string name = "V", string key = @"software\\policies\\t", string severity = "Medium", string hive = "Machine", string extra = "") =>
        $$"""{ "id": "{{id}}", "group": "Registry", "area": "A", "title": "t", "severity": "{{severity}}", "operator": "{{op}}", "expected": {{expected}}, "hive": "{{hive}}", "key": "{{key}}", "name": "{{name}}"{{extra}} }""";

    private static string Other(string id, string group, string name, string op, string expected, string extra = "") =>
        $$"""{ "id": "{{id}}", "group": "{{group}}", "area": "A", "title": "t", "severity": "Medium", "operator": "{{op}}", "expected": {{expected}}, "hive": "Machine", "key": "k", "name": "{{name}}"{{extra}} }""";

    private static LocalBaselineReport Run(string seed, string[] settings, RiskExceptionList? exceptions = null)
    {
        var catalog = CollectorAndSelectionTests.Parse($$"""{ "catalogId": "t", "source": "s", "benchmark": "CIS Test", "settings": [ {{string.Join(",", settings)}} ] }""");
        var probe = SimulatedMachineProbe.FromJson(seed);
        var os = probe.GetOsInfo();
        var selected = Assert.Single(BaselineSelector.Select(os, new[] { catalog }, new SelectionRequest(BenchmarkChoice.Cis, 2, Array.Empty<LocalCatalog>())).Catalogs);
        var snapshot = MachineSnapshot.Collect(probe, os, selected.Settings);
        return LocalBaselineEngine.Evaluate(selected, snapshot, 2, exceptions, new DateOnly(2026, 11, 20));
    }

    [Fact]
    public void Legacy_audit_categories_of_windows_xp_are_read_from_secedit()
    {
        const string seed = """{ "eventAudit": { "AuditLogonEvents": 3, "AuditPolicyChange": 2, "AuditProcessTracking": 1 } }""";
        const string secedit = ", \"collector\": \"secedit\"";
        var report = Run(seed, new[]
        {
            Other("A1", "AuditPolicy", "AuditLogonEvents", "auditFlags", "1", secedit),
            Other("A2", "AuditPolicy", "AuditPolicyChange", "auditFlags", "1", secedit),
            Other("A3", "AuditPolicy", "AuditProcessTracking", "eq", "0", secedit),
            Other("A4", "AuditPolicy", "AuditSystemEvents", "auditFlags", "1", secedit)
        });
        var status = report.Results.ToDictionary(r => r.Setting.Id, r => r.Status);
        Assert.Equal(LocalStatus.Compliant, status["A1"]);    // success and failure include success
        Assert.Equal(LocalStatus.Deviates, status["A2"]);     // failure only
        Assert.Equal(LocalStatus.Deviates, status["A3"]);     // "No Auditing" means exactly 0
        Assert.Equal(LocalStatus.NotAssessable, status["A4"]); // not in the export: nothing can be said
        Assert.Equal("secedit [Event Audit]", report.Results.First().Source!.Path);
    }

    [Theory]
    [InlineData("MaximumPasswordAge", "le", "60", "-1", LocalStatus.Deviates)]            // -1: passwords never expire
    [InlineData("MaximumPasswordAge", "le", "60", "0", LocalStatus.Deviates)]
    [InlineData("MaximumPasswordAge", "le", "60", "42", LocalStatus.Compliant)]
    [InlineData("MinimumPasswordAge", "le", "1", "0", LocalStatus.Compliant)]             // 0 is no special value here
    [InlineData("LockoutDuration", "ge", "15", "-1", LocalStatus.Compliant)]              // -1: until an administrator unlocks the account
    [InlineData("LockoutDuration", "range:15-99999", "0", "-1", LocalStatus.Compliant)]
    [InlineData("LockoutDuration", "ge", "15", "5", LocalStatus.Deviates)]
    [InlineData("NewGuestName", "ne", "\"Guest\"", "Gast", LocalStatus.Deviates)]          // the default name of a German Windows
    [InlineData("NewGuestName", "ne", "\"Guest\"", "nobody7", LocalStatus.Compliant)]
    [InlineData("NewAdministratorName", "ne", "\"Administrator\"", "Administrateur", LocalStatus.Deviates)]
    public void Special_values_are_not_compared_as_plain_numbers_and_names(string name, string op, string expected, string actual, LocalStatus status)
    {
        var seed = $$"""{ "systemAccess": { "{{name}}": "{{actual}}" } }""";
        Assert.Equal(status, One(seed, Other("S1", "AccountPolicy", name, op, expected)).Status);
    }

    private static LocalResult One(string seed, string setting, RiskExceptionList? exceptions = null) => Assert.Single(Run(seed, new[] { setting }, exceptions).Results);

    // ---------------------------------------------------------------- registry

    [Theory]
    [InlineData("eq", "1", "1", LocalStatus.Compliant)]
    [InlineData("eq", "1", "0", LocalStatus.Deviates)]
    [InlineData("ge", "14", "20", LocalStatus.Compliant)]
    [InlineData("ge", "14", "8", LocalStatus.Deviates)]
    [InlineData("le", "900", "900", LocalStatus.Compliant)]
    [InlineData("le", "900", "901", LocalStatus.Deviates)]
    [InlineData("ne", "0", "1", LocalStatus.Compliant)]
    [InlineData("ne", "0", "0", LocalStatus.Deviates)]
    [InlineData("range:1-30", "0", "30", LocalStatus.Compliant)]
    [InlineData("range:1-30", "0", "0", LocalStatus.Deviates)]
    [InlineData("range:1-30", "0", "31", LocalStatus.Deviates)]
    public void Registry_values_are_compared_with_the_operator(string op, string expected, string actual, LocalStatus status)
    {
        var result = One($$"""{ "registry": { "software\\policies\\t|V": {{actual}} } }""", Registry("T1", op, expected));
        Assert.Equal(status, result.Status);
        Assert.Equal(actual, result.Actual);
        Assert.Equal("registry", result.Source!.Collector);
        Assert.Equal(@"HKLM\software\\policies\\t".Replace(@"\\", @"\"), result.Source.Path);
        Assert.Equal("REG_DWORD", result.Source.Type);
    }

    [Fact]
    public void One_of_and_contains_all_and_matches_are_understood()
    {
        var seed = """{ "registry": { "software\\policies\\t|A": 2, "software\\policies\\t|B": ["x", "y", "z"], "software\\policies\\t|C": "Admin-Group" } }""";
        var report = Run(seed, new[]
        {
            Registry("T1", "oneOf", "[1, 2]", "A"),
            Registry("T2", "oneOf", "[3, 4]", "A"),
            Registry("T3", "containsAll", "[\"x\", \"y\"]", "B"),
            Registry("T4", "containsAll", "[\"x\", \"q\"]", "B"),
            Registry("T5", "sameSet", "[\"z\", \"y\", \"x\"]", "B"),
            Registry("T6", "matches", "\"^admin\"", "C")
        });
        Assert.Equal(new[] { LocalStatus.Compliant, LocalStatus.Deviates, LocalStatus.Compliant, LocalStatus.Deviates, LocalStatus.Compliant, LocalStatus.Compliant }, report.Results.Select(r => r.Status));
    }

    [Fact]
    public void A_missing_value_is_not_configured_never_compliant()
    {
        var result = One("{}", Registry("T1", "eq", "1", "SomethingWithoutDefault"));
        Assert.Equal(LocalStatus.NotConfigured, result.Status);
        Assert.Equal("not configured", result.Actual);
    }

    [Fact]
    public void A_missing_value_meets_the_baseline_when_the_catalog_says_so_for_a_service_that_is_not_installed()
    {
        var setting = Registry("T1", "eq", "4", "Start", @"system\\currentcontrolset\\services\\xblauthmanager", extra: ", \"absentMeets\": true");
        var missing = One("{}", setting);
        Assert.Equal(LocalStatus.Compliant, missing.Status);
        Assert.Equal("not present", missing.Actual);
        Assert.Contains("not installed", missing.Note);
        Assert.Equal(LocalStatus.Deviates, One("""{ "registry": { "system\\currentcontrolset\\services\\xblauthmanager|Start": 3 } }""", setting).Status);
        Assert.Equal(LocalStatus.Compliant, One("""{ "registry": { "system\\currentcontrolset\\services\\xblauthmanager|Start": 4 } }""", setting).Status);
    }

    [Fact]
    public void A_missing_value_whose_windows_default_meets_the_baseline_is_default_compliant()
    {
        // NoLMHash is on by default since Windows Vista (see Resources/gpo-baseline-defaults.json)
        var result = One("{}", Registry("T1", "eq", "1", "NoLMHash", @"system\\currentcontrolset\\control\\lsa"));
        Assert.Equal(LocalStatus.DefaultCompliant, result.Status);
        Assert.Contains("Windows default", result.Actual);
    }

    [Fact]
    public void Not_configured_as_the_expectation_is_met_by_a_missing_value_and_violated_by_a_set_one()
    {
        Assert.Equal(LocalStatus.Compliant, One("{}", Registry("T1", "notConfigured", "0")).Status);
        Assert.Equal(LocalStatus.Deviates, One("""{ "registry": { "software\\policies\\t|V": 1 } }""", Registry("T1", "notConfigured", "0")).Status);
    }

    [Fact]
    public void A_value_that_cannot_be_read_is_not_assessable_and_not_compliant()
    {
        var catalog = CollectorAndSelectionTests.Parse($$"""{ "catalogId": "t", "source": "s", "benchmark": "CIS T", "settings": [ {{Registry("T1", "eq", "1")}} ] }""");
        var selected = Assert.Single(BaselineSelector.Select(new() { Build = 20348, ProductType = "ServerNT" }, new[] { catalog }, new SelectionRequest(BenchmarkChoice.Cis, 1, Array.Empty<LocalCatalog>())).Catalogs);
        var snapshot = MachineSnapshot.Collect(new DenyingProbe(), new() { Build = 20348, ProductType = "ServerNT" }, selected.Settings);
        var result = Assert.Single(LocalBaselineEngine.Evaluate(selected, snapshot, 1).Results);
        Assert.Equal(LocalStatus.NotAssessable, result.Status);
        Assert.Contains("denied", result.Note);
    }

    [Fact]
    public void The_firewall_state_is_read_where_the_firewall_keeps_it_when_no_policy_sets_it()
    {
        var setting = Registry("T1", "eq", "1", "EnableFirewall", @"software\\policies\\microsoft\\windowsfirewall\\privateprofile");
        var seed = """{ "registry": { "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\standardprofile|EnableFirewall": 1 } }""";
        var result = One(seed, setting);
        Assert.Equal(LocalStatus.Compliant, result.Status);
        Assert.Contains("firewallpolicy", result.Source!.Path);
        Assert.Contains("value in force", result.Source.Note);
        // a value that a policy sets wins
        var policySeed = """{ "registry": { "software\\policies\\microsoft\\windowsfirewall\\privateprofile|EnableFirewall": 0, "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\standardprofile|EnableFirewall": 1 } }""";
        Assert.Equal(LocalStatus.Deviates, One(policySeed, setting).Status);
    }

    [Fact]
    public void A_user_setting_is_judged_by_the_worst_loaded_profile()
    {
        var setting = Registry("T1", "eq", "1", "U", @"software\\policies\\u", hive: "User");
        var seed = """{ "userRegistry": { "S-1-5-21-1-2-3-1001": { "software\\policies\\u|U": 1 }, "S-1-5-21-1-2-3-1002": { "software\\policies\\u|U": 0 } } }""";
        var result = One(seed, setting);
        Assert.Equal(LocalStatus.Deviates, result.Status);
        Assert.Contains("1 of 2 loaded profiles", result.Actual);
        Assert.Contains("S-1-5-21-1-2-3-1002", result.Actual);
    }

    [Fact]
    public void A_user_setting_without_a_loaded_profile_is_not_assessable()
    {
        var result = One("{}", Registry("T1", "eq", "1", "U", @"software\\policies\\u", hive: "User"));
        Assert.Equal(LocalStatus.NotAssessable, result.Status);
        Assert.Contains("No user profile is loaded", result.Note);
    }

    // ---------------------------------------------------------------- security policy

    [Theory]
    [InlineData("14", LocalStatus.Compliant)]
    [InlineData("8", LocalStatus.Deviates)]
    public void Account_policy_comes_from_the_security_policy(string actual, LocalStatus status)
    {
        var result = One($$"""{ "systemAccess": { "MinimumPasswordLength": "{{actual}}" } }""", Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"));
        Assert.Equal(status, result.Status);
        Assert.Equal("secedit", result.Source!.Collector);
    }

    [Fact]
    public void Account_policy_of_a_domain_member_says_that_it_covers_local_accounts_only()
    {
        var result = One("""{ "os": { "domain": "corp.example.com" }, "systemAccess": { "MinimumPasswordLength": "14" } }""", Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"));
        Assert.Contains("local accounts", result.Note);
        // security options are not an account policy: no such note
        Assert.Null(One("""{ "os": { "domain": "corp.example.com" }, "systemAccess": { "EnableGuestAccount": "0" } }""", Other("T2", "SecurityOption", "EnableGuestAccount", "eq", "0")).Note);
    }

    [Fact]
    public void A_missing_account_policy_item_is_not_configured()
    {
        Assert.Equal(LocalStatus.NotConfigured, One("{}", Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14")).Status);
    }

    [Fact]
    public void An_unreadable_security_policy_makes_account_policy_and_user_rights_not_assessable()
    {
        var seed = """{ "securityPolicyError": "access denied" }""";
        var report = Run(seed, new[] { Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"), Other("T2", "UserRight", "SeTrustedCredManAccessPrivilege", "accountsExactly", "[]") });
        Assert.All(report.Results, r => Assert.Equal(LocalStatus.NotAssessable, r.Status));
        Assert.All(report.Results, r => Assert.Contains("access denied", r.Note));
    }

    [Fact]
    public void A_user_right_that_no_account_holds_is_not_in_the_export_and_means_no_accounts()
    {
        Assert.Equal(LocalStatus.Compliant, One("{ }", Other("T1", "UserRight", "SeTrustedCredManAccessPrivilege", "accountsExactly", "[]")).Status);
        var result = One("""{ "privilegeRights": { "SeTrustedCredManAccessPrivilege": ["S-1-5-32-544"] } }""", Other("T1", "UserRight", "SeTrustedCredManAccessPrivilege", "accountsExactly", "[]"));
        Assert.Equal(LocalStatus.Deviates, result.Status);
        Assert.Contains("unexpected: Administrators", result.Actual);
    }

    [Fact]
    public void A_user_right_to_include_allows_further_accounts_but_not_a_missing_one()
    {
        var setting = Other("T1", "UserRight", "SeDenyNetworkLogonRight", "accountsInclude", """["S-1-5-32-546", "S-1-5-113"]""");
        Assert.Equal(LocalStatus.Compliant, One("""{ "privilegeRights": { "SeDenyNetworkLogonRight": ["S-1-5-32-546", "S-1-5-113", "S-1-5-32-555"] } }""", setting).Status);
        var missing = One("""{ "privilegeRights": { "SeDenyNetworkLogonRight": ["S-1-5-32-546"] } }""", setting);
        Assert.Equal(LocalStatus.Deviates, missing.Status);
        Assert.Contains("missing: ", missing.Actual);
        Assert.StartsWith("at least ", missing.Expected);
    }

    [Fact]
    public void User_rights_name_missing_and_unexpected_accounts()
    {
        var setting = Other("T1", "UserRight", "SeNetworkLogonRight", "accountsExactly", "[\"S-1-5-32-544\", \"S-1-5-11\"]");
        var ok = One("""{ "privilegeRights": { "SeNetworkLogonRight": ["S-1-5-11", "S-1-5-32-544"] } }""", setting);
        Assert.Equal(LocalStatus.Compliant, ok.Status);
        var bad = One("""{ "privilegeRights": { "SeNetworkLogonRight": ["S-1-5-32-544", "S-1-1-0"] } }""", setting);
        Assert.Equal(LocalStatus.Deviates, bad.Status);
        Assert.Contains("unexpected: Everyone", bad.Actual);
        Assert.Contains("missing: Authenticated Users", bad.Actual);
    }

    [Fact]
    public void Enterprise_domain_controllers_are_accepted_on_a_domain_controller_only()
    {
        var setting = Other("T1", "UserRight", "SeNetworkLogonRight", "accountsExactly", "[\"S-1-5-32-544\"]");
        var seed = """{ "os": { "productType": "%TYPE%" }, "privilegeRights": { "SeNetworkLogonRight": ["S-1-5-32-544", "S-1-5-9"] } }""";
        Assert.Equal(LocalStatus.Compliant, One(seed.Replace("%TYPE%", "LanmanNT"), setting).Status);
        Assert.Equal(LocalStatus.Deviates, One(seed.Replace("%TYPE%", "ServerNT"), setting).Status);
    }

    // ---------------------------------------------------------------- audit policy

    [Theory]
    [InlineData(3, LocalStatus.Compliant)]
    [InlineData(1, LocalStatus.Deviates)]
    [InlineData(0, LocalStatus.Deviates)]
    public void Audit_policy_needs_all_wanted_flags(int actual, LocalStatus status)
    {
        var guid = "0cce923f-69ae-11d9-bed3-505054503030";
        var result = One($$"""{ "audit": { "{{guid}}": {{actual}} } }""", Other("T1", "AuditPolicy", "Credential Validation", "auditFlags", "3", $$""", "subcategoryGuid": "{{guid}}" """));
        Assert.Equal(status, result.Status);
        Assert.Equal("auditpol", result.Source!.Collector);
    }

    [Fact]
    public void Audit_policy_without_any_guid_is_not_assessable_and_says_why()
    {
        var result = One("{ }", Other("T1", "AuditPolicy", "Some Unknown Subcategory", "auditFlags", "3"));
        Assert.Equal(LocalStatus.NotAssessable, result.Status);
        Assert.Contains("no GUID", result.Note);
    }

    [Fact]
    public void Audit_subcategories_without_guid_in_the_catalog_are_found_by_name()
    {
        var result = One("""{ "audit": { "0cce9213-69ae-11d9-bed3-505054503030": 3 } }""", Other("T1", "AuditPolicy", "Ipsec Driver", "auditFlags", "3"));
        Assert.Equal(LocalStatus.Compliant, result.Status);
    }

    [Fact]
    public void An_unreadable_audit_policy_is_not_assessable()
    {
        var result = One("""{ "auditPolicyError": "privilege missing" }""", Other("T1", "AuditPolicy", "Credential Validation", "auditFlags", "3", """, "subcategoryGuid": "0cce923f-69ae-11d9-bed3-505054503030" """));
        Assert.Equal(LocalStatus.NotAssessable, result.Status);
    }

    // ---------------------------------------------------------------- conditions, manual, exceptions

    [Fact]
    public void A_role_variant_is_not_applicable_when_the_role_is_not_installed_and_assessed_when_it_is()
    {
        var setting = Registry("T1", "eq", "1", extra: ", \"condition\": \"IIS Role installed\"");
        var without = One("{ }", setting);
        Assert.Equal(LocalStatus.NotApplicable, without.Status);
        var with = One("""{ "services": ["w3svc"], "registry": { "software\\policies\\t|V": 1 } }""", setting);
        Assert.Equal(LocalStatus.Compliant, with.Status);
    }

    [Theory]
    [InlineData(true, LocalStatus.Compliant, LocalStatus.NotApplicable)]
    [InlineData(false, LocalStatus.NotApplicable, LocalStatus.Deviates)]
    public void The_variants_for_computers_in_and_outside_a_domain_are_decided_by_the_domain_membership(bool joined, LocalStatus inDomain, LocalStatus outside)
    {
        var seed = $$"""{ "os": { "domainJoined": {{(joined ? "true" : "false")}} }, "registry": { "software\\policies\\t|V": 0 } }""";
        var report = Run(seed, new[]
        {
            Registry("T1A", "eq", "0", extra: ", \"condition\": \"Domain-joined\""),
            Registry("T1B", "eq", "1", extra: ", \"condition\": \"Not domain-joined\"")
        });
        Assert.Equal(new[] { inDomain, outside }, report.Results.Select(r => r.Status));
    }

    [Fact]
    public void A_condition_that_is_not_understood_is_not_assessable()
    {
        Assert.Equal(LocalStatus.NotAssessable, One("{ }", Registry("T1", "eq", "1", extra: ", \"condition\": \"Exotic Role installed\"")).Status);
    }

    [Fact]
    public void A_recommendation_that_is_not_automatic_is_manual()
    {
        var result = One("{ }", Registry("T1", "eq", "1", extra: ", \"automated\": false"));
        Assert.Equal(LocalStatus.Manual, result.Status);
    }

    [Fact]
    public void An_accepted_risk_turns_a_deviation_into_accepted_and_leaves_compliant_settings_alone()
    {
        var exceptions = new RiskExceptionList(new[] { new RiskException { SettingId = "T1", Reason = "legacy application", Owner = "IT", Expires = new DateOnly(2027, 1, 1) } });
        var report = Run("""{ "registry": { "software\\policies\\t|V": 0, "software\\policies\\t|W": 1 } }""", new[] { Registry("T1", "eq", "1"), Registry("T2", "eq", "1", "W") }, exceptions);
        Assert.Equal(LocalStatus.Accepted, report.Results[0].Status);
        Assert.Contains("legacy application", report.Results[0].Note);
        Assert.Equal(LocalStatus.Compliant, report.Results[1].Status);
    }

    [Fact]
    public void An_expired_exception_is_not_in_force()
    {
        var exceptions = new RiskExceptionList(new[] { new RiskException { SettingId = "T1", Reason = "old", Expires = new DateOnly(2026, 1, 1) } });
        Assert.Equal(LocalStatus.Deviates, One("""{ "registry": { "software\\policies\\t|V": 0 } }""", Registry("T1", "eq", "1"), exceptions).Status);
    }

    // ---------------------------------------------------------------- summary

    [Fact]
    public void The_summary_counts_scores_and_grades()
    {
        // compliant (high), compliant (medium), deviates (high), not configured (low), manual, not applicable
        var report = Run("""{ "registry": { "software\\policies\\t|A": 1, "software\\policies\\t|B": 1, "software\\policies\\t|C": 0 } }""", new[]
        {
            Registry("T1", "eq", "1", "A", severity: "High"),
            Registry("T2", "eq", "1", "B", severity: "Medium"),
            Registry("T3", "eq", "1", "C", severity: "High"),
            Registry("T4", "eq", "1", "D", severity: "Low"),
            Registry("T5", "eq", "1", "E", extra: ", \"automated\": false"),
            Registry("T6", "eq", "1", "F", extra: ", \"condition\": \"IIS Role installed\"")
        });
        var s = report.Summary;
        Assert.Equal(6, s.Total);
        Assert.Equal((2, 1, 1, 1, 1), (s.Compliant, s.Deviates, s.NotConfigured, s.Manual, s.NotApplicable));
        Assert.Equal(4, s.Assessed);
        Assert.Equal(50, s.CompliancePercent);                       // 2 of 4
        Assert.Equal(56, s.WeightedCompliancePercent);                // weights 3+2 of 3+2+3+1: 5 of 9 = 55.6, rounded
        Assert.Equal(100, s.Coverage);
        Assert.Equal("D", s.Grade);                                   // 56: A from 90, B 80, C 70, D 50 (the scale of the directory scanners)
        Assert.Equal(1, s.DeviatesBySeverity["high"]);
    }

    [Fact]
    public void Too_little_readable_gives_no_grade()
    {
        var report = Run("""{ "securityPolicyError": "denied" }""", new[]
        {
            Other("T1", "AccountPolicy", "MinimumPasswordLength", "ge", "14"),
            Other("T2", "AccountPolicy", "PasswordHistorySize", "ge", "24"),
            Other("T3", "AccountPolicy", "MinimumPasswordAge", "ge", "1"),
            Registry("T4", "eq", "1")
        });
        Assert.Equal(25, report.Summary.Coverage);   // only the registry setting could be assessed
        Assert.Equal("N/A", report.Summary.Grade);
    }

    [Fact]
    public void A_perfect_computer_gets_grade_a()
    {
        var report = Run("""{ "registry": { "software\\policies\\t|A": 1 } }""", new[] { Registry("T1", "eq", "1", "A") });
        Assert.Equal(100, report.Summary.CompliancePercent);
        Assert.Equal("A", report.Summary.Grade);
    }

    [Fact]
    public void Areas_are_summarised_separately()
    {
        var report = Run("""{ "registry": { "software\\policies\\t|A": 1 } }""", new[] { Registry("T1", "eq", "1", "A"), Registry("T2", "eq", "1", "B") });
        var area = Assert.Single(report.Summary.Areas);
        Assert.Equal((2, 1, 0, 50), (area.Assessed, area.Compliant, area.Deviates, area.CompliancePercent));
    }

    private sealed class DenyingProbe : IMachineProbe
    {
        public ADSecurityScanner.Baseline.Core.Models.OsInfo GetOsInfo() => new() { Build = 20348, ProductType = "ServerNT" };

        public bool IsElevated() => false;

        public RegistryRead ReadRegistry(string key, string name) => RegistryRead.Failed("access denied");

        public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) => Array.Empty<UserRegistryRead>();

        public bool ServiceExists(string name) => false;

        public Probed<SecurityPolicyData> ReadSecurityPolicy() => Probed<SecurityPolicyData>.Fail("access denied");

        public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids) => Probed<IReadOnlyDictionary<string, int>>.Fail("access denied");
    }
}
