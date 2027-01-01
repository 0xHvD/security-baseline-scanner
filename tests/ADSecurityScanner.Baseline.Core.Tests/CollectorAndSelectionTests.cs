using System.Text;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Operating system detection, the secedit parser, the role conditions and the choice of catalog and settings.</summary>
public class CollectorAndSelectionTests
{
    // ---------------------------------------------------------------- operating system

    [Theory]
    [InlineData(19045, "WinNT", "win10")]
    [InlineData(7601, "WinNT", "win7")]
    [InlineData(7600, "WinNT", "win7")]
    [InlineData(9600, "WinNT", "win81")]
    [InlineData(2600, "WinNT", "winxp")]
    [InlineData(3790, "WinNT", "winxp")]
    [InlineData(22000, "WinNT", "win11")]
    [InlineData(22631, "WinNT", "win11")]
    [InlineData(26100, "WinNT", "win11")]
    [InlineData(17763, "ServerNT", "server2019")]
    [InlineData(19042, "WinNT", "win10")]
    [InlineData(19042, "ServerNT", "server20h2")]
    [InlineData(19042, "LanmanNT", "server20h2")]
    [InlineData(20348, "ServerNT", "server2022")]
    [InlineData(20348, "LanmanNT", "server2022")]
    [InlineData(26100, "ServerNT", "server2025")]
    [InlineData(26100, "LanmanNT", "server2025")]
    public void Operating_system_is_identified_by_build_and_product_type(int build, string productType, string expected) =>
        Assert.Equal(expected, OsReleases.Identify(build, productType));

    [Fact]
    public void Server_2003_is_not_windows_xp_and_old_systems_are_out_of_support()
    {
        Assert.Null(OsReleases.Identify(3790, "ServerNT"));
        // Windows Server 2012 R2 has the build of Windows 8.1
        Assert.Null(OsReleases.Identify(9600, "ServerNT"));
        Assert.True(OsReleases.IsOutOfSupport("win81"));
        Assert.Equal(new DateOnly(2023, 1, 10), OsReleases.EndOfSupport("win81"));
        Assert.Equal("Windows 8.1", OsReleases.Title("win81"));
        Assert.True(OsReleases.IsOutOfSupport("win7"));
        Assert.True(OsReleases.IsOutOfSupport("winxp"));
        Assert.False(OsReleases.IsOutOfSupport("win10"));
        Assert.Equal(new DateOnly(2014, 4, 8), OsReleases.EndOfSupport("winxp"));
        Assert.Equal("Windows 7", OsReleases.Title("win7"));
    }

    [Fact]
    public void Secedit_event_audit_section_is_read()
    {
        var data = SecEditParser.Parse("[Event Audit]\r\nAuditSystemEvents = 1\r\nAuditLogonEvents = 3\r\nAuditProcessTracking = 0\r\n[System Access]\r\nMinimumPasswordLength = 8\r\n");
        Assert.Equal(3, data.EventAudit!["auditlogonevents"]);
        Assert.Equal(0, data.EventAudit["AuditProcessTracking"]);
        Assert.Equal("8", data.SystemAccess["MinimumPasswordLength"]);
    }

    [Fact]
    public void The_archived_catalogs_of_windows_7_and_xp_are_built_in_and_fit_only_their_system()
    {
        var win7 = LocalCatalog.Builtin.Single(c => c.Id == "cis-win7");
        var xp = LocalCatalog.Builtin.Single(c => c.Id == "cis-winxp");
        Assert.True(win7.Fits("win7", MachineRole.Workstation));
        Assert.False(win7.Fits("win10", MachineRole.Workstation));
        Assert.True(xp.Fits("winxp", MachineRole.Workstation));
        Assert.All(win7.Settings.Concat(xp.Settings), s => Assert.Matches("^CIS(W7|XP)-", s.Id));
        // at most about one in ten recommendations is left for a manual review, apart from the ones the XP benchmark itself calls "Configure" (manual)
        Assert.True(win7.Settings.Count(s => !s.Automated) * 10 <= win7.Settings.Count);
        Assert.True(xp.Settings.Count(s => !s.Automated && !s.Base.Title.StartsWith("Configure", StringComparison.Ordinal)) * 10 <= xp.Settings.Count);
        // the nine legacy audit categories of XP are read from [Event Audit] of secedit
        Assert.Equal(9, xp.Settings.Count(s => s.Base.Group == ADSecurityScanner.Core.Models.BaselineGroup.AuditPolicy && s.Collector == CollectorNames.SecEdit));
    }

    [Fact]
    public void The_archived_catalog_of_windows_8_1_is_built_in_and_fits_only_its_system()
    {
        var win81 = LocalCatalog.Builtin.Single(c => c.Id == "cis-win81");
        Assert.True(win81.Fits("win81", MachineRole.Workstation));
        Assert.False(win81.Fits("win7", MachineRole.Workstation));
        Assert.False(win81.Fits("win81", MachineRole.MemberServer));
        Assert.All(win81.Settings, s => Assert.StartsWith("CISW81-", s.Id));
        // fewer than one in twenty recommendations is left for a manual review
        Assert.True(win81.Settings.Count(s => !s.Automated) * 20 < win81.Settings.Count);
        // like Windows 7, the audit policy is the advanced one, not [Event Audit] of secedit
        Assert.DoesNotContain(win81.Settings, s => s.Collector == CollectorNames.SecEdit && s.Base.Group == ADSecurityScanner.Core.Models.BaselineGroup.AuditPolicy);
        Assert.Equal(25, win81.Settings.Count(s => s.Base.Group == ADSecurityScanner.Core.Models.BaselineGroup.AuditPolicy));
    }

    [Theory]
    [InlineData(14393, "ServerNT")]   // Server 2016
    [InlineData(9600, "WinNT")]       // Windows 8.1
    [InlineData(20348, "WinNT")]      // the build of Server 2022, but a client: not a supported combination of a client
    public void Unsupported_systems_are_not_guessed(int build, string productType)
    {
        var release = OsReleases.Identify(build, productType);
        // a client with the build of a server is Windows 10 or 11 by number, never a server
        Assert.DoesNotContain("server", release ?? string.Empty);
    }

    [Fact]
    public void Build_26100_is_both_windows_11_and_server_2025_so_the_product_type_decides()
    {
        Assert.Equal("win11", OsReleases.Identify(26100, "WinNT"));
        Assert.Equal("server2025", OsReleases.Identify(26100, "ServerNT"));
        Assert.Equal("24H2", OsReleases.Windows11Release(26100));
    }

    [Theory]
    [InlineData(26200, "25H2")]
    [InlineData(26300, "26H2")]
    public void The_windows_11_feature_update_comes_from_the_build(int build, string release)
    {
        Assert.Equal("win11", OsReleases.Identify(build, "WinNT"));
        Assert.Equal(release, OsReleases.Windows11Release(build));
    }

    [Theory]
    [InlineData(10240, "WinNT", "1507")]
    [InlineData(14393, "WinNT", "1607")]
    [InlineData(17763, "WinNT", "1809")]
    [InlineData(18363, "WinNT", "1909")]
    [InlineData(17763, "ServerNT", null)]
    [InlineData(17000, "WinNT", null)]
    [InlineData(22000, "WinNT", "21H2")]
    [InlineData(19042, "WinNT", "20H2")]
    [InlineData(19045, "WinNT", "22H2")]
    [InlineData(26200, "WinNT", "25H2")]
    [InlineData(19042, "ServerNT", null)]
    [InlineData(26100, "ServerNT", null)]
    public void The_feature_update_of_windows_10_and_11_comes_from_the_build_and_a_server_has_none(int build, string productType, string? release)
    {
        var os = new OsInfo { Build = build, ProductType = productType };
        Assert.Equal(release, os.FeatureRelease);
        // the findings file keeps windows11Release for Windows 11 only
        Assert.Equal(os.Release == "win11" ? release : null, os.Windows11Release);
    }

    [Theory]
    [InlineData("WinNT", MachineRole.Workstation)]
    [InlineData("ServerNT", MachineRole.MemberServer)]
    [InlineData("LanmanNT", MachineRole.DomainController)]
    public void Role_comes_from_the_product_type(string productType, MachineRole role) =>
        Assert.Equal(role, new OsInfo { ProductType = productType }.Role);

    [Fact]
    public void Role_given_by_the_user_wins() =>
        Assert.Equal(MachineRole.DomainController, new OsInfo { ProductType = "ServerNT", RoleOverride = MachineRole.DomainController }.Role);

    // ---------------------------------------------------------------- secedit

    private const string SeceditExport = """
        [Unicode]
        Unicode=yes
        [System Access]
        MinimumPasswordAge = 1
        MaximumPasswordAge = -1
        MinimumPasswordLength = 14
        NewAdministratorName = "Administrator"
        EnableGuestAccount = 0
        [Event Audit]
        AuditSystemEvents = 0
        [Privilege Rights]
        SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544,Backup Operators
        SeTrustedCredManAccessPrivilege =
        SeDenyNetworkLogonRight = *S-1-5-32-546
        [Version]
        signature="$CHICAGO$"
        """;

    [Fact]
    public void Secedit_export_is_read_into_account_policy_and_user_rights()
    {
        var policy = SecEditParser.Parse(SeceditExport, name => name == "Backup Operators" ? "S-1-5-32-551" : null);
        Assert.Equal("14", policy.SystemAccess["MinimumPasswordLength"]);
        Assert.Equal("-1", policy.SystemAccess["MaximumPasswordAge"]);
        Assert.Equal("Administrator", policy.SystemAccess["NewAdministratorName"]);   // quotes removed
        Assert.DoesNotContain("AuditSystemEvents", policy.SystemAccess.Keys);        // other sections are ignored
        Assert.Equal(new[] { "S-1-1-0", "S-1-5-32-544", "S-1-5-32-551" }, policy.PrivilegeRights["SeNetworkLogonRight"]);   // '*' removed, name resolved
        Assert.Empty(policy.PrivilegeRights["SeTrustedCredManAccessPrivilege"]);
    }

    [Fact]
    public void Secedit_names_that_cannot_be_resolved_are_kept()
    {
        var policy = SecEditParser.Parse("[Privilege Rights]\r\nSeBackupPrivilege = Unknown Group\r\n");
        Assert.Equal(new[] { "Unknown Group" }, policy.PrivilegeRights["SeBackupPrivilege"]);
    }

    [Fact]
    public void Secedit_export_with_windows_line_endings_and_a_byte_order_mark_is_read()
    {
        var policy = SecEditParser.Parse("﻿[System Access]\r\nMinimumPasswordLength = 8\r\n");
        Assert.Equal("8", policy.SystemAccess["MinimumPasswordLength"]);
    }

    // ---------------------------------------------------------------- role conditions

    [Theory]
    [InlineData("IIS Role installed", new[] { "iis" }, true)]
    [InlineData("IIS Role installed", new string[0], false)]
    [InlineData("IIS Role NOT installed", new string[0], true)]
    [InlineData("IIS Role NOT installed", new[] { "iis" }, false)]
    [InlineData("WINS Role Feature and CA Role Service NOT installed", new string[0], true)]
    [InlineData("WINS Role Feature and CA Role Service NOT installed", new[] { "ca" }, false)]
    [InlineData("WINS Role Feature and CA Role Service NOT installed", new[] { "wins" }, false)]
    [InlineData("Hyper-V-Feature installed", new[] { "hyper-v" }, true)]
    [InlineData("ADFS-ROLE NOT installed", new[] { "iis" }, true)]
    [InlineData("CA Role Service installed", new[] { "ca" }, true)]
    public void Role_conditions_are_decided_from_the_installed_roles(string condition, string[] installed, bool expected) =>
        Assert.Equal(expected, RoleCondition.Evaluate(condition, new HashSet<string>(installed)));

    [Fact]
    public void A_condition_that_is_not_understood_is_not_guessed() =>
        Assert.Null(RoleCondition.Evaluate("Some Other Role installed", new HashSet<string>()));

    [Fact]
    public void Every_condition_of_the_built_in_catalogs_is_understood()
    {
        var conditions = LocalCatalog.Builtin.SelectMany(c => c.Settings).Select(s => s.Base.Condition).Where(c => !string.IsNullOrWhiteSpace(c)).Distinct().ToList();
        Assert.NotEmpty(conditions);
        Assert.All(conditions, c => Assert.NotNull(RoleCondition.Evaluate(c!, new HashSet<string>(), domainJoined: true)));
    }

    [Theory]
    [InlineData("Domain-joined", true, true)]
    [InlineData("Domain-joined", false, false)]
    [InlineData("Not domain-joined", true, false)]
    [InlineData("Not domain-joined", false, true)]
    public void The_domain_membership_decides_the_variants_of_the_microsoft_baseline(string condition, bool joined, bool expected) =>
        Assert.Equal(expected, RoleCondition.Evaluate(condition, new HashSet<string>(), joined));

    [Fact]
    public void An_unknown_domain_membership_does_not_decide_the_variant() =>
        Assert.Null(RoleCondition.Evaluate("Not domain-joined", new HashSet<string>()));

    // ---------------------------------------------------------------- catalogs

    [Fact]
    public void Built_in_catalogs_have_unique_ids_and_supported_collectors()
    {
        foreach (var catalog in LocalCatalog.Builtin)
        {
            Assert.NotEmpty(catalog.Settings);
            Assert.Equal(catalog.Settings.Count, catalog.Settings.Select(s => s.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
            Assert.All(catalog.Settings, s => Assert.Contains(s.Collector, CollectorNames.Supported));
        }
    }

    [Fact]
    public void Every_audit_setting_of_the_built_in_catalogs_has_a_subcategory_guid()
    {
        // two catalog entries come without a GUID; the scanner knows them by name, so none is lost
        foreach (var setting in LocalCatalog.Builtin.SelectMany(c => c.Settings).Where(s => s.Collector == CollectorNames.AuditPol))
        {
            Assert.True(Guid.TryParse(setting.AuditGuid, out _), $"{setting.Id} ({setting.Base.Name}) has no audit subcategory GUID");
        }
    }

    [Fact]
    public void Built_in_catalogs_fit_the_systems_they_are_written_for()
    {
        var cis2022 = LocalCatalog.Builtin.Single(c => c.Id == "cis-server2022");
        var win11 = LocalCatalog.Builtin.Single(c => c.Id == "cis-win11");
        var microsoft = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2022-dc");
        var microsoftWin11 = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win11-25h2");
        Assert.True(cis2022.Fits("server2022", MachineRole.MemberServer));
        Assert.True(cis2022.Fits("server2022", MachineRole.DomainController));
        Assert.False(cis2022.Fits("server2019", MachineRole.MemberServer));
        Assert.True(win11.Fits("win11", MachineRole.Workstation));
        Assert.False(win11.Fits("win10", MachineRole.Workstation));
        Assert.True(microsoft.Fits("server2022", MachineRole.DomainController));
        Assert.False(microsoft.Fits("server2022", MachineRole.MemberServer));
        // the Microsoft baseline of Windows 11 is written for one feature update
        Assert.True(microsoftWin11.Fits("win11", MachineRole.Workstation, "25H2"));
        Assert.False(microsoftWin11.Fits("win11", MachineRole.Workstation, "24H2"));
        Assert.False(microsoftWin11.Fits("win11", MachineRole.Workstation));
        Assert.False(microsoftWin11.Fits("server2025", MachineRole.MemberServer, "25H2"));
        Assert.True(win11.Fits("win11", MachineRole.Workstation, "24H2"));
        // the Microsoft baseline of Windows Server 2025 has one catalog per role
        var server2025Dc = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2025-dc");
        var server2025Ms = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2025-ms");
        Assert.True(server2025Dc.Fits("server2025", MachineRole.DomainController));
        Assert.False(server2025Dc.Fits("server2025", MachineRole.MemberServer));
        Assert.False(server2025Dc.Fits("server2022", MachineRole.DomainController));
        Assert.True(server2025Ms.Fits("server2025", MachineRole.MemberServer));
        Assert.False(server2025Ms.Fits("server2025", MachineRole.DomainController));
        Assert.False(server2025Ms.Fits("win11", MachineRole.Workstation, "24H2"));
        // Windows 11 26H2 and Windows Server 2019 (one catalog per role)
        var microsoftWin11Next = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win11-26h2");
        Assert.True(microsoftWin11Next.Fits("win11", MachineRole.Workstation, "26H2"));
        Assert.False(microsoftWin11Next.Fits("win11", MachineRole.Workstation, "25H2"));
        Assert.False(microsoftWin11.Fits("win11", MachineRole.Workstation, "26H2"));
        var server2019Dc = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2019-dc");
        var server2019Ms = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2019-ms");
        Assert.True(server2019Dc.Fits("server2019", MachineRole.DomainController));
        Assert.False(server2019Dc.Fits("server2019", MachineRole.MemberServer));
        Assert.False(server2019Dc.Fits("server2022", MachineRole.DomainController));
        Assert.True(server2019Ms.Fits("server2019", MachineRole.MemberServer));
        Assert.False(server2019Ms.Fits("server2019", MachineRole.DomainController));
    }

    [Theory]
    [InlineData("microsoft-server20h2-dc", "MS20H2-DC-", "domain controller", MachineRole.DomainController)]
    [InlineData("microsoft-server20h2-ms", "MS20H2-MS-", "member server", MachineRole.MemberServer)]
    public void The_microsoft_baseline_of_windows_server_20h2_has_a_catalog_per_role(string id, string prefix, string roleName, MachineRole role)
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == id);
        Assert.Equal($"Microsoft Security Baseline, Windows Server v20H2 ({roleName})", catalog.Name);
        Assert.Equal(new[] { "server20h2" }, catalog.WindowsVersions);
        Assert.Equal(new[] { role }, catalog.Roles);
        Assert.Empty(catalog.FeatureReleases);
        Assert.True(catalog.Fits("server20h2", role));
        Assert.False(catalog.Fits("server2019", role));
        Assert.False(catalog.Fits("server20h2", role == MachineRole.DomainController ? MachineRole.MemberServer : MachineRole.DomainController));
        Assert.InRange(catalog.Settings.Count, 300, 340);
        Assert.All(catalog.Settings, s => Assert.StartsWith(prefix, s.Id));
        Assert.DoesNotContain(catalog.Settings, s => s.Base.Title.StartsWith(@"Software\", StringComparison.OrdinalIgnoreCase));
        // the package is shared with Windows 10 20H2: its client GPOs are not part of a server catalog
        Assert.All(catalog.Settings, s => Assert.DoesNotContain("Windows 10 20H2 - ", s.Base.SourceId));
        LocalSetting Find(string key, string name) =>
            catalog.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(s.Base.Condition));
        Assert.Equal(5, Find(@"system\currentcontrolset\control\lsa", "LmCompatibilityLevel").Base.ExpectedNumber);
        if (role == MachineRole.DomainController)
        {
            Assert.Equal(new[] { "S-1-5-32-544" }, Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.Equal(2, Find(@"system\currentcontrolset\services\ntds\parameters", "LDAPServerIntegrity").Base.ExpectedNumber);
            Assert.Equal(2, Find("audit", "Credential Validation").Base.ExpectedNumber);
            Assert.Equal(0, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
        }
        else
        {
            Assert.Empty(Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.Equal(3, Find("audit", "Credential Validation").Base.ExpectedNumber);
            Assert.Equal(1, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
            Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, catalog.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").Select(s => s.Base.Condition));
        }
    }

    [Fact]
    public void The_microsoft_baseline_of_windows_10_20h2_takes_the_client_gpos_of_the_package()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win10-20h2");
        Assert.Equal("Microsoft Security Baseline, Windows 10 v20H2", catalog.Name);
        Assert.Equal(new[] { "win10" }, catalog.WindowsVersions);
        Assert.Equal(new[] { "20H2" }, catalog.FeatureReleases);
        Assert.Empty(catalog.Roles);
        Assert.True(catalog.Fits("win10", MachineRole.Workstation, "20H2"));
        Assert.False(catalog.Fits("win10", MachineRole.Workstation, "22H2"));
        Assert.False(catalog.Fits("win11", MachineRole.Workstation, "20H2"));
        Assert.InRange(catalog.Settings.Count, 340, 380);
        Assert.All(catalog.Settings, s => Assert.StartsWith("MSW10-20H2-", s.Id));
        Assert.DoesNotContain(catalog.Settings, s => s.Base.Title.StartsWith(@"Software\", StringComparison.OrdinalIgnoreCase));
        // the GPOs of the client (Computer, User, BitLocker) and the shared ones with Credential Guard; none of the server GPOs
        Assert.Contains(catalog.Settings, s => s.Base.SourceId.Contains("Windows 10 20H2 - BitLocker"));
        Assert.Contains(catalog.Settings, s => s.Base.SourceId.Contains("Credential Guard"));
        Assert.DoesNotContain(catalog.Settings, s => s.Base.SourceId.Contains("Windows Server") || s.Base.Key.StartsWith(@"system\currentcontrolset\services\ntds"));
        Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, catalog.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").Select(s => s.Base.Condition));
    }

    [Fact]
    public void The_microsoft_baseline_of_windows_10_22h2_takes_the_client_gpos_of_its_package()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win10-22h2");
        Assert.Equal("Microsoft Security Baseline, Windows 10 v22H2", catalog.Name);
        Assert.Equal(new[] { "win10" }, catalog.WindowsVersions);
        Assert.Equal(new[] { "22H2" }, catalog.FeatureReleases);
        Assert.Empty(catalog.Roles);
        Assert.True(catalog.Fits("win10", MachineRole.Workstation, "22H2"));
        Assert.False(catalog.Fits("win10", MachineRole.Workstation, "20H2"));
        Assert.InRange(catalog.Settings.Count, 340, 380);
        Assert.All(catalog.Settings, s => Assert.StartsWith("MSW10-22H2-", s.Id));
        Assert.Contains(catalog.Settings, s => s.Base.SourceId.Contains("Windows 10 22H2 - BitLocker"));
        Assert.Contains(catalog.Settings, s => s.Base.SourceId.Contains("Windows 10 22H2 - Credential Guard"));
        Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, catalog.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").Select(s => s.Base.Condition));
    }

    [Theory]
    [InlineData("microsoft-server2019-dc", "MS2019-DC-", "domain controller", MachineRole.DomainController)]
    [InlineData("microsoft-server2019-ms", "MS2019-MS-", "member server", MachineRole.MemberServer)]
    public void The_microsoft_baseline_of_windows_server_2019_has_a_catalog_per_role(string id, string prefix, string roleName, MachineRole role)
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == id);
        Assert.Equal($"Microsoft Security Baseline, Windows Server 2019 ({roleName})", catalog.Name);
        Assert.False(catalog.IsCis);
        Assert.Equal(new[] { "server2019" }, catalog.WindowsVersions);
        Assert.Equal(new[] { role }, catalog.Roles);
        Assert.InRange(catalog.Settings.Count, 300, 340);
        Assert.All(catalog.Settings, s => Assert.StartsWith(prefix, s.Id));
        Assert.All(catalog.Settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Base.Title)));
        // the titles name the setting, never only its registry path; the ASR rules are named by the policy and their GUID
        Assert.DoesNotContain(catalog.Settings, s => s.Base.Title.StartsWith(@"Software\", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(catalog.Settings, s => s.Base.Title == "Attack Surface Reduction: Configure Attack Surface Reduction rules (75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84)");

        LocalSetting Find(string key, string name) =>
            catalog.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(s.Base.Condition));

        // the package is shared with Windows 10 1809: its client GPOs (Computer, User, BitLocker) are not part of a server catalog
        Assert.DoesNotContain(catalog.Settings, s => s.Base.Key.StartsWith(@"software\policies\microsoft\fve", StringComparison.OrdinalIgnoreCase));
        Assert.All(catalog.Settings, s => Assert.DoesNotContain("Windows 10 1809 - ", s.Base.SourceId));
        Assert.Equal(5, Find(@"system\currentcontrolset\control\lsa", "LmCompatibilityLevel").Base.ExpectedNumber);
        Assert.Equal(0, Find(@"system\currentcontrolset\services\lanmanserver\parameters", "SMB1").Base.ExpectedNumber);
        Assert.Equal(14, Find("systemaccess", "MinimumPasswordLength").Base.ExpectedNumber);
        Assert.Equal(3, Find("audit", "Credential Validation").Base.ExpectedNumber);

        if (role == MachineRole.DomainController)
        {
            Assert.Equal(new[] { "S-1-5-32-544" }, Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.Contains("S-1-5-9", Find("rights", "SeNetworkLogonRight").Base.ExpectedList);
            Assert.Equal(2, Find(@"system\currentcontrolset\services\ntds\parameters", "LDAPServerIntegrity").Base.ExpectedNumber);
            Assert.Equal(0, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Name == "LocalAccountTokenFilterPolicy");
            Assert.All(catalog.Settings, s => Assert.Null(s.Base.Condition));
            var rules = catalog.Settings.Where(s => s.Base.Key.StartsWith(@"software\policies\microsoft\windows\srpv2\exe\")).ToList();
            Assert.NotEmpty(rules);
            Assert.All(rules, r => Assert.False(r.Automated));
            Assert.False(Find(@"system\currentcontrolset\services\appidsvc", "Start").AbsentMeets);
        }
        else
        {
            Assert.Empty(Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.Equal(1, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
            Assert.Equal("O:BAG:BAD:(A;;RC;;;BA)", Find(@"system\currentcontrolset\control\lsa", "RestrictRemoteSAM").Base.ExpectedText);
            // the changes for servers outside a domain (DeltaForNonDomainJoined) are variants of the setting
            var deny = catalog.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").ToList();
            Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, deny.Select(s => s.Base.Condition));
            Assert.Equal(new[] { "S-1-5-114" }, deny[0].Base.ExpectedList);
            Assert.Empty(deny[1].Base.ExpectedList);
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Key.StartsWith(@"software\policies\microsoft\windows\srpv2"));
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Key.StartsWith(@"system\currentcontrolset\services\ntds"));
        }
    }

    [Theory]
    [InlineData("microsoft-server2025-dc", "MS2025-DC-", "domain controller", MachineRole.DomainController)]
    [InlineData("microsoft-server2025-ms", "MS2025-MS-", "member server", MachineRole.MemberServer)]
    public void The_microsoft_baseline_of_windows_server_2025_has_a_catalog_per_role(string id, string prefix, string roleName, MachineRole role)
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == id);
        Assert.Equal($"Microsoft Security Baseline, Windows Server 2025 v2602 ({roleName})", catalog.Name);
        Assert.False(catalog.IsCis);
        Assert.Equal(new[] { "server2025" }, catalog.WindowsVersions);
        Assert.Equal(new[] { role }, catalog.Roles);
        Assert.Empty(catalog.FeatureReleases);
        Assert.InRange(catalog.Settings.Count, 340, 390);
        Assert.All(catalog.Settings, s => Assert.StartsWith(prefix, s.Id));
        Assert.All(catalog.Settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Base.Title)));
        Assert.All(catalog.Settings, s => Assert.Null(s.Base.Condition));
        Assert.Equal(catalog.Settings.Count, catalog.Settings.Select(s => s.Base.Title).Distinct().Count());

        LocalSetting Find(string key, string name) => catalog.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

        // shared by both roles (Domain Security, Defender Antivirus, Internet Explorer 11 and the settings of both role GPOs)
        Assert.Equal(5, Find(@"system\currentcontrolset\control\lsa", "LmCompatibilityLevel").Base.ExpectedNumber);
        Assert.Equal(0, Find(@"system\currentcontrolset\services\lanmanserver\parameters", "SMB1").Base.ExpectedNumber);
        Assert.Equal(14, Find("systemaccess", "MinimumPasswordLength").Base.ExpectedNumber);
        Assert.Equal("range:1-10", Find("systemaccess", "LockoutBadCount").Base.Operator);
        Assert.Equal(3, Find("audit", "Credential Validation").Base.ExpectedNumber);
        Assert.Equal(1, Find(@"software\policies\microsoft\windows\deviceguard", "EnableVirtualizationBasedSecurity").Base.ExpectedNumber);
        Assert.Equal(1, Find(@"software\policies\microsoft\internet explorer\main", "DisableInternetExplorerLaunchViaCOM").Base.ExpectedNumber);
        Assert.Contains(catalog.Settings, s => s.Base.Key == @"software\policies\microsoft\windows defender\windows defender exploit guard\asr\rules");

        if (role == MachineRole.DomainController)
        {
            // GPOs "Domain Controller" and "Domain Controller Virtualization Based Security"
            Assert.Equal(new[] { "S-1-5-32-544" }, Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.Contains("S-1-5-9", Find("rights", "SeNetworkLogonRight").Base.ExpectedList);
            Assert.Equal(2, Find(@"system\currentcontrolset\services\ntds\parameters", "LdapEnforceChannelBinding").Base.ExpectedNumber);
            Assert.Equal(1, Find(@"system\currentcontrolset\services\ntds\parameters", "LDAPServerEnforceIntegrity").Base.ExpectedNumber);
            Assert.Equal(0, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Name == "LocalAccountTokenFilterPolicy");

            // AppLocker: the enforcement mode is checked, the rules (stored under a GUID of their own) are manual
            Assert.Equal(1, Find(@"software\policies\microsoft\windows\srpv2\exe", "EnforcementMode").Base.ExpectedNumber);
            Assert.True(Find(@"software\policies\microsoft\windows\srpv2\exe", "EnforcementMode").Automated);
            var rules = catalog.Settings.Where(s => s.Base.Key.StartsWith(@"software\policies\microsoft\windows\srpv2\exe\")).ToList();
            Assert.Equal(7, rules.Count);
            Assert.All(rules, r => Assert.False(r.Automated));
            Assert.Contains(rules, r => r.Base.Title == "AppLocker Executable Rules: Deny rule \"Block Google Chrome\"");

            // the service of AppLocker must run: a missing service does not meet the baseline
            var appId = Find(@"system\currentcontrolset\services\appidsvc", "Start");
            Assert.Equal(2, appId.Base.ExpectedNumber);
            Assert.False(appId.AbsentMeets);
            Assert.StartsWith(prefix + "V", appId.Id);
        }
        else
        {
            // GPOs "Member Server" and "Member Server Credential Guard"
            Assert.Empty(Find("rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
            Assert.DoesNotContain("S-1-5-9", Find("rights", "SeNetworkLogonRight").Base.ExpectedList);
            Assert.Equal(new[] { "S-1-5-32-546", "S-1-5-114" }, Find("rights", "SeDenyNetworkLogonRight").Base.ExpectedList);
            Assert.Equal(0, Find(@"software\microsoft\windows\currentversion\policies\system", "LocalAccountTokenFilterPolicy").Base.ExpectedNumber);
            Assert.Equal("O:BAG:BAD:(A;;RC;;;BA)", Find(@"system\currentcontrolset\control\lsa", "RestrictRemoteSAM").Base.ExpectedText);
            Assert.Equal(1, Find(@"software\policies\microsoft\windows\deviceguard", "LsaCfgFlags").Base.ExpectedNumber);
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Key.StartsWith(@"software\policies\microsoft\windows\srpv2"));
            Assert.DoesNotContain(catalog.Settings, s => s.Base.Key.StartsWith(@"system\currentcontrolset\services\ntds"));
        }
    }

    [Fact]
    public void The_microsoft_baseline_of_windows_11_25h2_is_read_from_the_package_of_the_security_compliance_toolkit()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win11-25h2");
        Assert.Equal("Microsoft Security Baseline, Windows 11 v25H2", catalog.Name);
        Assert.False(catalog.IsCis);
        Assert.Equal(new[] { "win11" }, catalog.WindowsVersions);
        Assert.Equal(new[] { "25H2" }, catalog.FeatureReleases);
        Assert.InRange(catalog.Settings.Count, 400, 450);
        LocalSetting Find(string key, string name) => catalog.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(s.Base.Condition));

        // values of the GPO backups of the package: security template, registry.pol, audit.csv
        Assert.Equal(5, Find(@"system\currentcontrolset\control\lsa", "LmCompatibilityLevel").Base.ExpectedNumber);
        Assert.Equal(1, Find(@"software\microsoft\windows\currentversion\policies\system", "ConsentPromptBehaviorEnhancedAdmin").Base.ExpectedNumber);
        Assert.Equal(new[] { "S-1-5-32-544" }, Find("rights", "SeDebugPrivilege").Base.ExpectedList);
        Assert.Equal(3, Find("audit", "Credential Validation").Base.ExpectedNumber);
        Assert.Equal("range:1-10", Find("systemaccess", "LockoutBadCount").Base.Operator);
        var service = Find(@"system\currentcontrolset\services\xblauthmanager", "Start");
        Assert.True(service.AbsentMeets);
        Assert.Equal(4, service.Base.ExpectedNumber);

        // the changes for computers outside a domain (DeltaForNonDomainJoined) are variants of the setting
        var deny = catalog.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").ToList();
        Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, deny.Select(s => s.Base.Condition));
        Assert.Equal(new[] { "S-1-5-113" }, deny[0].Base.ExpectedList);
        Assert.Empty(deny[1].Base.ExpectedList);
        Assert.All(catalog.Settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Base.Title)));
        Assert.All(catalog.Settings, s => Assert.StartsWith("MSW11-25H2-", s.Id));
    }

    [Fact]
    public void The_microsoft_baseline_of_windows_11_26h2_has_the_changes_of_its_release_notes()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win11-26h2");
        var previous = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-win11-25h2");
        Assert.Equal("Microsoft Security Baseline, Windows 11 v26H2", catalog.Name);
        Assert.Equal(new[] { "win11" }, catalog.WindowsVersions);
        Assert.Equal(new[] { "26H2" }, catalog.FeatureReleases);
        Assert.InRange(catalog.Settings.Count, 400, 450);
        Assert.All(catalog.Settings, s => Assert.StartsWith("MSW11-26H2-", s.Id));
        Assert.All(catalog.Settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Base.Title)));
        // the spreadsheet of 26H2 separates several values of one setting by commas: every value still gets the name of its setting
        Assert.DoesNotContain(catalog.Settings, s => s.Base.Title.StartsWith(@"Software\", StringComparison.OrdinalIgnoreCase));
        LocalSetting Find(LocalCatalog c, string key, string name) =>
            c.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(s.Base.Condition));

        // new in 26H2: Windows Ready Print driver ranking
        var ranking = Find(catalog, @"software\policies\microsoft\windows nt\printers\driverranking", "UseWindowsReadyPrintDriverRankingGroupPolicy");
        Assert.Equal(1, ranking.Base.ExpectedNumber);
        Assert.Equal("Configure Windows Ready Print driver ranking", ranking.Base.Title);
        Assert.DoesNotContain(previous.Settings, s => s.Base.Name == "UseWindowsReadyPrintDriverRankingGroupPolicy");
        // Internet Explorer "Turn off encryption support": TLS 1.2 and 1.3 instead of TLS 1.1 and 1.2
        const string ieSettings = @"software\policies\microsoft\windows\currentversion\internet settings";
        Assert.Equal(2560, Find(previous, ieSettings, "SecureProtocols").Base.ExpectedNumber);
        Assert.Equal(10240, Find(catalog, ieSettings, "SecureProtocols").Base.ExpectedNumber);
        // Administrator protection (v2 package): Admin Approval Mode with Administrator protection, credentials on the secure desktop
        Assert.Equal(2, Find(catalog, @"software\microsoft\windows\currentversion\policies\system", "TypeOfAdminApprovalMode").Base.ExpectedNumber);
        Assert.Equal(1, Find(catalog, @"software\microsoft\windows\currentversion\policies\system", "ConsentPromptBehaviorEnhancedAdmin").Base.ExpectedNumber);
    }

    [Fact]
    public void A_cis_service_that_may_be_not_installed_is_met_when_it_is_missing()
    {
        var cis = LocalCatalog.Builtin.Single(c => c.Id == "cis-win11");
        var services = cis.Settings.Where(s => s.Base.Key.StartsWith(@"system\currentcontrolset\services\") && s.Base.Name == "Start").ToList();
        Assert.NotEmpty(services);
        Assert.All(services, s => Assert.Equal(s.Base.Title.Contains("'Not Installed'"), s.AbsentMeets));
        Assert.Contains(services, s => s.AbsentMeets);
        Assert.Contains(services, s => !s.AbsentMeets);
    }

    [Fact]
    public void A_catalog_file_can_carry_the_extra_fields_of_the_local_scanner()
    {
        var catalog = Parse("""
            { "catalogId": "custom", "version": 2, "source": "test", "benchmark": "CIS Test", "windowsVersions": ["server2025"], "roles": ["member-server"],
              "settings": [ { "id": "X1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n",
                              "collector": "registry", "windowsVersions": ["server2025"], "automated": false } ] }
            """);
        Assert.Equal("custom", catalog.Id);
        Assert.Equal(2, catalog.CatalogVersion);
        Assert.Equal(new[] { "server2025" }, catalog.WindowsVersions);
        Assert.Equal(new[] { MachineRole.MemberServer }, catalog.Roles);
        Assert.False(catalog.Settings[0].Automated);
        Assert.Equal(new[] { "server2025" }, catalog.Settings[0].WindowsVersions);
    }

    [Fact]
    public void A_catalog_with_an_unsupported_collector_or_a_duplicate_id_is_rejected()
    {
        var setting = """{ "id": "X1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n"%EXTRA% }""";
        string File(string first, string second) => $$"""{ "source": "s", "benchmark": "b", "settings": [ {{first}}, {{second}} ] }""";
        Assert.Throws<InvalidDataException>(() => Parse(File(setting.Replace("%EXTRA%", ", \"collector\": \"wmi\""), setting.Replace("%EXTRA%", "").Replace("X1", "X2"))));
        Assert.Throws<InvalidDataException>(() => Parse(File(setting.Replace("%EXTRA%", ""), setting.Replace("%EXTRA%", ""))));
    }

    [Fact]
    public void A_file_that_is_no_catalog_is_reported_as_invalid()
    {
        var path = Path.Combine(Path.GetTempPath(), "baseline-bad-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{ not json");
            Assert.Throws<InvalidDataException>(() => LocalCatalog.Load(path));
            File.WriteAllText(path, "{ \"source\": \"s\" }");
            Assert.Throws<InvalidDataException>(() => LocalCatalog.Load(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ---------------------------------------------------------------- selection

    private static OsInfo Os(int build, string productType, MachineRole? role = null, bool joined = true) =>
        new() { Build = build, ProductType = productType, RoleOverride = role, DomainJoined = joined };

    private static BaselineSelection Select(OsInfo os, BenchmarkChoice benchmark = BenchmarkChoice.Cis, int level = 1, params LocalCatalog[] custom) =>
        BaselineSelector.Select(os, LocalCatalog.Builtin, new SelectionRequest(benchmark, level, custom));

    private static BaselineSelection SelectById(OsInfo os, string id, params LocalCatalog[] custom) =>
        BaselineSelector.Select(os, LocalCatalog.Builtin, new SelectionRequest(BenchmarkChoice.Cis, 1, custom, id));

    [Fact]
    public void A_member_server_gets_cis_without_the_domain_controller_recommendations()
    {
        var selection = Select(Os(20348, "ServerNT"));
        var catalog = Assert.Single(selection.Catalogs);
        Assert.Equal("cis-server2022", catalog.Catalog.Id);
        Assert.DoesNotContain(catalog.Settings, s => s.Base.AppliesTo == "DC");
        Assert.Contains(catalog.Settings, s => s.Base.AppliesTo == "MS");
        Assert.True(catalog.ExcludedByRole > 0);
    }

    [Fact]
    public void A_domain_controller_gets_the_domain_controller_recommendations_and_not_the_member_server_ones()
    {
        var catalog = Assert.Single(Select(Os(20348, "LanmanNT")).Catalogs);
        Assert.Contains(catalog.Settings, s => s.Base.AppliesTo == "DC");
        Assert.DoesNotContain(catalog.Settings, s => s.Base.AppliesTo == "MS");
    }

    [Fact]
    public void Level_one_leaves_out_level_two_and_the_add_on_profiles_and_level_two_includes_them()
    {
        var one = Assert.Single(Select(Os(26100, "WinNT"), level: 1).Catalogs);
        var two = Assert.Single(Select(Os(26100, "WinNT"), level: 2).Catalogs);
        Assert.All(one.Settings, s => Assert.Equal("L1", s.Base.Profile));
        Assert.True(one.ExcludedByLevel > 0);
        Assert.Contains(two.Settings, s => s.Base.Profile == "L2");
        Assert.Contains(two.Settings, s => s.Base.Profile == "BL");
        Assert.Equal(0, two.ExcludedByLevel);
        Assert.Equal(one.Settings.Count + one.ExcludedByLevel, two.Settings.Count);
    }

    [Fact]
    public void Windows_server_2022_gets_the_microsoft_baseline_of_its_role()
    {
        var member = Assert.Single(Select(Os(20348, "ServerNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2022-ms", member.Catalog.Id);
        Assert.Equal("Microsoft Security Baseline, Windows Server 2022 (member server)", member.Catalog.Name);
        var dc = Assert.Single(Select(Os(20348, "LanmanNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2022-dc", dc.Catalog.Id);
        Assert.Equal("Microsoft Security Baseline, Windows Server 2022", dc.Catalog.Name);
    }

    [Fact]
    public void The_microsoft_baseline_of_windows_server_2022_is_read_from_the_package_with_the_values_of_each_role()
    {
        // the catalog of the domain controllers is shared with the Active Directory scanners and keeps the ids of its earlier version
        var dc = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2022-dc");
        var ms = LocalCatalog.Builtin.Single(c => c.Id == "microsoft-server2022-ms");
        Assert.Equal(new[] { MachineRole.DomainController }, dc.Roles);
        Assert.Equal(new[] { MachineRole.MemberServer }, ms.Roles);
        Assert.All(dc.Settings, s => Assert.StartsWith("GPB-", s.Id));
        Assert.All(ms.Settings, s => Assert.StartsWith("MS2022-MS-", s.Id));
        LocalSetting Find(LocalCatalog c, string key, string name) =>
            c.Settings.Single(s => s.Base.Key == key && s.Base.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && s.Base.Condition is null or "Domain-joined");

        // the domain controllers: values of the GPO "Domain Controller", not of the member servers as in the earlier catalog
        Assert.Equal("GPB-U237", Find(dc, "rights", "SeEnableDelegationPrivilege").Id);
        Assert.Equal(new[] { "S-1-5-32-544" }, Find(dc, "rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
        Assert.Contains("S-1-5-9", Find(dc, "rights", "SeNetworkLogonRight").Base.ExpectedList);
        Assert.Equal(2, Find(dc, "audit", "Credential Validation").Base.ExpectedNumber);
        var platform = Find(dc, @"software\policies\microsoft\windows\deviceguard", "RequirePlatformSecurityFeatures").Base;
        Assert.Equal(("eq", 1L), (platform.Operator, platform.ExpectedNumber));
        Assert.DoesNotContain(dc.Settings, s => s.Base.Name is "LocalAccountTokenFilterPolicy" or "RestrictRemoteSAM" or "AdmPwdEnabled" or "SeDenyNetworkLogonRight");
        Assert.Equal(13, dc.Settings.Count(s => s.Base.Key.EndsWith(@"\asr\rules")));
        Assert.All(dc.Settings.Where(s => s.Base.Key.StartsWith(@"software\policies\microsoft\windows\srpv2\") && s.Base.Name == "Value"), s => Assert.False(s.Automated));

        // the member servers: their own values, and the variants for a server outside a domain
        Assert.Empty(Find(ms, "rights", "SeEnableDelegationPrivilege").Base.ExpectedList);
        Assert.Equal(0, Find(ms, @"software\microsoft\windows\currentversion\policies\system", "LocalAccountTokenFilterPolicy").Base.ExpectedNumber);
        Assert.Equal(3, Find(ms, "audit", "Credential Validation").Base.ExpectedNumber);
        Assert.Equal(new[] { "Domain-joined", "Not domain-joined" }, ms.Settings.Where(s => s.Base.Name == "SeDenyNetworkLogonRight").Select(s => s.Base.Condition));
    }

    [Fact]
    public void A_run_checks_one_baseline_also_where_two_fit()
    {
        // a domain controller fits the CIS and the Microsoft baseline: CIS is the default, Microsoft is chosen by kind or by id
        var dc = Os(20348, "LanmanNT");
        Assert.Equal("cis-server2022", Assert.Single(Select(dc).Catalogs).Catalog.Id);
        Assert.Equal("microsoft-server2022-dc", Assert.Single(Select(dc, BenchmarkChoice.Microsoft).Catalogs).Catalog.Id);
        Assert.Equal("microsoft-server2022-dc", Assert.Single(SelectById(dc, "microsoft-server2022-dc").Catalogs).Catalog.Id);
    }

    [Fact]
    public void Windows_11_25h2_gets_the_microsoft_baseline_of_25h2_and_another_feature_update_is_told_why_not()
    {
        var on25h2 = Select(Os(26200, "WinNT"), BenchmarkChoice.Microsoft);
        Assert.Equal("microsoft-win11-25h2", Assert.Single(on25h2.Catalogs).Catalog.Id);
        Assert.True(on25h2.Catalogs[0].FitsComputer);

        var on24h2 = Select(Os(26100, "WinNT"), BenchmarkChoice.Microsoft);
        Assert.Empty(on24h2.Catalogs);
        Assert.Contains(on24h2.Messages, m => m.Contains("25H2") && m.Contains("Windows 11 24H2") && m.Contains("--benchmark microsoft-win11-25h2"));

        var named = SelectById(Os(26100, "WinNT"), "microsoft-win11-25h2");
        Assert.False(Assert.Single(named.Catalogs).FitsComputer);
        Assert.Contains(named.Messages, m => m.Contains("Windows 11 25H2") && m.Contains("chosen anyway"));

        var on26h2 = Select(Os(26300, "WinNT"), BenchmarkChoice.Microsoft);
        Assert.Equal("microsoft-win11-26h2", Assert.Single(on26h2.Catalogs).Catalog.Id);
        Assert.True(on26h2.Catalogs[0].FitsComputer);
    }

    [Fact]
    public void Windows_10_20h2_and_windows_server_20h2_get_the_microsoft_baselines_of_the_20h2_package()
    {
        var client = Assert.Single(Select(Os(19042, "WinNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-win10-20h2", client.Catalog.Id);
        Assert.True(client.FitsComputer);

        // Windows 10 22H2 gets the baseline of its own feature update; Windows 10 21H2 none, but it is told which ones can be named
        var on22h2 = Assert.Single(Select(Os(19045, "WinNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-win10-22h2", on22h2.Catalog.Id);
        Assert.True(on22h2.FitsComputer);
        var on21h2 = Select(Os(19044, "WinNT"), BenchmarkChoice.Microsoft);
        Assert.Empty(on21h2.Catalogs);
        Assert.Contains(on21h2.Messages, m => m.Contains("20H2") && m.Contains("22H2") && m.Contains("Windows 10 21H2") && m.Contains("--benchmark microsoft-win10-"));

        Assert.Equal("microsoft-server20h2-dc", Assert.Single(Select(Os(19042, "LanmanNT"), BenchmarkChoice.Microsoft).Catalogs).Catalog.Id);
        Assert.Equal("microsoft-server20h2-ms", Assert.Single(Select(Os(19042, "ServerNT"), BenchmarkChoice.Microsoft).Catalogs).Catalog.Id);
    }

    [Theory]
    [InlineData("cis-win10", "CIS Microsoft Windows 10 Enterprise Benchmark v5.0.1", "CISW10-", "win10", "joined", 480)]
    [InlineData("cis-win10-standalone", "CIS Microsoft Windows 10 Stand-alone Benchmark v5.0.1", "CISW10SA-", "win10", "standalone", 440)]
    [InlineData("cis-win11", "CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1", "CISW11-", "win11", "joined", 520)]
    [InlineData("cis-server2019-standalone", "CIS Microsoft Windows Server 2019 Stand-alone Benchmark v4.0.1", "CIS2019SA-", "server2019", "standalone", 320)]
    [InlineData("cis-server2022", "CIS Microsoft Windows Server 2022 Benchmark v5.1.0", "CIS-", "server2022", "joined", 400)]
    [InlineData("cis-server2022-standalone", "CIS Microsoft Windows Server 2022 Stand-alone Benchmark v2.0.1", "CIS2022SA-", "server2022", "standalone", 330)]
    [InlineData("cis-server2025", "CIS Microsoft Windows Server 2025 Benchmark v2.1.1", "CIS2025-", "server2025", "joined", 420)]
    public void The_cis_catalogs_are_built_from_the_benchmarks(string id, string name, string prefix, string release, string membership, int minimum)
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == id);
        Assert.True(catalog.IsCis);
        Assert.Equal(name, catalog.Name);
        Assert.Equal(new[] { release }, catalog.WindowsVersions);
        Assert.Equal(membership, catalog.Membership);
        Assert.InRange(catalog.Settings.Count, minimum, minimum + 120);
        Assert.All(catalog.Settings, s => Assert.StartsWith(prefix, s.Id));
        Assert.All(catalog.Settings, s => Assert.Matches(@"^\d+(\.\d+)+$", s.Base.CisId));
        Assert.All(catalog.Settings, s => Assert.Contains(s.Base.Profile, new[] { "L1", "L2", "BL", "NG" }));
        // every kind of setting is read; only the few recommendations CIS marks as manual are not checked automatically
        foreach (var group in new[] { BaselineGroup.Registry, BaselineGroup.AccountPolicy, BaselineGroup.SecurityOption, BaselineGroup.UserRight, BaselineGroup.AuditPolicy })
        {
            Assert.Contains(catalog.Settings, s => s.Base.Group == group);
        }

        Assert.InRange(catalog.Settings.Count(s => !s.Automated), 1, 5);
        Assert.All(catalog.Settings.Where(s => s.Base.Group == BaselineGroup.AuditPolicy), s => Assert.Matches("^[0-9a-f-]{36}$", s.AuditGuid));
        // "to include" keeps further accounts allowed
        Assert.Contains(catalog.Settings, s => s.Base.Name == "SeDenyNetworkLogonRight" && s.Base.Operator == "accountsInclude");
    }

    [Fact]
    public void The_cis_baseline_follows_the_domain_membership_of_the_computer()
    {
        Assert.Equal("cis-win10", Assert.Single(Select(Os(19045, "WinNT")).Catalogs).Catalog.Id);
        Assert.Equal("cis-win10-standalone", Assert.Single(Select(Os(19045, "WinNT", joined: false)).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2022", Assert.Single(Select(Os(20348, "ServerNT")).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2022-standalone", Assert.Single(Select(Os(20348, "ServerNT", joined: false)).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2019", Assert.Single(Select(Os(17763, "ServerNT")).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2019", Assert.Single(Select(Os(17763, "LanmanNT")).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2019-standalone", Assert.Single(Select(Os(17763, "ServerNT", joined: false)).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2025", Assert.Single(Select(Os(26100, "LanmanNT")).Catalogs).Catalog.Id);
    }

    [Fact]
    public void The_domain_catalog_of_server_2019_is_the_benchmark_v5_0_1_with_both_roles()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "cis-server2019");
        Assert.Equal("CIS Microsoft Windows Server 2019 Benchmark v5.0.1", catalog.Name);
        Assert.Equal(new[] { "server2019" }, catalog.WindowsVersions);
        Assert.Equal(418, catalog.Settings.Count);
        Assert.All(catalog.Settings, s => Assert.StartsWith("CIS2019-", s.Id));
        Assert.True(catalog.Fits("server2019", MachineRole.DomainController));
        Assert.True(catalog.Fits("server2019", MachineRole.MemberServer));
        Assert.False(catalog.Fits("server2022", MachineRole.MemberServer));
    }

    [Fact]
    public void Windows_server_2019_gets_the_microsoft_baseline_of_its_role()
    {
        var dc = Assert.Single(Select(Os(17763, "LanmanNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2019-dc", dc.Catalog.Id);
        Assert.True(dc.FitsComputer);
        var member = Assert.Single(Select(Os(17763, "ServerNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2019-ms", member.Catalog.Id);
        Assert.True(member.FitsComputer);
        var options = BaselineSelector.Options(Os(17763, "ServerNT"), LocalCatalog.Builtin, Array.Empty<LocalCatalog>(), BenchmarkChoice.Microsoft);
        Assert.Equal(new[] { "microsoft-server2019-ms", "cis-server2019", "cis-server2019-standalone" }, options.Where(o => o.Fits).Select(o => o.Catalog.Id));
        Assert.Equal(new[] { "microsoft-server2019-ms" }, options.Where(o => o.IsDefault).Select(o => o.Catalog.Id));
    }

    [Fact]
    public void Windows_server_2025_gets_the_microsoft_baseline_of_its_role()
    {
        var dc = Assert.Single(Select(Os(26100, "LanmanNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2025-dc", dc.Catalog.Id);
        Assert.True(dc.FitsComputer);
        Assert.Equal(dc.Catalog.Settings.Count, dc.Settings.Count);

        var member = Assert.Single(Select(Os(26100, "ServerNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("microsoft-server2025-ms", member.Catalog.Id);
        Assert.True(member.FitsComputer);

        // the baseline of the other role can be named; the run says that it does not fit
        var named = SelectById(Os(26100, "ServerNT"), "microsoft-server2025-dc");
        Assert.False(Assert.Single(named.Catalogs).FitsComputer);
        Assert.Contains(named.Messages, m => m.Contains("domain controller") && m.Contains("chosen anyway"));

        // the CIS benchmark of Windows Server 2025 covers both roles in one catalog
        Assert.Equal("cis-server2025", Assert.Single(Select(Os(26100, "ServerNT")).Catalogs).Catalog.Id);
        var options = BaselineSelector.Options(Os(26100, "ServerNT"), LocalCatalog.Builtin, Array.Empty<LocalCatalog>(), BenchmarkChoice.Microsoft);
        Assert.Equal(new[] { "microsoft-server2025-ms", "cis-server2025" }, options.Where(o => o.Fits).Select(o => o.Catalog.Id));
        Assert.Equal(new[] { "microsoft-server2025-ms" }, options.Where(o => o.IsDefault).Select(o => o.Catalog.Id));
    }

    [Fact]
    public void A_named_baseline_is_taken_with_its_settings_and_marked_as_fitting_or_not()
    {
        var fits = Assert.Single(SelectById(Os(26100, "WinNT"), "CIS-WIN11").Catalogs);
        Assert.Equal("cis-win11", fits.Catalog.Id);
        Assert.True(fits.FitsComputer);
    }

    [Fact]
    public void A_baseline_for_another_system_can_be_chosen_and_says_that_it_does_not_fit()
    {
        var selection = SelectById(Os(20348, "ServerNT"), "cis-win11");
        var selected = Assert.Single(selection.Catalogs);
        Assert.Equal("cis-win11", selected.Catalog.Id);
        Assert.False(selected.FitsComputer);
        Assert.Contains(selection.Messages, m => m.Contains("'cis-win11'") && m.Contains("chosen anyway"));
    }

    [Fact]
    public void An_unknown_baseline_id_selects_nothing_and_lists_the_available_ones()
    {
        var selection = SelectById(Os(20348, "ServerNT"), "nist");
        Assert.Empty(selection.Catalogs);
        var message = Assert.Single(selection.Messages);
        Assert.Contains("cis-server2022", message);
        Assert.Contains("microsoft-server2022-dc", message);
    }

    [Fact]
    public void The_dialog_options_list_every_baseline_and_mark_the_one_that_fits()
    {
        var options = BaselineSelector.Options(Os(26100, "WinNT"), LocalCatalog.Builtin, Array.Empty<LocalCatalog>(), BenchmarkChoice.Cis);
        Assert.Equal(new[] { "cis-server2022", "cis-win11", "microsoft-server2022-dc", "microsoft-server2022-ms", "microsoft-win11-25h2", "microsoft-server2025-dc",
                "microsoft-server2025-ms", "microsoft-win11-26h2", "microsoft-server2019-dc", "microsoft-server2019-ms", "microsoft-win10-20h2", "microsoft-server20h2-dc",
                "microsoft-server20h2-ms", "microsoft-win10-22h2", "cis-win10", "cis-win10-standalone", "cis-server2025", "cis-server2019", "cis-server2019-standalone",
                "cis-server2022-standalone", "bsi-win10", "cis-win7", "cis-win81", "cis-winxp" },
            options.Select(o => o.Catalog.Id));
        Assert.Equal(new[] { "cis-win11" }, options.Where(o => o.IsDefault).Select(o => o.Catalog.Id));
        // 24H2: the Microsoft baseline of 25H2 can be chosen, but it does not fit
        Assert.Equal(new[] { "cis-win11" }, options.Where(o => o.Fits).Select(o => o.Catalog.Id));

        var win25h2 = BaselineSelector.Options(Os(26200, "WinNT"), LocalCatalog.Builtin, Array.Empty<LocalCatalog>(), BenchmarkChoice.Cis);
        Assert.Equal(new[] { "cis-win11", "microsoft-win11-25h2" }, win25h2.Where(o => o.Fits).Select(o => o.Catalog.Id));
        Assert.Equal(new[] { "cis-win11" }, win25h2.Where(o => o.IsDefault).Select(o => o.Catalog.Id));

        var dc = BaselineSelector.Options(Os(20348, "LanmanNT"), LocalCatalog.Builtin, Array.Empty<LocalCatalog>(), BenchmarkChoice.Cis);
        Assert.Equal(new[] { "cis-server2022" }, dc.Where(o => o.IsDefault).Select(o => o.Catalog.Id));
        Assert.Equal(2, dc.Count(o => o.Fits));
    }

    [Fact]
    public void The_bsi_catalog_is_written_for_windows_10_workstations_and_has_the_bsi_profiles()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "bsi-win10");
        Assert.True(catalog.IsBsi);
        Assert.False(catalog.IsCis);
        Assert.Equal(new[] { "win10" }, catalog.WindowsVersions);
        Assert.Equal(new[] { MachineRole.Workstation }, catalog.Roles);
        Assert.Empty(catalog.FeatureReleases);
        Assert.True(catalog.Settings.Count > 500);
        Assert.All(catalog.Settings, s => Assert.StartsWith("BSIW10-", s.Id));
        Assert.All(catalog.Settings, s => Assert.Contains(s.Base.Profile, new[] { "ND, NE", "ND", "NE", "HD" }));
        // ND applies with a domain, NE without one: the condition says which
        Assert.All(catalog.Settings.Where(s => s.Base.Profile == "ND"), s => Assert.Equal(RoleCondition.DomainJoined, s.Base.Condition));
        Assert.All(catalog.Settings.Where(s => s.Base.Profile == "NE"), s => Assert.Equal(RoleCondition.NotDomainJoined, s.Base.Condition));
        Assert.All(LocalCatalog.Builtin.Where(c => c.Id != "bsi-win10"), c => Assert.False(c.IsBsi));
    }

    [Fact]
    public void The_bsi_baseline_is_taken_only_when_bsi_is_asked_for()
    {
        // Windows 10 22H2: the Microsoft choice stays the Microsoft baseline, the BSI one fits but needs --benchmark bsi
        var win10 = Os(19045, "WinNT");
        Assert.Equal("microsoft-win10-22h2", Assert.Single(Select(win10, BenchmarkChoice.Microsoft).Catalogs).Catalog.Id);
        Assert.Equal("cis-win10", Assert.Single(Select(win10, BenchmarkChoice.Cis).Catalogs).Catalog.Id);
        var bsi = Assert.Single(Select(win10, BenchmarkChoice.Bsi).Catalogs);
        Assert.Equal("bsi-win10", bsi.Catalog.Id);
        Assert.True(bsi.FitsComputer);

        // on Windows 10 21H2 there is no Microsoft baseline, and the BSI one is still not taken for it
        Assert.Empty(Select(Os(19044, "WinNT"), BenchmarkChoice.Microsoft).Catalogs);
        Assert.Equal("bsi-win10", Assert.Single(Select(Os(19044, "WinNT"), BenchmarkChoice.Bsi).Catalogs).Catalog.Id);

        // Windows 11 has no BSI baseline
        var win11 = Select(Os(26100, "WinNT"), BenchmarkChoice.Bsi);
        Assert.Empty(win11.Catalogs);
        Assert.Contains(win11.Messages, m => m.StartsWith("No BSI catalog for Windows 11"));
    }

    [Fact]
    public void Level_one_of_the_bsi_baseline_is_the_normal_protection_need_and_level_two_adds_the_high_one()
    {
        var catalog = LocalCatalog.Builtin.Single(c => c.Id == "bsi-win10");
        var one = Assert.Single(Select(Os(19045, "WinNT"), BenchmarkChoice.Bsi, 1).Catalogs);
        var two = Assert.Single(Select(Os(19045, "WinNT"), BenchmarkChoice.Bsi, 2).Catalogs);
        Assert.DoesNotContain(one.Settings, s => s.Base.Profile == "HD");
        Assert.Contains(one.Settings, s => s.Base.Profile == "ND");
        Assert.Contains(one.Settings, s => s.Base.Profile == "NE");
        Assert.Equal(catalog.Settings.Count(s => s.Base.Profile == "HD"), one.ExcludedByLevel);
        Assert.Equal(0, two.ExcludedByLevel);
        Assert.Equal(catalog.Settings.Count, two.Settings.Count);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("L1", true)]
    [InlineData("ND, NE", true)]
    [InlineData("ND", true)]
    [InlineData("ne", true)]
    [InlineData("L2", false)]
    [InlineData("BL", false)]
    [InlineData("HD", false)]
    [InlineData("ND, HD", false)]
    public void Level_one_takes_the_cis_profile_l1_and_the_bsi_profiles_of_normal_protection_need(string profile, bool levelOne)
    {
        Assert.Equal(levelOne, BaselineSelector.IsLevelOne(profile));
    }

    [Theory]
    [InlineData("bsi", BenchmarkChoice.Bsi)]
    [InlineData("BSI", BenchmarkChoice.Bsi)]
    [InlineData("cis", BenchmarkChoice.Cis)]
    [InlineData("microsoft", BenchmarkChoice.Microsoft)]
    public void The_benchmark_option_takes_bsi_as_a_kind(string value, BenchmarkChoice choice)
    {
        var context = BaselineContext.FromCommandLine(new[] { "--benchmark", value });
        Assert.Equal(choice, context.Benchmark);
        Assert.Null(context.CatalogId);
        Assert.Equal("bsi-win10", BaselineContext.FromCommandLine(new[] { "--benchmark", "bsi-win10" }).CatalogId);
    }

    [Fact]
    public void A_custom_catalog_that_fits_is_the_default_because_the_user_gave_it()
    {
        var custom = Parse("""
            { "catalogId": "customer", "source": "s", "benchmark": "Customer baseline",
              "settings": [ { "id": "C-1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n" } ] }
            """);
        Assert.Equal("customer", Assert.Single(Select(Os(20348, "ServerNT"), BenchmarkChoice.Cis, 1, custom).Catalogs).Catalog.Id);
        Assert.Equal("cis-server2022", Assert.Single(SelectById(Os(20348, "ServerNT"), "cis-server2022", custom).Catalogs).Catalog.Id);
    }

    [Theory]
    [InlineData(19042, "ServerNT", "Windows Server, version 20H2")]
    public void A_system_without_a_built_in_catalog_says_so_instead_of_pretending(int build, string productType, string title)
    {
        var selection = Select(Os(build, productType));
        Assert.Empty(selection.Catalogs);
        var message = Assert.Single(selection.Messages);
        Assert.Contains(title, message);
        Assert.Contains("--catalog", message);
    }

    [Fact]
    public void An_unsupported_system_is_reported()
    {
        var selection = Select(Os(14393, "ServerNT"));
        Assert.Empty(selection.Catalogs);
        Assert.Contains(selection.Messages, m => m.Contains("not a supported Windows version"));
    }

    [Fact]
    public void A_custom_catalog_makes_an_otherwise_unsupported_system_assessable()
    {
        var custom = Parse("""
            { "catalogId": "cis-win10", "source": "s", "benchmark": "CIS Windows 10 Test", "windowsVersions": ["win10"],
              "settings": [ { "id": "W10-1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n" } ] }
            """);
        var selection = Select(Os(19045, "WinNT"), BenchmarkChoice.Cis, 1, custom);
        Assert.Equal("cis-win10", Assert.Single(selection.Catalogs).Catalog.Id);
    }

    [Fact]
    public void A_custom_catalog_for_another_system_is_not_used_and_says_so()
    {
        var custom = Parse("""
            { "catalogId": "other", "source": "s", "benchmark": "Test", "windowsVersions": ["server2019"],
              "settings": [ { "id": "O-1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n" } ] }
            """);
        var selection = Select(Os(20348, "ServerNT"), BenchmarkChoice.Cis, 1, custom);
        Assert.DoesNotContain(selection.Catalogs, c => c.Catalog.Id == "other");
        Assert.Contains(selection.Messages, m => m.Contains("'other'"));
    }

    [Fact]
    public void A_setting_for_another_windows_version_is_counted_and_left_out()
    {
        var custom = Parse("""
            { "catalogId": "mixed", "source": "s", "benchmark": "CIS Mixed",
              "settings": [ { "id": "M-1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n", "windowsVersions": ["server2022"] },
                            { "id": "M-2", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n2", "windowsVersions": ["server2019"] } ] }
            """);
        var catalog = Assert.Single(BaselineSelector.Select(Os(20348, "ServerNT"), new[] { custom }, new SelectionRequest(BenchmarkChoice.Cis, 1, Array.Empty<LocalCatalog>())).Catalogs);
        Assert.Equal(new[] { "M-1" }, catalog.Settings.Select(s => s.Id));
        Assert.Equal(1, catalog.ExcludedByVersion);
    }

    // ---------------------------------------------------------------- the snapshot

    [Theory]
    [InlineData(@"software\policies\microsoft\windowsfirewall\domainprofile", @"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\domainprofile")]
    [InlineData(@"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging", @"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\publicprofile\logging")]
    [InlineData(@"software\policies\microsoft\windowsfirewall\privateprofile", @"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\standardprofile")]
    public void The_firewall_policy_key_maps_to_the_place_where_the_firewall_keeps_its_state(string policyKey, string effective) =>
        Assert.Equal(effective, EffectiveFallback.For(policyKey));

    [Fact]
    public void Other_keys_have_no_effective_fallback() =>
        Assert.Null(EffectiveFallback.For(@"system\currentcontrolset\control\lsa"));

    [Fact]
    public void A_collector_that_throws_does_not_stop_the_run_and_leaves_a_warning()
    {
        var catalog = Parse("""
            { "catalogId": "t", "source": "s", "benchmark": "CIS T", "settings": [
              { "id": "T1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n" } ] }
            """);
        var probe = new ThrowingProbe();
        var snapshot = MachineSnapshot.Collect(probe, probe.GetOsInfo(), catalog.Settings);
        Assert.Equal(RegistryReadState.Failed, snapshot.Registry("k", "n")!.State);
        Assert.Contains(snapshot.Warnings, w => w.Contains("registry collector failed"));
    }

    [Fact]
    public void Statistics_count_what_each_collector_read()
    {
        var catalog = Parse("""
            { "catalogId": "t", "source": "s", "benchmark": "CIS T", "settings": [
              { "id": "T1", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "n" },
              { "id": "T2", "group": "Registry", "area": "A", "title": "t", "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "k", "name": "missing" } ] }
            """);
        var probe = SimulatedMachineProbe.FromJson("""{ "registry": { "k|n": 1 } }""");
        var snapshot = MachineSnapshot.Collect(probe, probe.GetOsInfo(), catalog.Settings);
        Assert.Equal((1, 1, 0), snapshot.Statistics["registry"]);
    }

    internal static LocalCatalog Parse(string json) => LocalCatalog.Parse(Encoding.UTF8.GetBytes(json), "test");

    private sealed class ThrowingProbe : IMachineProbe
    {
        public OsInfo GetOsInfo() => new() { Build = 20348, ProductType = "ServerNT" };

        public bool IsElevated() => true;

        public RegistryRead ReadRegistry(string key, string name) => throw new UnauthorizedAccessException("denied");

        public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name) => Array.Empty<UserRegistryRead>();

        public bool ServiceExists(string name) => false;

        public Probed<SecurityPolicyData> ReadSecurityPolicy() => Probed<SecurityPolicyData>.Fail("n/a");

        public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids) => Probed<IReadOnlyDictionary<string, int>>.Fail("n/a");
    }
}
