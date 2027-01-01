using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Microsoft Office: the catalog, finding the installation and the check in addition to the baseline of the operating system.</summary>
public class OfficeTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "office-tests-" + Guid.NewGuid().ToString("N"));

    public OfficeTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    private async Task<(int Exit, string Output, string Error, JsonElement Json)> RunAsync(params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false)
            .RunAsync(args.Concat(new[] { "--output", Path.Combine(_folder, "run.json") }).ToArray());
        var file = Directory.GetFiles(_folder, "run.json").Single();
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        return (exit, output.ToString(), error.ToString(), document.RootElement.Clone());
    }

    // ---------------------------------------------------------------- the catalog

    [Fact]
    public void The_office_catalog_is_an_application_catalog_and_not_a_baseline_of_the_system()
    {
        var office = LocalCatalog.Office;
        Assert.Equal("cis-office", office.Id);
        Assert.Equal(LocalCatalog.MicrosoftOffice, office.Application);
        Assert.True(office.IsApplication);
        Assert.True(office.IsCis);
        Assert.DoesNotContain(LocalCatalog.Builtin, c => c.Id == office.Id);
        Assert.All(LocalCatalog.Builtin, c => Assert.False(c.IsApplication));
    }

    [Fact]
    public void Every_setting_of_the_office_catalog_can_be_checked_and_names_its_product()
    {
        var settings = LocalCatalog.Office.Settings;
        Assert.True(settings.Count >= 240, $"only {settings.Count} settings");
        Assert.All(settings, s =>
        {
            Assert.StartsWith("CISOFF-", s.Id);
            Assert.True(s.Automated, s.Id);
            Assert.Equal(CollectorNames.Registry, s.Collector);
            Assert.Contains(s.Base.Hive, new[] { "Machine", "User" });
            Assert.False(string.IsNullOrWhiteSpace(s.Base.Area), s.Id);
            Assert.Contains(s.Base.Profile, new[] { "L1", "L2" });
            Assert.Contains(s.Base.Severity, new[] { "High", "Medium", "Low" });
        });
        // the user settings are Group Policy values of the registry version 16.0 (or of VBA); most settings are user settings
        Assert.All(settings.Where(s => s.Base.Hive == "User"), s => Assert.StartsWith(@"software\policies\microsoft\", s.Base.Key));
        Assert.True(settings.Count(s => s.Base.Hive == "User") > settings.Count / 2);
        Assert.Contains(settings, s => s.Base.Area == "Microsoft Excel" && s.Section.Contains("Trust Center", StringComparison.Ordinal));
        Assert.Contains(settings, s => s.Base.Area == "Microsoft Office (computer)");
        // a value name with spaces is read whole
        Assert.Contains(settings, s => s.Base.Name == "default file format");
    }

    // ---------------------------------------------------------------- finding the installation

    private static Func<string, string, RegistryRead> Registry(Dictionary<string, string> values) =>
        (key, name) => values.TryGetValue(key + "|" + name, out var value) ? RegistryRead.String(value) : RegistryRead.NotFound;

    [Fact]
    public void Click_to_run_is_found_with_product_version_platform_and_channel()
    {
        var office = OfficeDetector.Detect(Registry(new()
        {
            [OfficeDetector.ClickToRunKey + "|VersionToReport"] = "16.0.18925.20158",
            [OfficeDetector.ClickToRunKey + "|ProductReleaseIds"] = "VisioProRetail,O365ProPlusRetail",
            [OfficeDetector.ClickToRunKey + "|Platform"] = "x64",
            [OfficeDetector.ClickToRunKey + "|CDNBaseUrl"] = "http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60"
        }));

        Assert.NotNull(office);
        Assert.Equal("Microsoft 365 Apps for enterprise", office.Product);
        Assert.Equal("16.0.18925.20158", office.Version);
        Assert.Equal(OfficeInstallation.ClickToRun, office.InstallType);
        Assert.Equal("x64", office.Platform);
        Assert.Equal("Current Channel", office.Channel);
        Assert.Equal(new[] { "VisioProRetail", "O365ProPlusRetail" }, office.ProductIds);
        Assert.True(office.Supported);
    }

    [Fact]
    public void A_32_bit_msi_installation_of_office_2016_is_found_below_wow6432node()
    {
        var office = OfficeDetector.Detect(Registry(new()
        {
            [@"software\wow6432node\microsoft\office\16.0\common\installroot|Path"] = @"C:\Program Files (x86)\Microsoft Office\root\Office16\",
            [@"software\wow6432node\microsoft\office\16.0\common\productversion|LastProduct"] = "16.0.5452.1000"
        }));

        Assert.NotNull(office);
        Assert.Equal("Microsoft Office 2016", office.Product);
        Assert.Equal(OfficeInstallation.Msi, office.InstallType);
        Assert.Equal("x86", office.Platform);
        Assert.Equal("16.0.5452.1000", office.Version);
        Assert.True(office.Supported);
    }

    [Fact]
    public void Office_2013_is_found_but_not_covered_and_no_office_is_null()
    {
        var office2013 = OfficeDetector.Detect(Registry(new() { [@"software\microsoft\office\15.0\common\installroot|Path"] = @"C:\Office15\" }));
        Assert.NotNull(office2013);
        Assert.Equal("15.0", office2013.RegistryVersion);
        Assert.False(office2013.Supported);

        Assert.Null(OfficeDetector.Detect(Registry(new())));
    }

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task Office_is_checked_in_addition_and_kept_apart_from_the_baseline_of_the_system()
    {
        var (exit, output, _, json) = await RunAsync("--simulate", "--data-seed", Seed("seed-windows11.json"), "--benchmark", "cis-win11", "--language", "en");
        Assert.Equal(0, exit);
        Assert.Contains("Microsoft Office: Microsoft 365 Apps for enterprise", output);

        // the seed also has Chrome and Firefox: Office comes first
        var office = json.GetProperty("applicationBaselines")[0];
        Assert.Equal("microsoft-office", office.GetProperty("id").GetString());
        Assert.True(office.GetProperty("assessed").GetBoolean());
        Assert.Equal("ClickToRun", office.GetProperty("installation").GetProperty("installType").GetString());
        Assert.Equal("cis-office", office.GetProperty("baseline").GetProperty("id").GetString());
        Assert.Equal(11, office.GetProperty("baseline").GetProperty("excluded").GetProperty("byLevel").GetInt32());

        var items = office.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(LocalCatalog.Office.Settings.Count(s => s.Base.Profile == "L1"), items.Count);
        Assert.Equal(items.Count, office.GetProperty("rating").GetProperty("counts").GetProperty("total").GetInt32());
        // the simulated profile is loaded, so the user settings are assessed; some deviate by the rules of the seed
        Assert.Contains(items, i => i.GetProperty("displayStatus").GetString() == "fail");
        Assert.DoesNotContain(items, i => i.GetProperty("displayStatus").GetString() == "notAssessable");
        Assert.Contains(items, i => i.GetProperty("setting").GetProperty("section").GetString() == "Security Settings > IE Security");

        // the areas of Office are the products of the benchmark and list only Office entries
        var areaTitles = office.GetProperty("areas").EnumerateArray().Select(a => a.GetProperty("title").GetString()).ToList();
        Assert.Contains("Microsoft Excel", areaTitles);
        Assert.Contains("Microsoft Word", areaTitles);

        // nothing of Office is in the entries, the areas, the counts or the action plan of the system
        var officeIds = items.Select(i => i.GetProperty("id").GetString()).ToHashSet();
        Assert.DoesNotContain(json.GetProperty("items").EnumerateArray(), i => officeIds.Contains(i.GetProperty("id").GetString()));
        Assert.DoesNotContain(json.GetProperty("areas").EnumerateArray(), a => areaTitles.Contains(a.GetProperty("title").GetString()));
        Assert.Equal(json.GetProperty("items").GetArrayLength(), json.GetProperty("rating").GetProperty("counts").GetProperty("total").GetInt32());
        Assert.DoesNotContain("CISOFF-", json.GetProperty("actionPlan").GetRawText());
    }

    [Fact]
    public async Task No_office_leaves_the_section_empty()
    {
        var (exit, output, _, json) = await RunAsync("--simulate", "--data-seed", Seed("seed-windows11.json"), "--benchmark", "cis-win11", "--language", "en", "--no-office");
        Assert.Equal(0, exit);
        Assert.Contains("not checked (--no-office)", output);
        Assert.DoesNotContain(json.GetProperty("applicationBaselines").EnumerateArray(), a => a.GetProperty("id").GetString() == LocalCatalog.MicrosoftOffice);
    }

    [Fact]
    public async Task A_computer_without_office_has_an_empty_section()
    {
        var (_, output, _, json) = await RunAsync("--simulate", "--data-seed", Seed("seed-server2025-member.json"), "--benchmark", "cis-server2025", "--language", "en");
        Assert.Contains("Microsoft Office: not installed", output);
        Assert.Equal(0, json.GetProperty("applicationBaselines").GetArrayLength());
    }

    [Fact]
    public async Task Office_2013_is_listed_but_not_assessed()
    {
        var seed = Path.Combine(_folder, "office2013.json");
        File.WriteAllText(seed, """
            { "os": { "build": 19045, "productType": "WinNT", "edition": "Enterprise", "hostname": "SIM-OLD" },
              "registry": { "software\\microsoft\\office\\15.0\\common\\installroot|Path": "C:\\Office15\\" } }
            """);
        var (_, _, error, json) = await RunAsync("--simulate", "--data-seed", seed, "--benchmark", "cis-win10", "--language", "de");
        Assert.Contains("is not covered by the included Office baseline", error);
        var office = Assert.Single(json.GetProperty("applicationBaselines").EnumerateArray());
        Assert.False(office.GetProperty("assessed").GetBoolean());
        Assert.Equal(JsonValueKind.Null, office.GetProperty("rating").ValueKind);
        Assert.Equal(0, office.GetProperty("items").GetArrayLength());
        Assert.Contains("nicht geprüft", office.GetProperty("text").GetString());
    }

    [Fact]
    public async Task Without_a_loaded_profile_the_user_settings_of_office_are_not_assessable_and_do_not_change_the_exit_code()
    {
        var seed = Path.Combine(_folder, "office-noprofile.json");
        File.WriteAllText(seed, """
            { "os": { "build": 26200, "productType": "WinNT", "edition": "Enterprise", "hostname": "SIM-C2R" },
              "registry": { "software\\microsoft\\office\\clicktorun\\configuration|VersionToReport": "16.0.1",
                            "software\\microsoft\\office\\clicktorun\\configuration|ProductReleaseIds": "O365ProPlusRetail" } }
            """);
        var (exit, _, _, json) = await RunAsync("--simulate", "--data-seed", seed, "--benchmark", "cis-win11", "--language", "en");
        var office = Assert.Single(json.GetProperty("applicationBaselines").EnumerateArray());
        var userItems = office.GetProperty("items").EnumerateArray()
            .Where(i => i.GetProperty("setting").GetProperty("source").GetProperty("path").GetString()!.StartsWith("HKU", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(userItems);
        Assert.All(userItems, i => Assert.Equal("notAssessable", i.GetProperty("displayStatus").GetString()));
        Assert.Equal("N/A", office.GetProperty("rating").GetProperty("grade").GetString());
        // exit code 3 comes from the baseline of the system alone (a bare seed reads little of it as well), never from Office
        Assert.Equal(json.GetProperty("rating").GetProperty("grade").GetString() == "N/A" ? BaselineRunner.TooLittleAssessed : BaselineRunner.Done, exit);
    }
}
