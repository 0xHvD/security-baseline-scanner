using System.Text;
using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Several applications next to the baseline of the system: detection, the choice of the catalog, the options and the findings file.</summary>
public class ApplicationTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "application-tests-" + Guid.NewGuid().ToString("N"));

    public ApplicationTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    /// <summary>
    /// A second application for the tests: found by a value of the registry, its version is the value. It takes the id of Chrome (the ids are a
    /// list of the schema), so the tests leave out the built-in Chrome catalog.
    /// </summary>
    private sealed class TestBrowser : IApplicationDetector
    {
        public const string Key = @"software\test\browser";

        public const string Application = LocalCatalog.GoogleChrome;

        public string Id => Application;

        public string Title => "Test Browser";

        public ApplicationInstallation? Detect(Func<string, string, RegistryRead> readRegistry, Func<string, bool> serviceExists)
        {
            var value = readRegistry(Key, "pv");
            return value.State == RegistryReadState.Found ? new ApplicationInstallation("Test Browser", value.Text ?? string.Empty) : null;
        }
    }

    /// <summary>A catalog of the test browser with two machine settings, written for <paramref name="minimumVersion"/> and later.</summary>
    private static LocalCatalog BrowserCatalog(string id, string minimumVersion) => LocalCatalog.Parse(Encoding.UTF8.GetBytes($$"""
        {
          "catalogId": "{{id}}", "version": 1, "source": "CIS Benchmark", "benchmark": "CIS Test Browser Benchmark {{minimumVersion}}",
          "application": "google-chrome", "minimumVersion": "{{minimumVersion}}",
          "settings": [
            { "id": "CISTB-1.1", "cisId": "1.1", "profile": "L1", "appliesTo": "Both", "group": "Registry", "area": "Browser", "title": "Ensure 'A' is set to 'Enabled'",
              "applicable": true, "severity": "High", "operator": "eq", "expected": 1, "hive": "Machine", "key": "software\\policies\\test\\browser", "name": "A" },
            { "id": "CISTB-1.2", "cisId": "1.2", "profile": "L1", "appliesTo": "Both", "group": "Registry", "area": "Browser", "title": "Ensure 'B' is set to 'Disabled'",
              "applicable": true, "severity": "Medium", "operator": "eq", "expected": 0, "hive": "Machine", "key": "software\\policies\\test\\browser", "name": "B" }
          ]
        }
        """), id);

    private static readonly IApplicationDetector[] Detectors = { new OfficeApplication(), new TestBrowser() };

    private async Task<(int Exit, string Output, string Error, JsonElement? Json)> RunAsync(IReadOnlyList<LocalCatalog>? catalogs, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false, Detectors,
                catalogs ?? LocalCatalog.Applications.Where(c => c.Application != TestBrowser.Application)
                    .Concat(new[] { BrowserCatalog("cis-browser-new", "120"), BrowserCatalog("cis-browser-old", "100") }).ToList())
            .RunAsync(args.Concat(new[] { "--output", Path.Combine(_folder, "run.json") }).ToArray());
        var file = Directory.GetFiles(_folder, "run.json").SingleOrDefault();
        if (file is null)
        {
            return (exit, output.ToString(), error.ToString(), null);
        }

        using var document = JsonDocument.Parse(File.ReadAllText(file));
        return (exit, output.ToString(), error.ToString(), document.RootElement.Clone());
    }

    /// <summary>The Windows 11 seed (with Office) and the test browser in version <paramref name="version"/>, A met and B not.</summary>
    private string SeedWithBrowser(string version)
    {
        var seed = JsonDocument.Parse(File.ReadAllText(Seed("seed-windows11.json"))).RootElement;
        var registry = seed.GetProperty("registry").EnumerateObject().ToDictionary(p => p.Name, p => (object)p.Value.Clone());
        registry[TestBrowser.Key + "|pv"] = version;
        registry[@"software\policies\test\browser|A"] = 1;
        registry[@"software\policies\test\browser|B"] = 1;
        var root = seed.EnumerateObject().ToDictionary(p => p.Name, p => (object)p.Value.Clone());
        root["registry"] = registry;
        var path = Path.Combine(_folder, $"seed-browser-{version}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(root));
        return path;
    }

    // ---------------------------------------------------------------- versions and catalogs

    [Theory]
    [InlineData("128.0.6613.120", "120", true)]
    [InlineData("120", "120.0.0", true)]
    [InlineData("119.9", "120", false)]
    [InlineData("16.0.18925.20158", "16.0", true)]
    [InlineData("", "1", false)]
    [InlineData("abc", "1", false)]
    public void Versions_are_compared_by_their_numbers(string version, string minimum, bool atLeast) =>
        Assert.Equal(atLeast, ApplicationVersions.AtLeast(version, minimum));

    [Fact]
    public void A_catalog_reads_its_minimum_version_and_needs_an_application_for_it()
    {
        Assert.Equal("120", BrowserCatalog("cis-browser", "120").MinimumVersion);
        Assert.Null(LocalCatalog.Office.MinimumVersion);
        Assert.All(LocalCatalog.Applications, c => Assert.True(c.IsApplication));
        Assert.Contains(LocalCatalog.Office, LocalCatalog.Applications);

        var noApplication = """{ "catalogId": "x", "source": "CIS Benchmark", "benchmark": "CIS X", "minimumVersion": "1", "settings": [] }""";
        Assert.Throws<InvalidDataException>(() => LocalCatalog.Parse(Encoding.UTF8.GetBytes(noApplication), "x"));
    }

    [Fact]
    public void Every_builtin_application_has_a_catalog_and_a_known_id()
    {
        var schema = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json"))).RootElement;
        var ids = schema.GetProperty("$defs").GetProperty("applicationBaseline").GetProperty("properties").GetProperty("id").GetProperty("enum")
            .EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.All(ApplicationDetectors.Builtin, d =>
        {
            Assert.Contains(d.Id, ids);
            Assert.Contains(LocalCatalog.Applications, c => c.Application == d.Id);
        });
    }

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task Two_applications_are_checked_each_against_the_first_catalog_that_covers_it()
    {
        var (exit, output, _, json) = await RunAsync(null, "--simulate", "--data-seed", SeedWithBrowser("128.0.6613.120"), "--benchmark", "cis-win11", "--language", "en");
        Assert.Equal(0, exit);
        Assert.Contains("Microsoft Office: Microsoft 365 Apps for enterprise", output);
        Assert.Contains("Test Browser: Test Browser 128.0.6613.120, 2 settings of CIS Test Browser Benchmark 120", output);

        var applications = json!.Value.GetProperty("applicationBaselines").EnumerateArray().ToList();
        Assert.Equal(new[] { "microsoft-office", "google-chrome" }, applications.Select(a => a.GetProperty("id").GetString()));
        var browser = applications[1];
        Assert.True(browser.GetProperty("assessed").GetBoolean());
        Assert.Equal("cis-browser-new", browser.GetProperty("baseline").GetProperty("id").GetString());

        // the installation of another application has product and version only, Office keeps its own fields
        var installation = browser.GetProperty("installation");
        Assert.Equal(new[] { "product", "version" }, installation.EnumerateObject().Select(p => p.Name));
        Assert.Equal("128.0.6613.120", installation.GetProperty("version").GetString());
        Assert.Equal("ClickToRun", applications[0].GetProperty("installation").GetProperty("installType").GetString());

        var statuses = browser.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("id").GetString()!, i => i.GetProperty("displayStatus").GetString());
        Assert.Equal("pass", statuses["CISTB-1.1"]);
        Assert.Equal("fail", statuses["CISTB-1.2"]);
        Assert.Equal("Found: Test Browser 128.0.6613.120. In addition to the baseline of the operating system, Test Browser was checked against CIS Test Browser Benchmark 120: 2 settings. The results do not enter the rating of the operating system.",
            browser.GetProperty("text").GetString());

        // nothing of the browser is in the document of the system
        Assert.DoesNotContain(json.Value.GetProperty("items").EnumerateArray(), i => i.GetProperty("id").GetString()!.StartsWith("CISTB-", StringComparison.Ordinal));
        Assert.DoesNotContain("CISTB-", json.Value.GetProperty("actionPlan").GetRawText());
    }

    [Fact]
    public async Task An_older_version_takes_the_older_catalog_and_one_older_than_every_catalog_is_listed_but_not_checked()
    {
        var (_, output, _, json) = await RunAsync(null, "--simulate", "--data-seed", SeedWithBrowser("110.0"), "--benchmark", "cis-win11", "--language", "en");
        Assert.Contains("2 settings of CIS Test Browser Benchmark 100", output);
        Assert.Equal("cis-browser-old", json!.Value.GetProperty("applicationBaselines")[1].GetProperty("baseline").GetProperty("id").GetString());

        File.Delete(Directory.GetFiles(_folder, "run.json").Single());
        var (_, _, error, old) = await RunAsync(null, "--simulate", "--data-seed", SeedWithBrowser("90.1"), "--benchmark", "cis-win11", "--language", "de");
        Assert.Contains("Test Browser 90.1 is not covered by the included baselines of Test Browser", error);
        var browser = old!.Value.GetProperty("applicationBaselines")[1];
        Assert.False(browser.GetProperty("assessed").GetBoolean());
        Assert.Equal(JsonValueKind.Null, browser.GetProperty("baseline").ValueKind);
        Assert.Equal(0, browser.GetProperty("items").GetArrayLength());
        Assert.StartsWith("Gefunden: Test Browser 90.1. Keine der mitgelieferten Baselines", browser.GetProperty("text").GetString());
    }

    [Fact]
    public async Task Skip_app_leaves_out_one_application_and_no_apps_all_of_them()
    {
        var seed = SeedWithBrowser("128.0");
        var (_, output, _, json) = await RunAsync(null, "--simulate", "--data-seed", seed, "--benchmark", "cis-win11", "--language", "en", "--skip-app", "microsoft-office");
        Assert.Contains("Microsoft Office: not checked (--skip-app)", output);
        Assert.Equal("google-chrome", Assert.Single(json!.Value.GetProperty("applicationBaselines").EnumerateArray()).GetProperty("id").GetString());

        File.Delete(Directory.GetFiles(_folder, "run.json").Single());
        (_, output, _, json) = await RunAsync(null, "--simulate", "--data-seed", seed, "--benchmark", "cis-win11", "--language", "en", "--no-apps");
        Assert.Contains("Microsoft Office: not checked (--no-apps)", output);
        Assert.Contains("Test Browser: not checked (--no-apps)", output);
        Assert.Equal(0, json!.Value.GetProperty("applicationBaselines").GetArrayLength());
    }

    [Fact]
    public async Task An_unknown_application_is_an_invalid_command_line()
    {
        var (exit, _, error, json) = await RunAsync(null, "--simulate", "--benchmark", "cis-win11", "--language", "en", "--skip-app", "notepad");
        Assert.Equal(BaselineRunner.InvalidCommandLine, exit);
        Assert.Contains("There is no application 'notepad'", error);
        Assert.Null(json);
    }

    [Fact]
    public async Task Deviations_of_an_application_count_for_fail_on()
    {
        var (exit, _, _, _) = await RunAsync(new[] { BrowserCatalog("cis-browser", "1") },
            "--simulate", "--data-seed", SeedWithBrowser("128.0"), "--benchmark", "cis-win11", "--language", "en", "--skip-app", "microsoft-office", "--fail-on", "any");
        Assert.Equal(BaselineRunner.DeviationsFound, exit);
    }

    [Fact]
    public async Task A_catalog_file_that_names_an_application_is_used_for_it_and_is_no_baseline_of_the_system()
    {
        var path = Path.Combine(_folder, "office-custom.json");
        File.WriteAllText(path, """
            { "catalogId": "custom-office", "version": 1, "source": "CIS Benchmark", "benchmark": "CIS Custom Office", "application": "microsoft-office",
              "settings": [ { "id": "CUSTOFF-1", "cisId": "1", "profile": "L1", "appliesTo": "Both", "group": "Registry", "area": "Office", "title": "Ensure 'X' is set to 'Enabled'",
                              "applicable": true, "severity": "Low", "operator": "eq", "expected": 1, "hive": "Machine", "key": "software\\policies\\custom", "name": "X" } ] }
            """);
        var (exit, output, _, json) = await RunAsync(LocalCatalog.Applications, "--simulate", "--data-seed", Seed("seed-windows11.json"), "--language", "en", "--catalog", path);
        Assert.Equal(0, exit);
        Assert.Contains("1 settings of CIS Custom Office", output);
        Assert.Equal("custom-office", json!.Value.GetProperty("applicationBaselines")[0].GetProperty("baseline").GetProperty("id").GetString());
        Assert.NotEqual("custom-office", json.Value.GetProperty("scannerData").GetProperty("baseline").GetProperty("id").GetString());
    }
}
