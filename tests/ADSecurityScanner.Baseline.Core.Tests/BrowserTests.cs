using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Google Chrome and Mozilla Firefox: the CIS catalogs, finding the installations and the check next to the baseline of the system.</summary>
public class BrowserTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "browser-tests-" + Guid.NewGuid().ToString("N"));

    public BrowserTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    // Firefox has two catalogs (102 and the GPO benchmark): the one of the GPO benchmark is meant here
    private static LocalCatalog Catalog(string application) =>
        LocalCatalog.Applications.Single(c => c.Application == application && c.Id != "cis-firefox102");

    private async Task<(int Exit, string Output, string Error, JsonElement Json)> RunAsync(string seed, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false)
            .RunAsync(new[] { "--simulate", "--data-seed", seed, "--benchmark", "cis-win11" }.Concat(args)
                .Concat(new[] { "--output", Path.Combine(_folder, "run.json") }).ToArray());
        var file = Directory.GetFiles(_folder, "run.json").Single();
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        File.Delete(file);
        return (exit, output.ToString(), error.ToString(), document.RootElement.Clone());
    }

    /// <summary>The Windows 11 seed with the registry values of <paramref name="replace"/> instead of the ones of Edge, Chrome and Firefox.</summary>
    private string SeedWith(IDictionary<string, object> replace)
    {
        var seed = JsonDocument.Parse(File.ReadAllText(Seed("seed-windows11.json"))).RootElement;
        var registry = seed.GetProperty("registry").EnumerateObject()
            .Where(p => !p.Name.StartsWith(@"software\mozilla\", StringComparison.Ordinal) && !p.Name.StartsWith(@"software\wow6432node\google\update\", StringComparison.Ordinal)
                        && !p.Name.StartsWith(@"software\wow6432node\microsoft\edgeupdate\clients\", StringComparison.Ordinal))
            .ToDictionary(p => p.Name, p => (object)p.Value.Clone());
        foreach (var (name, value) in replace)
        {
            registry[name] = value;
        }

        var root = seed.EnumerateObject().ToDictionary(p => p.Name, p => (object)p.Value.Clone());
        root["registry"] = registry;
        var path = Path.Combine(_folder, "seed-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(root));
        return path;
    }

    private static Func<string, string, RegistryRead> Registry(params (string Key, string Name, string Value)[] values) =>
        (key, name) => values.FirstOrDefault(v => v.Key == key && v.Name == name) is { Key: not null } v
            ? new RegistryRead(RegistryReadState.Found, Text: v.Value, Kind: "REG_SZ")
            : RegistryRead.NotFound;

    private static bool NoService(string name) => false;

    // ---------------------------------------------------------------- the catalogs

    [Fact]
    public void The_chrome_catalog_is_the_archived_benchmark_v3()
    {
        var chrome = Catalog(LocalCatalog.GoogleChrome);
        Assert.Equal("cis-chrome", chrome.Id);
        Assert.Equal("CIS Google Chrome Benchmark v3.0.0", chrome.Name);
        Assert.True(chrome.Archived);
        Assert.True(chrome.IsCis);
        Assert.Null(chrome.MinimumVersion);
        Assert.Equal(118, chrome.Settings.Count);
        Assert.Equal(16, chrome.Settings.Count(s => !s.Automated));
        Assert.All(chrome.Settings, s =>
        {
            Assert.StartsWith("CISCHR-", s.Id);
            Assert.Equal("Machine", s.Base.Hive);
            Assert.True(s.Automated is false || s.Base.Key.StartsWith(@"software\policies\google\", StringComparison.Ordinal), s.Id);
        });
        Assert.Equal(new[] { "Attack Surface Reduction", "Data Loss Prevention", "Enforced Defaults", "Forensics (Post Incident)", "Privacy" },
            chrome.Settings.Select(s => s.Base.Area).Distinct().Order());
        // a correction of the benchmark: its audit leaves "Google" out of the path
        Assert.Equal(@"software\policies\google\chrome\overridesecurityrestrictionsoninsecureorigin", chrome.Settings.Single(s => s.Id == "CISCHR-1.26").Base.Key);
        Assert.DoesNotContain(LocalCatalog.Builtin, c => c.Id == chrome.Id);
    }

    [Fact]
    public void The_firefox_catalog_is_the_gpo_benchmark_and_checks_every_setting_automatically()
    {
        var firefox = Catalog(LocalCatalog.MozillaFirefox);
        Assert.Equal("cis-firefox-esr", firefox.Id);
        Assert.Equal("CIS Mozilla Firefox ESR GPO Benchmark v1.0.1", firefox.Name);
        Assert.False(firefox.Archived);
        Assert.Equal("60", firefox.MinimumVersion);
        Assert.Equal(55, firefox.Settings.Count);
        Assert.All(firefox.Settings, s =>
        {
            Assert.StartsWith("CISFF-", s.Id);
            Assert.True(s.Automated, s.Id);
            Assert.StartsWith(@"software\policies\mozilla\firefox", s.Base.Key);
            Assert.Equal("Mozilla Firefox", s.Base.Area);
        });
        Assert.Equal(4, firefox.Settings.Count(s => s.Base.Profile == "L2"));
        // a correction of the benchmark: its audit names the key of Tracking Protection for the lock of the proxy settings
        Assert.Equal(@"software\policies\mozilla\firefox\proxy", firefox.Settings.Single(s => s.Id == "CISFF-1.1.19.2").Base.Key);
        Assert.Equal("Proxy Settings", firefox.Settings.Single(s => s.Id == "CISFF-1.1.19.2").Section);
    }

    // ---------------------------------------------------------------- detection

    [Fact]
    public void Chrome_is_found_by_google_update_and_else_by_its_uninstall_entry()
    {
        var chrome = new ChromeApplication();
        Assert.Null(chrome.Detect(Registry(), NoService));

        var update = chrome.Detect(Registry((@"software\wow6432node\google\update\clients\{8a69d345-d564-463c-aff1-a69d9e530f96}", "pv", "131.0.6778.86")), NoService);
        Assert.Equal(("Google Chrome", "131.0.6778.86"), (update!.Product, update.Version));
        Assert.Empty(update.Details);

        var uninstall = chrome.Detect(Registry((@"software\microsoft\windows\currentversion\uninstall\google chrome", "DisplayVersion", "120.0.6099.71")), NoService);
        Assert.Equal("120.0.6099.71", uninstall!.Version);
        Assert.Equal("Google Chrome 120.0.6099.71", uninstall.Display);
    }

    [Theory]
    [InlineData("128.5.1esr (x64 en-US)", false, null, "Mozilla Firefox ESR", "128.5.1", "x64", "ESR")]
    [InlineData("115.6.0 ESR (x86 de)", false, null, "Mozilla Firefox ESR", "115.6.0", "x86", "ESR")]
    [InlineData("133.0 (x64 de)", false, null, "Mozilla Firefox", "133.0", "x64", "Release")]
    [InlineData("128.5.1", true, "x86", "Mozilla Firefox ESR", "128.5.1", "x86", "ESR")]
    [InlineData("unknown", false, null, "Mozilla Firefox", "", null, "Release")]
    public void Firefox_reads_version_platform_and_channel_from_current_version(string text, bool esrKey, string? view, string product, string version, string? platform, string channel)
    {
        var installation = FirefoxApplication.Parse(text, esrKey, view);
        Assert.Equal((product, version, platform, channel), (installation.Product, installation.Version, installation.Platform, installation.Channel));
    }

    [Fact]
    public void Firefox_is_found_below_the_keys_of_firefox_and_firefox_esr_in_both_registry_views()
    {
        var firefox = new FirefoxApplication();
        Assert.Null(firefox.Detect(Registry(), NoService));
        var wow = (FirefoxInstallation)firefox.Detect(Registry((@"software\wow6432node\mozilla\mozilla firefox", "CurrentVersion", "102.15.0esr")), NoService)!;
        Assert.Equal(("102.15.0", "x86", "ESR"), (wow.Version, wow.Platform, wow.Channel));
        Assert.Equal(new[] { "platform", "channel" }, wow.Details.Select(d => d.Key));
        var esr = (FirefoxInstallation)firefox.Detect(Registry((@"software\mozilla\mozilla firefox esr", "CurrentVersion", "128.5.1 (x64 de)")), NoService)!;
        Assert.Equal(("Mozilla Firefox ESR", "x64"), (esr.Product, esr.Platform));
    }

    [Fact]
    public void Both_browsers_are_builtin_applications_with_a_catalog()
    {
        Assert.Equal(new[] { LocalCatalog.MicrosoftOffice, LocalCatalog.MicrosoftEdge, LocalCatalog.GoogleChrome, LocalCatalog.MozillaFirefox,
            LocalCatalog.MicrosoftDefenderAntivirus }, ApplicationDetectors.Ids);
        Assert.True(((IApplicationDetector)new FirefoxApplication()).Covers(new ApplicationInstallation("Mozilla Firefox ESR", "60.0"), Catalog(LocalCatalog.MozillaFirefox)));
        Assert.False(((IApplicationDetector)new FirefoxApplication()).Covers(new ApplicationInstallation("Mozilla Firefox", "52.9.0"), Catalog(LocalCatalog.MozillaFirefox)));
        Assert.True(((IApplicationDetector)new ChromeApplication()).Covers(new ApplicationInstallation("Google Chrome", "90.0"), Catalog(LocalCatalog.GoogleChrome)));
    }

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task Chrome_and_firefox_are_checked_after_office_and_kept_apart_from_the_baseline_of_the_system()
    {
        var (exit, output, _, json) = await RunAsync(Seed("seed-windows11.json"), "--language", "en");
        Assert.Equal(0, exit);
        Assert.Contains("Google Chrome: Google Chrome 131.0.6778.86, 118 settings of CIS Google Chrome Benchmark v3.0.0", output);
        Assert.Contains("Mozilla Firefox: Mozilla Firefox ESR 128.5.1, 51 settings of CIS Mozilla Firefox ESR GPO Benchmark v1.0.1", output);

        var applications = json.GetProperty("applicationBaselines").EnumerateArray().ToList();
        Assert.Equal(new[] { "microsoft-office", "microsoft-edge", "google-chrome", "mozilla-firefox", "microsoft-defender-antivirus" }, applications.Select(a => a.GetProperty("id").GetString()));

        var chrome = applications[2];
        Assert.Equal("cis-chrome", chrome.GetProperty("baseline").GetProperty("id").GetString());
        Assert.Contains("The benchmark is archived and no longer maintained", chrome.GetProperty("text").GetString());
        Assert.Equal(new[] { "product", "version" }, chrome.GetProperty("installation").EnumerateObject().Select(p => p.Name));
        var manual = chrome.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == "CISCHR-2.4.1");
        Assert.Equal("manual", manual.GetProperty("displayStatus").GetString());

        var firefox = applications[3];
        Assert.Equal("cis-firefox-esr", firefox.GetProperty("baseline").GetProperty("id").GetString());
        Assert.DoesNotContain("archived", firefox.GetProperty("text").GetString());
        var installation = firefox.GetProperty("installation");
        Assert.Equal(("x64", "ESR"), (installation.GetProperty("platform").GetString(), installation.GetProperty("channel").GetString()));
        Assert.Equal(4, firefox.GetProperty("baseline").GetProperty("excluded").GetProperty("byLevel").GetInt32());
        Assert.Equal(new[] { "Mozilla Firefox" }, firefox.GetProperty("areas").EnumerateArray().Select(a => a.GetProperty("title").GetString()));

        Assert.DoesNotContain(json.GetProperty("items").EnumerateArray(), i => i.GetProperty("id").GetString()!.StartsWith("CISCHR-", StringComparison.Ordinal)
                                                                              || i.GetProperty("id").GetString()!.StartsWith("CISFF-", StringComparison.Ordinal));
        Assert.DoesNotContain("CISFF-", json.GetProperty("actionPlan").GetRawText());
    }

    [Fact]
    public async Task The_german_file_says_that_the_chrome_benchmark_is_archived()
    {
        var (_, _, _, json) = await RunAsync(Seed("seed-windows11.json"), "--language", "de");
        var chrome = json.GetProperty("applicationBaselines").EnumerateArray().Single(a => a.GetProperty("id").GetString() == LocalCatalog.GoogleChrome);
        Assert.Contains("Der Benchmark ist archiviert und wird nicht mehr gepflegt: Richtlinien neuerer Versionen von Chrome prüft er nicht.", chrome.GetProperty("text").GetString());
    }

    [Fact]
    public async Task A_firefox_older_than_60_is_listed_but_not_checked_and_skip_app_leaves_out_chrome()
    {
        var seed = SeedWith(new Dictionary<string, object> { [@"software\mozilla\mozilla firefox|CurrentVersion"] = "52.9.0 (x86 en-US)" });
        var (_, output, error, json) = await RunAsync(seed, "--language", "en", "--skip-app", "google-chrome");
        Assert.Contains("Google Chrome: not checked (--skip-app)", output);
        Assert.Contains("Mozilla Firefox 52.9.0 is not covered by the included baselines of Mozilla Firefox", error);

        var applications = json.GetProperty("applicationBaselines").EnumerateArray().ToList();
        Assert.Equal(new[] { "microsoft-office", "mozilla-firefox", "microsoft-defender-antivirus" }, applications.Select(a => a.GetProperty("id").GetString()));
        Assert.False(applications[1].GetProperty("assessed").GetBoolean());
        Assert.Equal(0, applications[1].GetProperty("items").GetArrayLength());
    }

    [Fact]
    public async Task A_computer_without_browsers_says_so()
    {
        var (_, output, _, _) = await RunAsync(SeedWith(new Dictionary<string, object>()), "--language", "en");
        Assert.Contains("Microsoft Edge: not installed", output);
        Assert.Contains("Google Chrome: not installed", output);
        Assert.Contains("Mozilla Firefox: not installed", output);
    }
}
