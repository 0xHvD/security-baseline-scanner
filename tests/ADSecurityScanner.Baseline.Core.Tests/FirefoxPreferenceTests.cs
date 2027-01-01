using System.Text;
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

/// <summary>Firefox 102 ESR: the catalog of about:config preferences, the choice of one catalog per installation, the preference files and the assessment.</summary>
public class FirefoxPreferenceTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "firefox-tests-" + Guid.NewGuid().ToString("N"));

    public FirefoxPreferenceTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static LocalCatalog Firefox102 => LocalCatalog.Applications.Single(c => c.Id == "cis-firefox102");

    // ---------------------------------------------------------------- the catalog and its choice

    [Fact]
    public void The_firefox102_catalog_checks_preferences_and_stands_before_the_gpo_catalog()
    {
        var catalog = Firefox102;
        Assert.Equal("CIS Mozilla Firefox 102 ESR Benchmark v1.0.0", catalog.Name);
        Assert.Equal(("102", "102"), (catalog.MinimumVersion, catalog.MaximumVersion));
        Assert.True(catalog.Archived);
        Assert.Equal(63, catalog.Settings.Count);
        Assert.Equal(7, catalog.Settings.Count(s => !s.Automated));
        Assert.All(catalog.Settings, s =>
        {
            Assert.StartsWith("CISFF102-", s.Id);
            Assert.Equal(CollectorNames.FirefoxPrefs, s.Collector);
            Assert.Equal(ADSecurityScanner.Core.Models.BaselineGroup.Preference, s.Base.Group);
        });
        // corrections of the benchmark: preference names are case-sensitive; two values contradict the title or the type of the preference
        Assert.Equal("network.dns.disablePrefetch", catalog.Settings.Single(s => s.Id == "CISFF102-3.1").Base.Name);
        Assert.Equal("privacy.sanitize.sanitizeOnShutdown", catalog.Settings.Single(s => s.Id == "CISFF102-6.13").Base.Name);
        Assert.False(catalog.Settings.Single(s => s.Id == "CISFF102-6.3").Automated);
        Assert.False(catalog.Settings.Single(s => s.Id == "CISFF102-6.10").Automated);
        Assert.Equal("oneOf", catalog.Settings.Single(s => s.Id == "CISFF102-4.3").Base.Operator);
        Assert.Equal("le", catalog.Settings.Single(s => s.Id == "CISFF102-7.10").Base.Operator);

        var ids = LocalCatalog.Applications.Select(c => c.Id).ToList();
        Assert.True(ids.IndexOf("cis-firefox102") < ids.IndexOf("cis-firefox-esr"));
    }

    [Theory]
    [InlineData("102.15.1", "cis-firefox102")]
    [InlineData("102.0", "cis-firefox102")]
    [InlineData("115.0", "cis-firefox-esr")]
    [InlineData("128.5.1", "cis-firefox-esr")]
    [InlineData("101.0", "cis-firefox-esr")]
    [InlineData("103.0", "cis-firefox-esr")]
    [InlineData("52.9.0", null)]
    [InlineData("", null)]
    public void Every_firefox_gets_exactly_one_catalog(string version, string? expected)
    {
        IApplicationDetector firefox = new FirefoxApplication();
        var installation = new ApplicationInstallation("Mozilla Firefox ESR", version);
        var chosen = LocalCatalog.Applications.FirstOrDefault(c => c.Application == LocalCatalog.MozillaFirefox && firefox.Covers(installation, c));
        Assert.Equal(expected, chosen?.Id);
    }

    [Theory]
    [InlineData("102.15.1", "102", true)]
    [InlineData("102", "102", true)]
    [InlineData("103.0", "102", false)]
    [InlineData("101.9", "102", true)]
    [InlineData("102.5.3", "102.5", true)]
    [InlineData("102.6", "102.5", false)]
    [InlineData("", "102", false)]
    public void At_most_compares_up_to_the_places_of_the_maximum(string version, string maximum, bool expected) =>
        Assert.Equal(expected, ApplicationVersions.AtMost(version, maximum));

    [Theory]
    [InlineData("""{ "catalogId": "x", "benchmark": "Test", "source": "Test", "maximumVersion": "102", "settings": [] }""", "no application")]
    [InlineData("""{ "catalogId": "x", "benchmark": "Test", "source": "Test", "application": "mozilla-firefox", "minimumVersion": "103", "maximumVersion": "102", "settings": [] }""", "lower than")]
    [InlineData("""{ "catalogId": "x", "benchmark": "Test", "source": "Test", "application": "mozilla-firefox", "maximumVersion": "latest", "settings": [] }""", "no version")]
    public void A_wrong_maximum_version_is_rejected(string json, string message)
    {
        var ex = Assert.Throws<InvalidDataException>(() => LocalCatalog.Parse(Encoding.UTF8.GetBytes(json), "x"));
        Assert.Contains(message, ex.Message);
    }

    // ---------------------------------------------------------------- reading the files

    [Fact]
    public void The_parser_reads_literal_calls_and_counts_the_others()
    {
        var result = FirefoxPrefsParser.Parse("""
            // first line is a comment
            lockPref("app.update.enabled", true);
            pref("browser.startup.homepage", "https://intranet.example.com//start"); // a URL with two slashes
            defaultPref('security.OCSP.enabled', 2);
            /* lockPref("commented.out", false); */
            pref("a.locked", -1, locked);
            lockPref("text.with.quote", "say \"hi\"");
            lockPref("computed", getenv("USERNAME"));
            # a hash comment of prefs.js
            user_pref("signon.rememberSignons", false);
            unlockPref("app.update.enabled");
            """);
        Assert.Equal(new[] { "app.update.enabled", "browser.startup.homepage", "security.OCSP.enabled", "a.locked", "text.with.quote", "signon.rememberSignons" },
            result.Calls.Select(c => c.Name));
        Assert.Equal("https://intranet.example.com//start", result.Calls[1].Value.Text);
        Assert.Equal((PrefValue.Int, -1L, true), (result.Calls[3].Value.Type, result.Calls[3].Value.Number!.Value, result.Calls[3].Locked));
        Assert.Equal("say \"hi\"", result.Calls[4].Value.Text);
        Assert.Equal(2, result.NotUnderstood);
    }

    [Fact]
    public void An_obscured_autoconfig_file_is_shifted_back() =>
        Assert.Equal("lockPref(\"x\", 1);", FirefoxPrefsParser.DecodeAutoconfig(Encoding.UTF8.GetBytes("lockPref(\"x\", 1);").Select(b => (byte)(b + 13)).ToArray(), 13));

    [Fact]
    public void The_reader_reads_defaults_autoconfig_and_profiles_and_resolves_like_firefox()
    {
        var install = Path.Combine(_folder, "Mozilla Firefox");
        Directory.CreateDirectory(Path.Combine(install, "defaults", "pref"));
        File.WriteAllText(Path.Combine(install, "defaults", "pref", "local-settings.js"),
            "pref(\"general.config.obscure_value\", 0);\npref(\"general.config.filename\", \"mozilla.cfg\");\npref(\"geo.enabled\", false);\n");
        File.WriteAllText(Path.Combine(install, "mozilla.cfg"), "//\nlockPref(\"app.update.enabled\", true);\npref(\"network.cookie.cookieBehavior\", 5);\n");
        var data = Path.Combine(_folder, "user", "Mozilla", "Firefox");
        Directory.CreateDirectory(Path.Combine(data, "Profiles", "abc.default-esr"));
        File.WriteAllText(Path.Combine(data, "profiles.ini"), "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-esr\nIsRelative=1\nPath=Profiles/abc.default-esr\n");
        File.WriteAllText(Path.Combine(data, "Profiles", "abc.default-esr", "prefs.js"),
            "user_pref(\"app.update.enabled\", false);\nuser_pref(\"geo.enabled\", true);\nuser_pref(\"network.cookie.cookieBehavior\", 1);\n");
        File.WriteAllText(Path.Combine(data, "Profiles", "abc.default-esr", "user.js"), "user_pref(\"geo.enabled\", false);\n");

        var prefs = FirefoxPreferenceReader.Read(install, new[] { new FirefoxPreferenceReader.UserFolder("S-1-5-21-1-2-3-1001", data) });
        Assert.Equal("mozilla.cfg", prefs.AutoconfigFile);
        Assert.Empty(prefs.Warnings);
        var profile = Assert.Single(prefs.Profiles);
        Assert.Equal(@"S-1-5-21-1-2-3-1001\abc.default-esr", profile.Label);
        Assert.Equal(@"%APPDATA%\Mozilla\Firefox\Profiles\abc.default-esr\prefs.js", profile.File);

        // locked wins over the profile, pref() of the autoconfig file as well; user.js wins over prefs.js; the default applies without a user value
        Assert.Equal((PrefKind.Locked, "true"), (prefs.Resolve("app.update.enabled", profile)!.Kind, prefs.Resolve("app.update.enabled", profile)!.Value.Text));
        Assert.Equal((PrefKind.Autoconfig, "5"), (prefs.Resolve("network.cookie.cookieBehavior", profile)!.Kind, prefs.Resolve("network.cookie.cookieBehavior", profile)!.Value.Text));
        Assert.Equal("false", prefs.Resolve("geo.enabled", profile)!.Value.Text);
        Assert.EndsWith("user.js", prefs.Resolve("geo.enabled", profile)!.File);
        Assert.Equal(PrefKind.Default, prefs.Resolve("geo.enabled", null)!.Kind);
        Assert.Null(prefs.Resolve("App.update.enabled", profile));
    }

    [Fact]
    public void A_missing_autoconfig_file_is_a_warning()
    {
        var install = Path.Combine(_folder, "ff");
        Directory.CreateDirectory(Path.Combine(install, "defaults", "pref"));
        File.WriteAllText(Path.Combine(install, "defaults", "pref", "autoconfig.js"), "pref(\"general.config.filename\", \"firefox.cfg\");");
        var prefs = FirefoxPreferenceReader.Read(install, Array.Empty<FirefoxPreferenceReader.UserFolder>());
        Assert.Contains(prefs.Warnings, w => w.Contains("firefox.cfg", StringComparison.Ordinal));
    }

    // ---------------------------------------------------------------- the assessment

    private static LocalResult Evaluate(string id, string firefoxPrefs)
    {
        var probe = SimulatedMachineProbe.FromJson($$"""{ "os": { "build": 19045, "productType": "WinNT", "edition": "Enterprise" }, "firefoxPrefs": {{firefoxPrefs}} }""");
        var setting = Firefox102.Settings.Single(s => s.Id == id);
        var snapshot = MachineSnapshot.Collect(probe, probe.GetOsInfo(), new[] { setting });
        return LocalBaselineEngine.EvaluateOne(setting, snapshot);
    }

    private const string Defaults = """ "defaults": { "general.config.filename": "mozilla.cfg", "general.config.obscure_value": 0 } """;

    [Fact]
    public void A_locked_value_holds_for_every_profile()
    {
        var result = Evaluate("CISFF102-6.8", $$"""{ {{Defaults}}, "lockPref": { "signon.rememberSignons": false }, "profiles": [ { "name": "a", "prefs": { "signon.rememberSignons": true } } ] }""");
        Assert.Equal(LocalStatus.Compliant, result.Status);
        Assert.Equal((ImplementationKind.LocalPolicy, "firefox-locked"), (result.Implementation!.Kind, result.Implementation.Basis));
        Assert.Equal(@"C:\Program Files\Mozilla Firefox\mozilla.cfg", result.Source!.Path);
    }

    [Fact]
    public void Without_an_enforced_value_the_worst_profile_decides()
    {
        var result = Evaluate("CISFF102-6.8", $$"""{ {{Defaults}}, "profiles": [ { "name": "a", "prefs": { "signon.rememberSignons": false } }, { "name": "b", "prefs": { "signon.rememberSignons": true } } ] }""");
        Assert.Equal(LocalStatus.Deviates, result.Status);
        Assert.Contains("1 of 2 Firefox profiles", result.Actual);
        Assert.Equal((ImplementationKind.LocalSetting, "firefox-user-pref"), (result.Implementation!.Kind, result.Implementation.Basis));
    }

    [Fact]
    public void A_value_of_the_wrong_type_deviates()
    {
        var result = Evaluate("CISFF102-6.8", $$"""{ {{Defaults}}, "lockPref": { "signon.rememberSignons": "false" } }""");
        Assert.Equal(LocalStatus.Deviates, result.Status);
        Assert.Contains("set as string", result.Note);
    }

    [Fact]
    public void A_preference_nothing_sets_is_not_configured_and_without_profiles_the_value_of_a_new_profile_is_shown()
    {
        var result = Evaluate("CISFF102-4.5", $$"""{ {{Defaults}} }""");
        Assert.Equal(LocalStatus.NotConfigured, result.Status);
        Assert.Equal(ImplementationKind.Default, result.Implementation!.Kind);
        Assert.Contains("No Firefox profile was found", result.Note);

        var allowed = Evaluate("CISFF102-4.3", $$"""{ {{Defaults}}, "defaultPref": { "security.OCSP.enabled": 2 } }""");
        Assert.Equal(LocalStatus.Compliant, allowed.Status);
        Assert.Equal("firefox-default", allowed.Implementation!.Basis);
    }

    [Fact]
    public void Unreadable_preferences_and_profiles_are_not_assessable()
    {
        Assert.Equal(LocalStatus.NotAssessable, Evaluate("CISFF102-6.8", """{ "error": "access denied" }""").Status);
        var profile = Evaluate("CISFF102-6.8", $$"""{ {{Defaults}}, "profiles": [ { "name": "a", "error": "locked file" } ] }""");
        Assert.Equal(LocalStatus.NotAssessable, profile.Status);
    }

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task The_windows10_seed_checks_firefox_102_against_the_102_catalog()
    {
        var output = new StringWriter();
        var exit = await new BaselineRunner(output, new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(new[]
        {
            "--simulate", "--data-seed", Path.Combine(AppContext.BaseDirectory, "data", "baseline", "seed-windows10-22h2.json"), "--benchmark", "cis-win10",
            "--language", "en", "--output", Path.Combine(_folder, "run.json")
        });
        Assert.Equal(0, exit);
        Assert.Contains("Mozilla Firefox: Mozilla Firefox ESR 102.15.1, 52 settings of CIS Mozilla Firefox 102 ESR Benchmark v1.0.0", output.ToString());

        using var document = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(_folder, "run.json").Single()));
        var firefox = document.RootElement.GetProperty("applicationBaselines").EnumerateArray().Single(a => a.GetProperty("id").GetString() == LocalCatalog.MozillaFirefox);
        Assert.Equal("cis-firefox102", firefox.GetProperty("baseline").GetProperty("id").GetString());
        Assert.Contains("about:config preferences", firefox.GetProperty("text").GetString());
        var item = firefox.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == "CISFF102-6.9");
        Assert.Equal("firefox-prefs", item.GetProperty("setting").GetProperty("source").GetProperty("collector").GetString());
        Assert.Equal("Deviates", item.GetProperty("status").GetString());
    }
}
