using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Microsoft Defender Antivirus: the CIS catalog, finding it, passive mode and another antivirus, and the check next to a CIS baseline only.</summary>
public class DefenderTests : IDisposable
{
    private const string Key = @"software\microsoft\windows defender";

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "defender-tests-" + Guid.NewGuid().ToString("N"));

    public DefenderTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static LocalCatalog Catalog => LocalCatalog.Applications.Single(c => c.Id == "cis-defender");

    private static void NoMdm(JsonNode seed) => seed["policy"]!["mdm"]!["enrolled"] = false;

    private static Func<string, string, RegistryRead> Registry(params (string Key, string Name, object Value)[] values) =>
        (key, name) => values.FirstOrDefault(v => v.Key == key && v.Name == name) is { Key: not null } v
            ? v.Value is int number ? RegistryRead.Dword(number) : RegistryRead.String((string)v.Value)
            : RegistryRead.NotFound;

    private static DefenderInstallation? Detect(params (string Key, string Name, object Value)[] values) =>
        (DefenderInstallation?)new DefenderApplication().Detect(Registry(values), name => name == "WinDefend");

    /// <summary>Runs a seed, changed by <paramref name="change"/>; returns the output, the warnings, the file and the chapter of Defender.</summary>
    private async Task<(string Output, string Error, JsonElement Json, JsonElement Defender)> RunAsync(string seedName, string benchmark, string language = "en",
        Action<JsonObject>? change = null, params string[] args)
    {
        var seed = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "data", "baseline", seedName)))!.AsObject();
        change?.Invoke(seed);
        var path = Path.Combine(_folder, "seed.json");
        File.WriteAllText(path, seed.ToJsonString());
        StringWriter output = new(), error = new();
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false)
            .RunAsync(new[] { "--simulate", "--data-seed", path, "--benchmark", benchmark, "--language", language, "--output", Path.Combine(_folder, "run.json") }.Concat(args).ToArray());
        Assert.Equal(0, exit);
        var file = Directory.GetFiles(_folder, "run.json").Single();
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        File.Delete(file);
        var json = document.RootElement.Clone();
        return (output.ToString(), error.ToString(), json,
            json.GetProperty("applicationBaselines").EnumerateArray().SingleOrDefault(a => a.GetProperty("id").GetString() == LocalCatalog.MicrosoftDefenderAntivirus));
    }

    private static void AssertNotAssessed(JsonElement chapter)
    {
        Assert.False(chapter.GetProperty("assessed").GetBoolean());
        Assert.Equal(JsonValueKind.Null, chapter.GetProperty("baseline").ValueKind);
        Assert.Equal(JsonValueKind.Null, chapter.GetProperty("rating").ValueKind);
        Assert.Empty(chapter.GetProperty("items").EnumerateArray());
    }

    // ---------------------------------------------------------------- the catalog

    [Fact]
    public void The_defender_catalog_is_the_benchmark_v1_0_1_and_checks_everything()
    {
        var defender = Catalog;
        Assert.Equal("cis-defender", defender.Id);
        Assert.Equal("CIS Microsoft Defender Antivirus Benchmark v1.0.1", defender.Name);
        Assert.True(defender.IsCis);
        Assert.Equal(new[] { "win10", "win11", "server2019", "server2022", "server2025" }, defender.WindowsVersions);
        Assert.Equal(59, defender.Settings.Count);
        Assert.Equal(55, defender.Settings.Count(s => s.Base.Profile == "L1"));
        Assert.Equal(4, defender.Settings.Count(s => s.Base.Profile == "L2"));
        Assert.All(defender.Settings, s =>
        {
            Assert.StartsWith("CISDEF-", s.Id);
            Assert.True(s.Automated, s.Id);
            Assert.Equal("Machine", s.Base.Hive);
            Assert.StartsWith(@"software\policies\microsoft\windows defender", s.Base.Key);
        });
        Assert.Equal(12, defender.Settings.Select(s => s.Base.Area).Distinct().Count());
        // the recommendations directly below chapter 1 belong to the chapter
        Assert.Equal("Microsoft Defender Antivirus", defender.Settings.Single(s => s.Id == "CISDEF-1.16").Base.Area);
        Assert.DoesNotContain(LocalCatalog.Builtin, c => c.Id == defender.Id);
    }

    [Theory]
    [InlineData("CISDEF-1.13.8", "ScheduleQuickScanTime", "Low")]
    [InlineData("CISDEF-1.13.9", "ScheduleTime", "Low")]
    public void One_or_higher_is_checked_as_at_least_one(string id, string name, string severity)
    {
        var setting = Catalog.Settings.Single(s => s.Id == id).Base;
        Assert.Equal((name, "ge", (long?)1, severity), (setting.Name, setting.Operator, setting.ExpectedNumber, setting.Severity));
    }

    [Fact]
    public void The_protection_itself_weighs_high_and_the_title_of_the_cloud_protection_level_is_corrected()
    {
        Assert.Equal("High", Catalog.Settings.Single(s => s.Base.Name == "DisableRealtimeMonitoring").Base.Severity);
        Assert.Equal("Medium", Catalog.Settings.Single(s => s.Base.Name == "DisableArchiveScanning").Base.Severity);
        Assert.Contains("is set to 'Enabled: Moderate blocking level'", Catalog.Settings.Single(s => s.Id == "CISDEF-1.7.2").Base.Title);
    }

    // ---------------------------------------------------------------- detection

    [Fact]
    public void Defender_is_found_by_its_service_with_the_version_of_the_platform_else_of_the_engine()
    {
        Assert.Null(new DefenderApplication().Detect(Registry((Key, "InstallLocation", @"C:\Program Files\Windows Defender\")), _ => false));

        var engine = (Key + @"\signature updates", "EngineVersion", (object)"1.1.24090.11");
        var platform = Detect((Key, "InstallLocation", @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\"), engine);
        Assert.Equal("Microsoft Defender Antivirus 4.18.24090.11", platform!.Display);
        Assert.False(platform.Passive);

        Assert.Equal("Microsoft Defender Antivirus 1.1.24090.11 (Engine)", Detect((Key, "InstallLocation", @"C:\Program Files\Windows Defender\"), engine)!.Display);
        Assert.Equal("Microsoft Defender Antivirus", Detect()!.Display);
        Assert.Equal(LocalCatalog.MicrosoftDefenderAntivirus, ApplicationDetectors.Ids[^1]);
    }

    [Theory]
    [InlineData(Key, "PassiveMode", 1, true)]
    [InlineData(Key, "PassiveMode", 0, false)]
    [InlineData(@"software\policies\microsoft\windows advanced threat protection", "ForceDefenderPassiveMode", 1, true)]
    [InlineData(@"software\policies\microsoft\windows advanced threat protection", "ForceDefenderPassiveMode", 0, false)]
    public void Defender_in_passive_mode_is_not_covered(string key, string name, int value, bool passive)
    {
        var found = Detect((key, name, value))!;
        Assert.Equal(passive, found.Passive);
        Assert.Equal(!passive, new DefenderApplication().Covers(found, Catalog));
    }

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task A_computer_managed_by_mdm_gets_the_intune_benchmark_and_only_that()
    {
        var (output, _, _, defender) = await RunAsync("seed-windows11.json", "cis-win11");
        Assert.Contains("52 settings of CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.1", output);
        Assert.Equal("cis-defender-intune", defender.GetProperty("baseline").GetProperty("id").GetString());
        var items = defender.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("id").GetString()!, i => i.GetProperty("status").GetString());
        Assert.All(items.Keys, id => Assert.StartsWith("CISDEFI-", id));
        Assert.Equal("Compliant", items["CISDEFI-2.10"]);
        Assert.Equal("Deviates", items["CISDEFI-2.11"]);
        Assert.DoesNotContain(items["CISDEFI-2.3"], new[] { "Deviates", "NotConfigured" });
        Assert.DoesNotContain(items["CISDEFI-2.48"], new[] { "Compliant", "Deviates" });
    }

    [Theory]
    [InlineData("{0}=1|11111111-1111-1111-1111-111111111111=2", RegistryReadState.Found, 1)]
    [InlineData("11111111-1111-1111-1111-111111111111=2\n{0}=6", RegistryReadState.Found, 6)]
    [InlineData("11111111-1111-1111-1111-111111111111=2", RegistryReadState.NotFound, null)]
    [InlineData("{0}=block", RegistryReadState.Failed, null)]
    public void A_rule_of_mdm_is_read_from_the_list_of_the_winning_provider(string rules, RegistryReadState state, int? mode)
    {
        const string guid = "56a863a9-875e-4185-98a7-b882c64b5ce5";
        var read = MdmAsrRules.Read((key, name) => (key, name) switch
        {
            (MdmAsrRules.CurrentKey, MdmAsrRules.WinningProviderName) => RegistryRead.String("P"),
            (_, MdmAsrRules.RulesName) when key == MdmAsrRules.ProviderKey("P") => RegistryRead.String(rules.Replace("{0}", guid)),
            _ => RegistryRead.NotFound
        }, guid);
        Assert.Equal((state, mode), (read.State, (int?)read.Number));
    }

    private const string Wd = @"software\policies\microsoft\windows defender";

    /// <summary>The result of one setting of the Intune catalog on a computer with MDM; <paramref name="values"/> are "key|name=value".</summary>
    private static LocalResult OnMdm(string id, string preferences, params string[] values)
    {
        var registry = new JsonObject();
        foreach (var value in values)
        {
            var pair = value.Split('=', 2);
            registry[pair[0]] = int.TryParse(pair[1], out var number) ? number : pair[1];
        }

        var seed = new JsonObject
        {
            ["os"] = JsonNode.Parse("""{ "build": 26200, "productType": "WinNT", "domainJoined": true }"""),
            ["registry"] = registry, ["defenderPreferences"] = JsonNode.Parse(preferences),
            ["policy"] = JsonNode.Parse("""{ "mdm": { "enrolled": true } }""")
        };
        var probe = SimulatedMachineProbe.FromJson(seed.ToJsonString());
        var setting = LocalCatalog.Applications.SelectMany(c => c.Settings).Single(s => s.Id == id);
        return LocalBaselineEngine.EvaluateOne(setting, MachineSnapshot.Collect(probe, probe.GetOsInfo(), new[] { setting }));
    }

    [Theory]
    // a Group Policy alone, also with the opposite meaning
    [InlineData("CISDEFI-2.1", "{}", LocalStatus.Compliant, Wd + @"\scan|DisableArchiveScanning=0")]
    [InlineData("CISDEFI-2.1", "{}", LocalStatus.Deviates, Wd + @"\scan|DisableArchiveScanning=1")]
    [InlineData("CISDEFI-2.3", "{}", LocalStatus.Compliant, Wd + @"\spynet|SpynetReporting=2")]
    [InlineData("CISDEFI-2.3", "{}", LocalStatus.Deviates, Wd + @"\spynet|SpynetReporting=0")]
    [InlineData("CISDEFI-2.10", "{}", LocalStatus.Compliant, Wd + @"\windows defender exploit guard\asr\rules|56a863a9-875e-4185-98a7-b882c64b5ce5=1")]
    [InlineData("CISDEFI-2.10", "{}", LocalStatus.NotConfigured, Wd + @"\windows defender exploit guard\asr\rules|56a863a9-875e-4185-98a7-b882c64b5ce5=5")]
    // both places: the same result, a conflict, and Defender as the judge
    [InlineData("CISDEFI-2.47", "{}", LocalStatus.Compliant, Wd + @"\spynet|SubmitSamplesConsent=3", Wd + @"\policy manager|SubmitSamplesConsent=1")]
    [InlineData("CISDEFI-2.1", "{}", LocalStatus.NotAssessable, Wd + @"\scan|DisableArchiveScanning=1", Wd + @"\policy manager|AllowArchiveScanning=1")]
    [InlineData("CISDEFI-2.1", """{ "DisableArchiveScanning": 1 }""", LocalStatus.Deviates, Wd + @"\scan|DisableArchiveScanning=1", Wd + @"\policy manager|AllowArchiveScanning=1")]
    [InlineData("CISDEFI-2.1", """{ "DisableArchiveScanning": 0 }""", LocalStatus.Compliant, Wd + @"\scan|DisableArchiveScanning=1", Wd + @"\policy manager|AllowArchiveScanning=1")]
    // no known place sets it: never compliant, and only met when Defender uses the expected value
    [InlineData("CISDEFI-2.1", "{}", LocalStatus.NotConfigured)]
    [InlineData("CISDEFI-2.1", """{ "DisableArchiveScanning": 0 }""", LocalStatus.DefaultCompliant)]
    [InlineData("CISDEFI-2.1", """{ "DisableArchiveScanning": 1 }""", LocalStatus.NotConfigured)]
    // a catalog with the places of the Group Policies
    [InlineData("CISDEF-1.13.2", "{}", LocalStatus.Compliant, Wd + @"\policy manager|AllowArchiveScanning=1")]
    [InlineData("CISDEF-1.13.2", "{}", LocalStatus.Deviates, Wd + @"\policy manager|AllowArchiveScanning=0")]
    [InlineData("CISDEF-1.13.2", "{}", LocalStatus.Compliant, Wd + @"\scan|DisableArchiveScanning=0")]
    [InlineData("CISDEF-1.6.1.2", "{}", LocalStatus.Compliant, Wd + @"\policy manager|ASRRules=56a863a9-875e-4185-98a7-b882c64b5ce5=1")]
    [InlineData("CISDEF-1.5.3", "{}", LocalStatus.NotConfigured, Wd + @"\policy manager|AllowCloudProtection=1")]
    [InlineData("CISDEF-1.5.3", """{ "MAPSReporting": 2 }""", LocalStatus.DefaultCompliant, Wd + @"\policy manager|AllowCloudProtection=1")]
    // the actions of the threat levels in the list of MDM
    [InlineData("CISDEFI-2.49", "{}", LocalStatus.Compliant, Wd + @"\policy manager|ThreatSeverityDefaultAction=4=2|5=6")]
    [InlineData("CISDEFI-2.50", "{}", LocalStatus.Deviates, Wd + @"\policy manager|ThreatSeverityDefaultAction=4=2|5=6")]
    public void On_a_computer_with_mdm_both_places_and_defender_itself_are_asked(string id, string preferences, LocalStatus status, params string[] values) =>
        Assert.Equal(status, OnMdm(id, preferences, values).Status);

    [Fact]
    public void The_place_of_the_value_is_named()
    {
        var result = OnMdm("CISDEFI-2.1", "{}", Wd + @"\scan|DisableArchiveScanning=0");
        Assert.Equal((@"HKLM\" + Wd + @"\scan", "DisableArchiveScanning", "1"), (result.Source!.Path, result.Source.Name, result.Actual));
    }

    [Theory]
    [InlineData(null, RegistryReadState.Failed)]
    [InlineData(1L, RegistryReadState.Found)]
    public void Defender_itself_answers_for_rules_that_only_system_may_read(long? mode, RegistryReadState state)
    {
        const string guid = "56a863a9-875e-4185-98a7-b882c64b5ce5";
        var preferences = mode is { } m ? new Dictionary<string, long> { [guid] = m } : null;
        var value = MdmDefender.Read((key, _) => key == MdmAsrRules.PolicyKey ? RegistryRead.Failed("denied") : RegistryRead.NotFound, preferences, MdmAsrRules.Key, guid);
        Assert.Equal((state, mode), (value!.Read.State, value.Read.Number));
    }

    [Fact]
    public void The_places_of_the_group_policies_are_the_ones_of_the_defender_catalog()
    {
        var places = Catalog.Settings.Select(s => (s.Base.Key.ToLowerInvariant(), s.Base.Name.ToLowerInvariant())).ToHashSet();
        foreach (var setting in LocalCatalog.Applications.Single(c => c.Id == "cis-defender-intune").Settings.Where(s => s.Automated && !MdmAsrRules.IsRule(s.Base.Key)))
        {
            var asked = new List<(string, string)>();
            MdmDefender.Read((key, name) => { asked.Add((key.ToLowerInvariant(), name.ToLowerInvariant())); return RegistryRead.NotFound; }, null, setting.Base.Key, setting.Base.Name);
            // the CIS catalog has no timeout; the Intune catalog names the place of the policy itself
            Assert.All(asked.Where(a => a.Item1 != MdmAsrRules.PolicyKey && a.Item2 != "mpbafsextendedtimeout"), a => Assert.Contains(a, places));
        }
    }

    [Fact]
    public void Rules_of_mdm_that_only_system_may_read_are_not_assessable()
    {
        var read = MdmAsrRules.Read((key, _) => key == MdmAsrRules.PolicyKey ? RegistryRead.Failed("denied") : RegistryRead.NotFound, "56a863a9-875e-4185-98a7-b882c64b5ce5");
        Assert.Equal(RegistryReadState.Failed, read.State);
    }

    [Theory]
    [InlineData("seed-windows11.json", "cis-win11")]
    [InlineData("seed-server2022-member.json", "cis-server2022")]
    public async Task Defender_is_checked_next_to_a_cis_baseline_and_kept_apart_from_it(string seed, string benchmark)
    {
        var (output, _, json, defender) = await RunAsync(seed, benchmark, "en", seed == "seed-windows11.json" ? NoMdm : null);
        Assert.Contains("Microsoft Defender Antivirus 4.18.24090.11, 55 settings of CIS Microsoft Defender Antivirus Benchmark v1.0.1", output);
        Assert.True(defender.GetProperty("assessed").GetBoolean());
        Assert.Equal("cis-defender", defender.GetProperty("baseline").GetProperty("id").GetString());
        Assert.Equal(new[] { "product", "version" }, defender.GetProperty("installation").EnumerateObject().Select(p => p.Name));
        Assert.Contains(defender.GetProperty("items").EnumerateArray(), i => i.GetProperty("status").GetString() == "Deviates");
        Assert.DoesNotContain(json.GetProperty("items").EnumerateArray(), i => i.GetProperty("id").GetString()!.StartsWith("CISDEF-", StringComparison.Ordinal));
        Assert.DoesNotContain("CISDEF-", json.GetProperty("actionPlan").GetRawText());
    }

    [Theory]
    [InlineData("seed-windows11.json", "microsoft-win11-25h2", "en", "has 39 settings for Defender itself")]
    [InlineData("seed-windows11.json", "microsoft-win11-25h2", "de", "enthält selbst 39 Einstellungen für Defender")]
    [InlineData("seed-server2022-member.json", "bsi-win10", "de", "nur zusammen mit einer CIS-Baseline")]
    public async Task Next_to_another_baseline_the_chapter_only_says_so(string seed, string benchmark, string language, string text)
    {
        var (_, error, _, defender) = await RunAsync(seed, benchmark, language);
        AssertNotAssessed(defender);
        Assert.Contains(text, defender.GetProperty("text").GetString());
        // the choice of the baseline is no problem of the computer
        Assert.DoesNotContain("Defender", error);
    }

    [Fact]
    public async Task A_catalog_given_by_the_user_is_checked_next_to_every_baseline()
    {
        var catalog = Path.Combine(_folder, "own.json");
        File.WriteAllText(catalog, """
            { "catalogId": "own-defender", "version": 1, "source": "Own", "benchmark": "Own Defender rules", "application": "microsoft-defender-antivirus",
              "settings": [ { "id": "OWN-1", "sourceId": "1", "cisId": "", "profile": "L1", "appliesTo": "Both", "group": "Registry", "area": "Scan", "title": "Scan archives",
                "applicable": true, "severity": "Medium", "operator": "eq", "expected": 0, "hive": "Machine", "key": "software\\policies\\microsoft\\windows defender\\scan",
                "name": "DisableArchiveScanning", "benchmark": "Own Defender rules", "source": "Own" } ] }
            """);
        var (_, _, _, defender) = await RunAsync("seed-windows11.json", "microsoft-win11-25h2", "en", null, "--catalog", catalog);
        Assert.Equal("own-defender", defender.GetProperty("baseline").GetProperty("id").GetString());
    }

    [Theory]
    [InlineData("en", "set to passive mode")]
    [InlineData("de", "auf den passiven Modus gestellt")]
    public async Task Defender_in_passive_mode_gets_a_chapter_without_a_rating(string language, string text)
    {
        var (_, error, _, defender) = await RunAsync("seed-server2022-dc.json", "cis-server2022", language);
        AssertNotAssessed(defender);
        Assert.Contains(text, defender.GetProperty("text").GetString());
        Assert.Contains("[WARNING] Microsoft Defender Antivirus 4.18.24090.11: Defender is set to passive mode", error);
    }

    [Theory]
    [InlineData("en", "The active antivirus of this computer is Example Endpoint Security.")]
    [InlineData("de", "Der aktive Virenschutz dieses Computers ist Example Endpoint Security.")]
    public async Task Next_to_another_active_antivirus_defender_is_not_assessed(string language, string text)
    {
        var (_, _, _, defender) = await RunAsync("seed-windows11.json", "cis-win11", language, seed => seed["antivirus"] = new JsonArray("Example Endpoint Security"));
        AssertNotAssessed(defender);
        Assert.Contains(text, defender.GetProperty("text").GetString());
    }

    // ---------------------------------------------------------------- switched off

    private const string ServiceStart = @"system\currentcontrolset\services\windefend|Start";
    private const string OffPolicy = @"software\policies\microsoft\windows defender|DisableAntiSpyware";

    private static Action<JsonObject> Set(string value, int number, bool? enabled = null) => seed =>
    {
        seed["registry"]![value] = number;
        if (enabled is { } state)
        {
            seed["defenderEnabled"] = state;
        }
    };

    private static DefenderOff? OffBy(string json) => DefenderApplication.OffBy(SimulatedMachineProbe.FromJson(json));

    [Theory]
    // the service: 2 starts automatically, 4 is disabled; it counts even while Defender still runs until the next start
    [InlineData("\"system\\\\currentcontrolset\\\\services\\\\windefend|Start\": 2", "", null)]
    [InlineData("\"system\\\\currentcontrolset\\\\services\\\\windefend|Start\": 4", "", DefenderOff.Service)]
    [InlineData("\"system\\\\currentcontrolset\\\\services\\\\windefend|Start\": 4", "\"defenderEnabled\": true,", DefenderOff.Service)]
    // the policy: ignored by current versions, so Defender itself has the last word
    [InlineData("\"software\\\\policies\\\\microsoft\\\\windows defender|DisableAntiSpyware\": 1", "", DefenderOff.Policy)]
    [InlineData("\"software\\\\policies\\\\microsoft\\\\windows defender|DisableAntiVirus\": 1", "\"defenderEnabled\": false,", DefenderOff.Policy)]
    [InlineData("\"software\\\\policies\\\\microsoft\\\\windows defender|DisableAntiSpyware\": 1", "\"defenderEnabled\": true,", null)]
    [InlineData("\"software\\\\policies\\\\microsoft\\\\windows defender|DisableAntiSpyware\": 0", "", null)]
    [InlineData("", "\"defenderEnabled\": false,", DefenderOff.Reported)]
    // another product protects the computer: not switched off, but not assessed
    [InlineData("\"system\\\\currentcontrolset\\\\services\\\\windefend|Start\": 4", "\"antivirus\": [\"Example Endpoint Security\"],", null)]
    [InlineData("\"software\\\\microsoft\\\\windows defender|PassiveMode\": 1", "\"defenderEnabled\": false,", null)]
    public void What_switched_defender_off(string registry, string fields, DefenderOff? expected)
    {
        const string Os = """ "os": { "build": 26200, "productType": "WinNT", "edition": "Enterprise", "hostname": "SIM" } """;
        Assert.Equal(expected, OffBy($$"""{ {{Os}}, {{fields}} "services": ["WinDefend"], "registry": { {{registry}} } }"""));
        // without the service Defender is not installed
        Assert.Null(OffBy($$"""{ {{Os}}, {{fields}} "services": [], "registry": { {{registry}} } }"""));
    }

    [Theory]
    [InlineData(ServiceStart, 4, "en", "Defender is switched off (the service WinDefend is disabled)", "switch Microsoft Defender Antivirus on again")]
    [InlineData(OffPolicy, 1, "de", "Defender ist abgeschaltet (Richtlinie DisableAntiSpyware oder DisableAntiVirus)", "Microsoft Defender Antivirus wieder einschalten")]
    public async Task Switched_off_defender_meets_no_policy_and_gets_the_worst_grade(string value, int number, string language, string text, string recommendation)
    {
        var (_, _, before, on) = await RunAsync("seed-windows11.json", "cis-win11", language);
        var (_, error, json, off) = await RunAsync("seed-windows11.json", "cis-win11", language, Set(value, number));
        Assert.NotEqual("F", on.GetProperty("rating").GetProperty("grade").GetString());
        Assert.Equal("F", off.GetProperty("rating").GetProperty("grade").GetString());
        Assert.Equal(0, off.GetProperty("rating").GetProperty("counts").GetProperty("pass").GetInt32());
        Assert.Contains(text, off.GetProperty("text").GetString());
        Assert.Contains("[WARNING] Microsoft Defender Antivirus 4.18.24090.11: Defender is switched off", error);

        // a value that was right stays as it was read; the note and the recommendation name the cause
        var id = on.GetProperty("items").EnumerateArray().First(i => i.GetProperty("status").GetString() == "Compliant").GetProperty("id").GetString();
        var item = off.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == id);
        Assert.Equal("Deviates", item.GetProperty("status").GetString());
        Assert.Equal(item.GetProperty("setting").GetProperty("expected").GetString(), item.GetProperty("setting").GetProperty("actual").GetString());
        Assert.Contains("the policy has no effect", item.GetProperty("setting").GetProperty("note").GetString());
        Assert.Contains(recommendation, item.GetProperty("recommendation").GetString());

        // the CIS baseline of the system has no policy of Defender
        Assert.Equal(before.GetProperty("rating").GetRawText(), json.GetProperty("rating").GetRawText());
    }

    [Theory]
    [InlineData("--level", "1")]
    [InlineData("--no-apps")]
    public async Task Switched_off_defender_counts_in_a_baseline_of_the_system_with_defender_policies(params string[] args)
    {
        var (_, _, on, _) = await RunAsync("seed-server2022-member.json", "microsoft-server2022-ms", "en", null, args);
        var (_, _, off, _) = await RunAsync("seed-server2022-member.json", "microsoft-server2022-ms", "en", Set(ServiceStart, 4), args);
        static List<JsonElement> Defender(JsonElement json, params string[] status) => json.GetProperty("items").EnumerateArray()
            .Where(i => i.GetProperty("setting").GetProperty("source") is { ValueKind: JsonValueKind.Object } source
                        && DefenderApplication.IsPolicy(source.GetProperty("path").GetString()!.Replace(@"HKLM\", string.Empty)) && status.Contains(i.GetProperty("status").GetString())).ToList();

        var met = Defender(on, "Compliant", "DefaultCompliant").Select(i => i.GetProperty("id").GetString()!).ToList();
        Assert.NotEmpty(met);
        Assert.Empty(Defender(off, "Compliant", "DefaultCompliant"));
        Assert.Equal(on.GetProperty("rating").GetProperty("counts").GetProperty("pass").GetInt32() - met.Count,
            off.GetProperty("rating").GetProperty("counts").GetProperty("pass").GetInt32());
        Assert.True(off.GetProperty("rating").GetProperty("score").GetInt32() < on.GetProperty("rating").GetProperty("score").GetInt32());

        // the action plan does not send the reader to the Group Policy that already sets the right values
        var packages = off.GetProperty("actionPlan").GetProperty("phases").EnumerateArray().SelectMany(p => p.GetProperty("packages").EnumerateArray()).ToList();
        Assert.All(packages.Where(p => met.Any(id => p.GetRawText().Contains($"\"{id}\"", StringComparison.Ordinal))),
            p => Assert.StartsWith("area:", p.GetProperty("id").GetString()));
    }

    [Fact]
    public async Task An_accepted_risk_covers_a_policy_of_switched_off_defender()
    {
        var exceptions = Path.Combine(_folder, "exceptions.json");
        File.WriteAllText(exceptions, """{ "exceptions": [ { "settingId": "CISDEF-1.10.5", "reason": "Another product protects the server", "owner": "IT" } ] }""");
        var (_, _, _, defender) = await RunAsync("seed-server2022-member.json", "cis-server2022", "en", Set(ServiceStart, 4), "--exceptions", exceptions);
        Assert.Equal("Accepted", defender.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == "CISDEF-1.10.5").GetProperty("status").GetString());
    }

    [Fact]
    public async Task The_catalog_is_not_used_on_a_windows_it_is_not_written_for()
    {
        // build 19042 as a server is Windows Server, version 20H2
        var (_, _, _, defender) = await RunAsync("seed-server2022-member.json", "cis-server2022", "en", seed => seed["os"]!["build"] = 19042);
        AssertNotAssessed(defender);
        Assert.Contains("None of the included baselines of Defender is written for this Windows", defender.GetProperty("text").GetString());
    }

    [Fact]
    public async Task Without_the_service_or_with_skip_app_there_is_no_chapter()
    {
        var (output, _, _, missing) = await RunAsync("seed-windows11.json", "cis-win11", "en", seed => seed["services"] = new JsonArray());
        Assert.Equal(JsonValueKind.Undefined, missing.ValueKind);
        Assert.Contains("Microsoft Defender Antivirus: not installed", output);

        var (_, _, _, skipped) = await RunAsync("seed-windows11.json", "cis-win11", "en", null, "--skip-app", "microsoft-defender-antivirus");
        Assert.Equal(JsonValueKind.Undefined, skipped.ValueKind);
    }
}
