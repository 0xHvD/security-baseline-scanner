using System.Reflection;
using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The command line, the findings file and the seeds.</summary>
public class RunAndExportTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "baseline-tests-" + Guid.NewGuid().ToString("N"));

    public RunAndExportTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    /// <summary>The findings files in the folder, without the input files that a test puts there.</summary>
    private string[] Outputs() => Directory.GetFiles(_folder, "*.json").Where(f => !new[] { "seed.json", "exceptions.json", "policy.json", "server20h2-seed.json", "win10-seed.json", "cis-win10.json" }.Contains(Path.GetFileName(f))).ToArray();

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    private async Task<(int Exit, string Output, string Error, JsonElement? Json)> RunAsync(params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false).RunAsync(args);
        var file = Outputs().OrderBy(f => f, StringComparer.Ordinal).FirstOrDefault();
        JsonElement? json = null;
        if (file is not null)
        {
            using var document = JsonDocument.Parse(File.ReadAllText(file));
            json = document.RootElement.Clone();
        }

        return (exit, output.ToString(), error.ToString(), json);
    }

    private string Out(string name = "run") => Path.Combine(_folder, name + ".json");

    /// <summary>The one baseline of the file (<c>scannerData.baseline</c>); format 4.0 has no list of baselines.</summary>
    private static JsonElement BaselineOf(JsonElement root)
    {
        Assert.False(root.TryGetProperty("baselines", out _));
        return root.GetProperty("scannerData").GetProperty("baseline");
    }

    private static JsonElement ItemOf(JsonElement root, string id) => root.GetProperty("items").EnumerateArray().First(i => i.GetProperty("id").GetString() == id);

    // ---------------------------------------------------------------- the seeds (one simulated computer per system)

    [Theory]
    [InlineData("seed-server2022-member.json", "member-server", "server2022", "cis-server2022", 1)]
    [InlineData("seed-server2022-dc.json", "domain-controller", "server2022", "cis-server2022", 1)]
    [InlineData("seed-server2022-dc.json", "domain-controller", "server2022", "microsoft-server2022-dc", 1)]
    [InlineData("seed-windows11.json", "workstation", "win11", "cis-win11", 2)]
    [InlineData("seed-windows11.json", "workstation", "win11", "microsoft-win11-25h2", 1)]
    [InlineData("seed-server2025-dc.json", "domain-controller", "server2025", "microsoft-server2025-dc", 1)]
    [InlineData("seed-server2025-member.json", "member-server", "server2025", "microsoft-server2025-ms", 1)]
    [InlineData("seed-windows11-26h2.json", "workstation", "win11", "microsoft-win11-26h2", 1)]
    [InlineData("seed-server2019-dc.json", "domain-controller", "server2019", "microsoft-server2019-dc", 1)]
    [InlineData("seed-server2019-member.json", "member-server", "server2019", "microsoft-server2019-ms", 1)]
    [InlineData("seed-windows10-20h2.json", "workstation", "win10", "microsoft-win10-20h2", 1)]
    [InlineData("seed-windows10-22h2.json", "workstation", "win10", "microsoft-win10-22h2", 1)]
    [InlineData("seed-windows10-22h2.json", "workstation", "win10", "cis-win10", 1)]
    [InlineData("seed-windows10-22h2.json", "workstation", "win10", "cis-win10", 2)]
    [InlineData("seed-windows10-standalone.json", "workstation", "win10", "cis-win10-standalone", 2)]
    [InlineData("seed-server2019-standalone.json", "member-server", "server2019", "cis-server2019-standalone", 2)]
    [InlineData("seed-server2022-standalone.json", "member-server", "server2022", "cis-server2022-standalone", 2)]
    [InlineData("seed-server2025-dc.json", "domain-controller", "server2025", "cis-server2025", 2)]
    [InlineData("seed-server2025-member.json", "member-server", "server2025", "cis-server2025", 1)]
    [InlineData("seed-server20h2-dc.json", "domain-controller", "server20h2", "microsoft-server20h2-dc", 1)]
    [InlineData("seed-server20h2-member.json", "member-server", "server20h2", "microsoft-server20h2-ms", 1)]
    public async Task The_seeds_describe_a_computer_that_is_assessed_completely(string seed, string role, string release, string baselineId, int level)
    {
        var (exit, _, error, json) = await RunAsync("--simulate", "--data-seed", Seed(seed), "--benchmark", baselineId, "--level", level.ToString(), "--output", Out());
        Assert.Equal(0, exit);
        var root = json!.Value;
        var data = root.GetProperty("scannerData");
        Assert.Equal(role, data.GetProperty("host").GetProperty("role").GetString());
        Assert.Equal(release, data.GetProperty("os").GetProperty("release").GetString());
        var baseline = BaselineOf(root);
        Assert.Equal(baselineId, baseline.GetProperty("id").GetString());
        Assert.True(baseline.GetProperty("fitsComputer").GetBoolean());
        var summary = data.GetProperty("summary");
        Assert.Equal(0, summary.GetProperty("notAssessable").GetInt32());
        Assert.True(summary.GetProperty("compliant").GetInt32() > 50);
        Assert.True(summary.GetProperty("deviates").GetInt32() > 10);
        Assert.NotEqual("N/A", root.GetProperty("rating").GetProperty("grade").GetString());
    }

    [Fact]
    public async Task Without_a_choice_the_baseline_that_fits_the_computer_is_used()
    {
        var (exit, output, _, json) = await RunAsync("--simulate", "--data-seed", Seed("seed-windows11.json"), "--level", "1", "--output", Out());
        Assert.Equal(0, exit);
        Assert.Equal("cis-win11", BaselineOf(json!.Value).GetProperty("id").GetString());
        Assert.DoesNotContain("Select the baseline", output);
    }

    [Fact]
    public async Task A_baseline_for_another_computer_can_be_chosen_and_the_file_and_a_warning_say_so()
    {
        var (exit, _, error, json) = await RunAsync("--simulate", "--data-seed", Seed("seed-server2022-member.json"), "--benchmark", "cis-win11", "--output", Out());
        Assert.True(exit is 0 or 3, $"exit {exit}");
        Assert.Contains("chosen anyway", error);
        var root = json!.Value;
        var baseline = BaselineOf(root);
        Assert.Equal("cis-win11", baseline.GetProperty("id").GetString());
        Assert.False(baseline.GetProperty("fitsComputer").GetBoolean());
        Assert.Contains(root.GetProperty("collection").GetProperty("warnings").EnumerateArray(), w => w.GetString()!.Contains("chosen anyway"));
        Assert.Contains(root.GetProperty("collection").GetProperty("limitations").EnumerateArray(), l => l.GetProperty("key").GetString() == "baselineDoesNotFit");
    }

    [Fact]
    public async Task Several_baselines_in_one_run_are_refused_with_exit_code_2()
    {
        var (exit, _, error, json) = await RunAsync("--simulate", "--benchmark", "all", "--output", Out());
        Assert.Equal(2, exit);
        Assert.Contains("one baseline", error);
        Assert.Null(json);
    }

    // ---------------------------------------------------------------- the dialog

    private async Task<(int Exit, string Output, JsonElement? Json)> RunInteractiveAsync(string input, params string[] args)
    {
        var output = new StringWriter();
        var exit = await new BaselineRunner(output, new StringWriter(), new StringReader(input), interactive: true).RunAsync(args);
        var file = Outputs().OrderBy(f => f, StringComparer.Ordinal).FirstOrDefault();
        JsonElement? json = null;
        if (file is not null)
        {
            using var document = JsonDocument.Parse(File.ReadAllText(file));
            json = document.RootElement.Clone();
        }

        return (exit, output.ToString(), json);
    }

    [Fact]
    public async Task The_dialog_preselects_the_baseline_that_fits_and_Enter_takes_it()
    {
        var (exit, output, json) = await RunInteractiveAsync("\n", "--simulate", "--data-seed", Seed("seed-windows11.json"), "--language", "en", "--output", Out());
        Assert.Equal(0, exit);
        Assert.Contains("Select the baseline", output);
        Assert.Contains("[1] CIS Microsoft Windows Server 2022", output);
        Assert.Contains("fits this computer (preselected)", output);
        Assert.Contains("Enter = 2", output);
        Assert.Equal("cis-win11", BaselineOf(json!.Value).GetProperty("id").GetString());
    }

    [Fact]
    public async Task The_dialog_can_override_the_preselection()
    {
        // a domain controller fits two baselines; the user takes the second one
        var (exit, _, json) = await RunInteractiveAsync("3\n", "--simulate", "--data-seed", Seed("seed-server2022-dc.json"), "--language", "en", "--output", Out());
        Assert.Equal(0, exit);
        var baseline = BaselineOf(json!.Value);
        Assert.Equal("microsoft-server2022-dc", baseline.GetProperty("id").GetString());
        Assert.True(baseline.GetProperty("fitsComputer").GetBoolean());
    }

    [Fact]
    public async Task The_dialog_accepts_a_baseline_for_another_system_and_an_invalid_answer_takes_the_preselection()
    {
        var (_, _, other) = await RunInteractiveAsync("2\n", "--simulate", "--data-seed", Seed("seed-server2022-member.json"), "--language", "en", "--output", Out("a"));
        var baseline = BaselineOf(other!.Value);
        Assert.Equal("cis-win11", baseline.GetProperty("id").GetString());
        Assert.False(baseline.GetProperty("fitsComputer").GetBoolean());

        foreach (var file in Outputs())
        {
            File.Delete(file);
        }

        var (_, _, invalid) = await RunInteractiveAsync("nonsense\n", "--simulate", "--data-seed", Seed("seed-server2022-member.json"), "--language", "en", "--output", Out("b"));
        Assert.Equal("cis-server2022", BaselineOf(invalid!.Value).GetProperty("id").GetString());
    }

    [Fact]
    public async Task A_named_baseline_skips_the_dialog()
    {
        var (_, output, json) = await RunInteractiveAsync(string.Empty, "--simulate", "--data-seed", Seed("seed-windows11.json"), "--benchmark", "cis-win11", "--language", "en", "--output", Out());
        Assert.DoesNotContain("Select the baseline", output);
        Assert.Equal("cis-win11", BaselineOf(json!.Value).GetProperty("id").GetString());
    }

    [Fact]
    public async Task A_seed_without_a_catalog_is_an_error_not_a_pass()
    {
        // Windows Server, version 20H2 has a Microsoft baseline, but no CIS benchmark
        var path = Path.Combine(_folder, "server20h2-seed.json");
        File.WriteAllText(path, """{ "os": { "build": 19042, "productType": "ServerNT" } }""");
        var (exit, _, error, json) = await RunAsync("--simulate", "--data-seed", path, "--output", Out());
        Assert.Equal(1, exit);
        Assert.Contains("No CIS catalog for Windows Server, version 20H2", error);
        Assert.Null(json);
    }

    [Fact]
    public async Task A_custom_catalog_makes_windows_10_assessable()
    {
        var seed = Path.Combine(_folder, "win10-seed.json");
        File.WriteAllText(seed, """{ "os": { "build": 19045, "productType": "WinNT" }, "registry": { "software\\policies\\t|V": 1 } }""");
        var catalog = Path.Combine(_folder, "cis-win10.json");
        File.WriteAllText(catalog, """
            { "catalogId": "cis-win10", "source": "test", "benchmark": "CIS Windows 10 Test", "windowsVersions": ["win10"],
              "settings": [ { "id": "W10-1", "group": "Registry", "area": "A", "title": "t", "severity": "High", "operator": "eq", "expected": 1, "hive": "Machine", "key": "software\\policies\\t", "name": "V" } ] }
            """);
        var (exit, _, _, json) = await RunAsync("--simulate", "--data-seed", seed, "--catalog", catalog, "--output", Out());
        Assert.Equal(0, exit);
        var baseline = BaselineOf(json!.Value);
        Assert.Equal("cis-win10", baseline.GetProperty("id").GetString());
        Assert.Equal("Compliant", Assert.Single(json.Value.GetProperty("items").EnumerateArray()).GetProperty("status").GetString());
    }

    // ---------------------------------------------------------------- the findings file

    [Fact]
    public async Task The_findings_file_has_the_layout_of_the_schema()
    {
        var (exit, _, _, json) = await RunAsync("--simulate", "--output", Out());
        Assert.Equal(0, exit);
        var root = json!.Value;
        var fullSchema = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json"))).RootElement;
        // format 4.0, the one schema of every scanner: the core ($defs/core*), a baseline document (items of kind setting, no findings) and the rules of
        // this scanner ($defs/baselineSecurityScanner with $defs/baselineItem, baselineSetting and baselineScannerData)
        var definitions = fullSchema.GetProperty("$defs");
        var rules = definitions.GetProperty("baselineSecurityScanner").GetProperty("properties");
        AssertRequired(fullSchema, root, "$");
        Assert.False(root.TryGetProperty("baselines", out _));
        Assert.False(root.TryGetProperty("findings", out _));
        Assert.False(root.TryGetProperty("results", out _));

        // metadata
        var metadata = root.GetProperty("metadata");
        AssertRequired(definitions.GetProperty("coreMetadata"), metadata, "$.metadata");
        Assert.Equal("4.0", metadata.GetProperty("schemaVersion").GetString());
        Assert.Matches(definitions.GetProperty("coreMetadata").GetProperty("properties").GetProperty("schemaVersion").GetProperty("pattern").GetString()!, metadata.GetProperty("schemaVersion").GetString());
        var metadataRules = rules.GetProperty("metadata").GetProperty("properties");
        Assert.Equal(metadataRules.GetProperty("documentKind").GetProperty("const").GetString(), metadata.GetProperty("documentKind").GetString());
        Assert.Equal(metadataRules.GetProperty("profile").GetProperty("const").GetString(), metadata.GetProperty("profile").GetString());
        var tool = metadata.GetProperty("tool");
        AssertRequired(definitions.GetProperty("tool"), tool, "$.metadata.tool");
        Assert.Equal("Security Scanner", tool.GetProperty("product").GetString());
        Assert.Equal("security-baseline-scanner", tool.GetProperty("name").GetString());
        Assert.Contains(tool.GetProperty("name").GetString(), Allowed(definitions.GetProperty("toolIsBaselineSecurityScanner").GetProperty("properties").GetProperty("metadata").GetProperty("properties").GetProperty("tool")
            .GetProperty("properties").GetProperty("name")));
        Assert.Matches(@"^v\d+\.\d+\.\d+$", tool.GetProperty("version").GetString());
        var target = metadata.GetProperty("target");
        AssertRequired(definitions.GetProperty("target"), target, "$.metadata.target");
        AssertRequired(metadataRules.GetProperty("target"), target, "$.metadata.target");
        Assert.Equal(metadataRules.GetProperty("target").GetProperty("properties").GetProperty("kind").GetProperty("const").GetString(), target.GetProperty("kind").GetString());

        // management summary, rating, collection
        AssertRequired(definitions.GetProperty("managementSummary"), root.GetProperty("managementSummary"), "$.managementSummary");
        Assert.Contains(root.GetProperty("managementSummary").GetProperty("grade").GetString(), Allowed(definitions.GetProperty("grade")));
        var rating = root.GetProperty("rating");
        AssertRequired(definitions.GetProperty("coreRating"), rating, "$.rating");
        AssertRequired(definitions.GetProperty("counts"), rating.GetProperty("counts"), "$.rating.counts");
        AssertRequired(definitions.GetProperty("failBySeverity"), rating.GetProperty("failBySeverity"), "$.rating.failBySeverity");
        foreach (var rule in rules.GetProperty("rating").GetProperty("properties").GetProperty("failBySeverity").GetProperty("properties").EnumerateObject())
        {
            Assert.Equal(rule.Value.GetProperty("const").GetInt32(), rating.GetProperty("failBySeverity").GetProperty(rule.Name).GetInt32());
        }
        var counts = rating.GetProperty("counts");
        Assert.Equal(counts.GetProperty("total").GetInt32(), new[] { "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable" }.Sum(n => counts.GetProperty(n).GetInt32()));
        Assert.Equal(root.GetProperty("items").GetArrayLength(), counts.GetProperty("total").GetInt32());
        var collection = root.GetProperty("collection");
        AssertRequired(definitions.GetProperty("coreCollection"), collection, "$.collection");
        var limitationSchema = definitions.GetProperty("coreCollection").GetProperty("properties").GetProperty("limitations").GetProperty("items");
        var limitationKeys = Allowed(rules.GetProperty("collection").GetProperty("properties").GetProperty("limitations").GetProperty("items").GetProperty("properties").GetProperty("key"));
        Assert.NotEmpty(collection.GetProperty("limitations").EnumerateArray());   // a simulated run says so
        foreach (var limitation in collection.GetProperty("limitations").EnumerateArray())
        {
            AssertRequired(limitationSchema, limitation, "limitation");
            Assert.Contains(limitation.GetProperty("key").GetString(), limitationKeys);
        }

        // reportContent
        var content = root.GetProperty("reportContent");
        var contentRules = rules.GetProperty("reportContent");
        AssertRequired(definitions.GetProperty("coreReportContent"), content, "$.reportContent");
        AssertRequired(contentRules, content, "$.reportContent");
        foreach (var name in new[] { "profile", "badge", "filePrefix" })
        {
            Assert.Contains(content.GetProperty(name).GetString(), Allowed(contentRules.GetProperty("properties").GetProperty(name)));
        }
        AssertRequired(definitions.GetProperty("coreMethod"), content.GetProperty("method"), "$.reportContent.method");
        AssertRequired(contentRules.GetProperty("properties").GetProperty("statusLabels"), content.GetProperty("statusLabels"), "$.reportContent.statusLabels");
        var labels = contentRules.GetProperty("properties").GetProperty("statusLabels").GetProperty("properties").EnumerateObject().Select(p => p.Name).ToList();
        Assert.All(content.GetProperty("statusLabels").EnumerateObject(), l => Assert.Contains(l.Name, labels));
        AssertRequired(contentRules.GetProperty("properties").GetProperty("implementationKinds"), content.GetProperty("implementationKinds"), "$.reportContent.implementationKinds");
        AssertRequired(contentRules.GetProperty("properties").GetProperty("excludedReasons"), content.GetProperty("excludedReasons"), "$.reportContent.excludedReasons");

        // areas
        var areaSchema = definitions.GetProperty("coreArea");
        var areaRules = rules.GetProperty("areas").GetProperty("items");
        var itemIds = root.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()).ToHashSet();
        Assert.NotEmpty(root.GetProperty("areas").EnumerateArray());
        foreach (var area in root.GetProperty("areas").EnumerateArray())
        {
            var where = "area " + area.GetProperty("id").GetString();
            AssertRequired(areaSchema, area, where);
            AssertRequired(areaRules, area, where);
            AssertRequired(definitions.GetProperty("counts"), area.GetProperty("counts"), where + ".counts");
            AssertRequired(definitions.GetProperty("byImplementation"), area.GetProperty("byImplementation"), where + ".byImplementation");
            Assert.Matches(areaRules.GetProperty("properties").GetProperty("id").GetProperty("pattern").GetString()!, area.GetProperty("id").GetString());
            Assert.All(area.GetProperty("itemIds").EnumerateArray(), id => Assert.Contains(id.GetString(), itemIds));
        }

        // action plan
        var plan = root.GetProperty("actionPlan");
        var planSchema = definitions.GetProperty("coreActionPlan");
        AssertRequired(planSchema, plan, "$.actionPlan");
        var phaseSchema = planSchema.GetProperty("properties").GetProperty("phases").GetProperty("items");
        var packageSchema = phaseSchema.GetProperty("properties").GetProperty("packages").GetProperty("items");
        var when = rules.GetProperty("actionPlan").GetProperty("properties").GetProperty("phases").GetProperty("items").GetProperty("properties").GetProperty("when").GetProperty("const").GetString();
        Assert.NotEmpty(plan.GetProperty("phases").EnumerateArray());
        foreach (var phase in plan.GetProperty("phases").EnumerateArray())
        {
            AssertRequired(phaseSchema, phase, "phase " + phase.GetProperty("number").GetInt32());
            Assert.Equal(when, phase.GetProperty("when").GetString());
            foreach (var package in phase.GetProperty("packages").EnumerateArray())
            {
                AssertRequired(packageSchema, package, "package " + package.GetProperty("id").GetString());
                Assert.All(package.GetProperty("itemIds").EnumerateArray(), id => Assert.Contains(id.GetString(), itemIds));
            }
        }

        // notes
        var noteKeys = Allowed(rules.GetProperty("notes").GetProperty("items").GetProperty("properties").GetProperty("key"));
        Assert.NotEmpty(root.GetProperty("notes").EnumerateArray());
        foreach (var note in root.GetProperty("notes").EnumerateArray())
        {
            AssertRequired(definitions.GetProperty("coreNote"), note, "note");
            AssertRequired(rules.GetProperty("notes").GetProperty("items"), note, "note");
            Assert.Contains(note.GetProperty("key").GetString(), noteKeys);
        }

        // items: the core of an entry, a setting of the baseline and its data
        var itemSchema = definitions.GetProperty("coreItem");
        var baselineItem = definitions.GetProperty("baselineItem");
        var settingSchema = definitions.GetProperty("baselineSetting");
        var kind = definitions.GetProperty("documentKindBaseline").GetProperty("properties").GetProperty("items").GetProperty("items").GetProperty("properties").GetProperty("kind").GetProperty("const").GetString();
        var statuses = Allowed(baselineItem.GetProperty("properties").GetProperty("status"));
        var severities = Allowed(baselineItem.GetProperty("properties").GetProperty("severity"));
        var displayStatuses = Allowed(definitions.GetProperty("displayStatus"));
        foreach (var item in root.GetProperty("items").EnumerateArray())
        {
            var where = "item " + item.GetProperty("id").GetString();
            AssertRequired(itemSchema, item, where);
            AssertRequired(baselineItem, item, where);
            AssertRequired(settingSchema, item.GetProperty("setting"), where + ".setting");
            Assert.False(item.TryGetProperty("check", out _), $"{where} has a check");
            Assert.Equal(kind, item.GetProperty("kind").GetString());
            var status = item.GetProperty("status").GetString();
            Assert.Contains(status, statuses);
            Assert.Contains(item.GetProperty("severity").GetString(), severities);
            Assert.Contains(item.GetProperty("displayStatus").GetString(), displayStatuses);
            Assert.Single(item.GetProperty("areas").EnumerateArray());
            Assert.Equal(item.GetProperty("area").GetString(), item.GetProperty("areas")[0].GetString());
            // the display status follows the status (the if/then rules of $defs/baselineItem)
            foreach (var rule in baselineItem.GetProperty("allOf").EnumerateArray())
            {
                if (Allowed(rule.GetProperty("if").GetProperty("properties").GetProperty("status")).Contains(status))
                {
                    Assert.Equal(rule.GetProperty("then").GetProperty("properties").GetProperty("displayStatus").GetProperty("const").GetString(), item.GetProperty("displayStatus").GetString());
                }
            }
        }

        // scannerData
        var data = root.GetProperty("scannerData");
        var dataSchema = definitions.GetProperty("baselineScannerData");
        AssertRequired(dataSchema, data, "$.scannerData");
        foreach (var part in new[] { "baseline", "summary", "host", "os", "policy" })
        {
            AssertRequired(dataSchema.GetProperty("properties").GetProperty(part), data.GetProperty(part), "$.scannerData." + part);
        }
        var summarySchema = dataSchema.GetProperty("properties").GetProperty("summary").GetProperty("properties");
        AssertRequired(summarySchema.GetProperty("deviatesBySeverity"), data.GetProperty("summary").GetProperty("deviatesBySeverity"), "$.scannerData.summary.deviatesBySeverity");
        AssertRequired(definitions.GetProperty("byImplementation"), data.GetProperty("summary").GetProperty("byImplementation"), "$.scannerData.summary.byImplementation");
        AssertRequired(dataSchema.GetProperty("properties").GetProperty("baseline").GetProperty("properties").GetProperty("excluded"), data.GetProperty("baseline").GetProperty("excluded"), "$.scannerData.baseline.excluded");
        Assert.Contains(data.GetProperty("host").GetProperty("role").GetString(), Allowed(dataSchema.GetProperty("properties").GetProperty("host").GetProperty("properties").GetProperty("role")));
        Assert.Contains(data.GetProperty("policy").GetProperty("securityPolicy").GetString(), Allowed(dataSchema.GetProperty("properties").GetProperty("policy").GetProperty("properties").GetProperty("securityPolicy")));
    }

    private static void AssertRequired(JsonElement schema, JsonElement value, string where)
    {
        foreach (var name in schema.GetProperty("required").EnumerateArray().Select(e => e.GetString()!))
        {
            Assert.True(value.TryGetProperty(name, out _), $"{where} lacks the required field '{name}'");
        }
    }

    /// <summary>The values a schema allows for a field: its <c>enum</c>, or its <c>const</c> (strings and null only).</summary>
    private static List<string?> Allowed(JsonElement schema) => schema.TryGetProperty("enum", out var values)
        ? values.EnumerateArray().Select(v => v.ValueKind == JsonValueKind.Null ? null : v.GetString()).ToList()
        : new List<string?> { schema.GetProperty("const").GetString() };

    [Fact]
    public async Task Results_carry_what_a_reader_needs_to_act()
    {
        var (_, _, _, json) = await RunAsync("--simulate", "--output", Out(), "--language", "en");
        var deviation = ItemOf(json!.Value, "CIS-2.3.11.7");   // LAN Manager authentication level: the demo computer sends NTLMv1
        Assert.Equal("Deviates", deviation.GetProperty("status").GetString());
        Assert.Equal("fail", deviation.GetProperty("displayStatus").GetString());
        var setting = deviation.GetProperty("setting");
        Assert.Equal("5", setting.GetProperty("expected").GetString());
        Assert.Equal("3", setting.GetProperty("actual").GetString());
        Assert.Equal("registry", setting.GetProperty("source").GetProperty("collector").GetString());
        Assert.Contains("lmcompatibilitylevel", setting.GetProperty("source").GetProperty("path").GetString() + setting.GetProperty("source").GetProperty("name").GetString(), StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(deviation.GetProperty("controls").EnumerateArray());
        Assert.False(string.IsNullOrWhiteSpace(setting.GetProperty("explanation").GetProperty("why").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(deviation.GetProperty("recommendation").GetString()));
    }

    [Fact]
    public async Task The_german_file_has_german_explanations()
    {
        var (_, _, _, en) = await RunAsync("--simulate", "--output", Out("a"), "--language", "en");
        var (_, _, _, both) = await RunAsync("--simulate", "--output", Out("b"), "--language", "en,de");
        Assert.NotNull(en);
        Assert.NotNull(both);
        var german = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(_folder, "b-de.json").Single())).RootElement;
        var english = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(_folder, "b-en.json").Single())).RootElement;
        Assert.Equal("de", german.GetProperty("metadata").GetProperty("language").GetString());
        string Why(JsonElement root) => ItemOf(root, "CIS-2.3.11.7").GetProperty("setting").GetProperty("explanation").GetProperty("why").GetString()!;
        Assert.NotEqual(Why(english), Why(german));
    }

    [Fact]
    public async Task Anonymize_hides_host_domain_and_domain_sids()
    {
        var seed = Path.Combine(_folder, "seed.json");
        File.WriteAllText(seed, """
            { "os": { "hostname": "SECRETHOST", "domain": "secret.example.com", "domainJoined": true },
              "privilegeRights": { "SeTrustedCredManAccessPrivilege": ["S-1-5-21-111-222-333-1105"] } }
            """);
        var (exit, _, _, _) = await RunAsync("--simulate", "--data-seed", seed, "--anonymize", "--output", Out());
        Assert.Equal(0, exit);
        var text = File.ReadAllText(Outputs().Single());
        Assert.DoesNotContain("SECRETHOST", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret.example.com", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21-111-222-333", text);
        Assert.Contains("S-1-5-21-x-x-x-1105", text);
        Assert.Contains("HOST-1", text);
    }

    [Fact]
    public async Task Anonymize_hides_the_names_inside_values_and_notes()
    {
        var seed = Path.Combine(_folder, "seed.json");
        File.WriteAllText(seed, """
            { "os": { "hostname": "SECRETHOST", "domain": "secret.example.com", "domainJoined": true },
              "privilegeRights": { "SeTrustedCredManAccessPrivilege": ["SECRET\\svc-backup", "S-1-12-1-111-222-333-444"] } }
            """);
        var exceptions = Path.Combine(_folder, "exceptions.json");
        File.WriteAllText(exceptions, """{ "exceptions": [ { "settingId": "CIS-2.3.11.7", "reason": "NAS nas.secret.example.com needs it on SECRETHOST" } ] }""");
        var (exit, _, _, _) = await RunAsync("--simulate", "--data-seed", seed, "--anonymize", "--exceptions", exceptions, "--output", Out());
        Assert.Equal(0, exit);
        var text = File.ReadAllText(Outputs().Single());
        Assert.DoesNotContain("SECRETHOST", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret.example.com", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-12-1-111", text);
        Assert.Contains(@"DOMAIN-1\\svc-backup", text);
        Assert.Contains("NAS nas.DOMAIN-1 needs it on HOST-1", text);
    }

    [Fact]
    public async Task Output_is_the_same_for_the_same_input_apart_from_the_time()
    {
        string Strip(string text) => System.Text.RegularExpressions.Regex.Replace(text, "\"(startedAt|completedAt)\": \"[^\"]+\"", "\"$1\": \"-\"");
        await RunAsync("--simulate", "--output", Out("one"));
        await RunAsync("--simulate", "--output", Out("two"));
        Assert.Equal(Strip(File.ReadAllText(Out("one").Replace(".json", ".json"))), Strip(File.ReadAllText(Out("two").Replace(".json", ".json"))));
    }

    [Fact]
    public async Task An_exceptions_file_turns_deviations_into_accepted_risks()
    {
        var exceptions = Path.Combine(_folder, "exceptions.json");
        File.WriteAllText(exceptions, """{ "exceptions": [ { "settingId": "CIS-2.3.11.7", "reason": "legacy NAS", "owner": "IT" } ] }""");
        var (exit, _, _, json) = await RunAsync("--simulate", "--exceptions", exceptions, "--output", Out());
        Assert.Equal(0, exit);
        var result = ItemOf(json!.Value, "CIS-2.3.11.7");
        Assert.Equal("Accepted", result.GetProperty("status").GetString());
        Assert.Equal("accepted", result.GetProperty("displayStatus").GetString());
        Assert.Contains("legacy NAS", result.GetProperty("setting").GetProperty("note").GetString());
        Assert.Equal("exceptions.json", json.Value.GetProperty("scannerData").GetProperty("exceptionsFile").GetString());
    }

    // ---------------------------------------------------------------- command line and exit codes

    [Theory]
    [InlineData("--unknown")]
    [InlineData("stray")]
    [InlineData("--level")]
    [InlineData("--level", "3")]
    [InlineData("--benchmark", "nist")]
    [InlineData("--role", "laptop")]
    [InlineData("--language", "fr")]
    [InlineData("--fail-on", "never")]
    [InlineData("--data-seed", "seed.json")]
    public async Task An_invalid_command_line_is_refused_with_exit_code_2(params string[] args)
    {
        var (exit, _, error, json) = await RunAsync(args);
        Assert.Equal(2, exit);
        Assert.Contains("[ERROR]", error);
        Assert.Null(json);
    }

    [Fact]
    public async Task Help_prints_the_usage_and_writes_nothing()
    {
        var (exit, output, _, json) = await RunAsync("--help");
        Assert.Equal(0, exit);
        Assert.Contains("Usage: security-baseline-scanner", output);
        Assert.Null(json);
    }

    [Fact]
    public async Task Diagnostics_print_the_collectors_and_write_no_file()
    {
        var (exit, output, _, json) = await RunAsync("--simulate", "--diagnostics");
        Assert.Equal(0, exit);
        Assert.Contains("Collector diagnostics", output);
        Assert.Contains("registry", output);
        Assert.Null(json);
    }

    [Fact]
    public async Task Fail_on_gives_exit_code_4_when_deviations_remain()
    {
        Assert.Equal(4, (await RunAsync("--simulate", "--fail-on", "any", "--output", Out())).Exit);
        Assert.Equal(4, (await RunAsync("--simulate", "--fail-on", "high", "--output", Out("b"))).Exit);
    }

    [Fact]
    public async Task Too_little_readable_gives_exit_code_3()
    {
        // a catalog of account policy settings only, and a security policy that cannot be read: nothing can be assessed
        var seed = Path.Combine(_folder, "seed.json");
        File.WriteAllText(seed, """{ "os": { "build": 19045, "productType": "WinNT" }, "elevated": false, "securityPolicyError": "access denied" }""");
        var catalog = Path.Combine(_folder, "policy.json");
        File.WriteAllText(catalog, """
            { "catalogId": "policy", "source": "test", "benchmark": "CIS Policy Test", "windowsVersions": ["win10"],
              "settings": [ { "id": "P1", "group": "AccountPolicy", "area": "A", "title": "t", "severity": "High", "operator": "ge", "expected": 14, "hive": "Machine", "key": "systemaccess", "name": "MinimumPasswordLength" },
                            { "id": "P2", "group": "AccountPolicy", "area": "A", "title": "t", "severity": "High", "operator": "ge", "expected": 24, "hive": "Machine", "key": "systemaccess", "name": "PasswordHistorySize" } ] }
            """);
        var (exit, _, error, json) = await RunAsync("--simulate", "--data-seed", seed, "--catalog", catalog, "--output", Out());
        Assert.Equal(3, exit);
        Assert.Contains("no grade", error);
        var warnings = json!.Value.GetProperty("collection").GetProperty("warnings").EnumerateArray().Select(w => w.GetString()).ToList();
        Assert.Contains(warnings, w => w!.Contains("not run elevated"));
        Assert.Contains(warnings, w => w!.Contains("Security policy not readable"));
        Assert.Contains(json.Value.GetProperty("collection").GetProperty("limitations").EnumerateArray(), l => l.GetProperty("key").GetString() == "notElevated");
    }

    [Fact]
    public async Task A_missing_file_is_an_error_and_not_an_exception()
    {
        Assert.Equal(1, (await RunAsync("--simulate", "--data-seed", Path.Combine(_folder, "nope.json"), "--output", Out())).Exit);
        Assert.Equal(1, (await RunAsync("--simulate", "--catalog", Path.Combine(_folder, "nope.json"), "--output", Out())).Exit);
        Assert.Equal(1, (await RunAsync("--simulate", "--exceptions", Path.Combine(_folder, "nope.json"), "--output", Out())).Exit);
    }

    [Fact]
    public async Task A_live_scan_on_a_system_other_than_windows_says_so()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var (exit, _, error, _) = await RunAsync("--output", Out());
        Assert.Equal(1, exit);
        Assert.Contains("needs Windows", error);
    }

    [Fact]
    public void Several_languages_give_one_file_each_and_a_folder_gets_the_default_name()
    {
        var os = new OsInfo();
        var many = BaselineOutput.ResolveAll(Path.Combine(_folder, "x"), os, false, new[] { "en", "de" });
        Assert.Equal(new[] { "x-en.json", "x-de.json" }, many.Select(m => Path.GetFileName(m.JsonPath)));
        // a folder gets the name of the computer and of the system; with --anonymize the real name is not in it
        var folder = _folder + Path.DirectorySeparatorChar;
        string NameOf(OsInfo system, bool anonymize = false) => Path.GetFileName(BaselineOutput.ResolveAll(folder, system, anonymize, Array.Empty<string>()).Single().JsonPath);
        var client = new OsInfo { Hostname = "SECRETPC", Build = 26200, ProductType = "WinNT" };
        Assert.Matches(@"^security-baseline_secretpc_win11-25h2_\d{8}-\d{4}\.json$", NameOf(client));
        Assert.Matches(@"^security-baseline_host-1_win11-25h2_\d{8}-\d{4}\.json$", NameOf(client, anonymize: true));
        Assert.Matches(@"^security-baseline_unknown_server2022_\d{8}-\d{4}\.json$", NameOf(new OsInfo { Build = 20348 }));
    }

    [Fact]
    public async Task An_input_file_is_not_overwritten_by_the_findings_file()
    {
        var seed = Path.Combine(_folder, "seed.json");
        File.WriteAllText(seed, "{}");

        var (exit, _, error, _) = await RunAsync("--simulate", "--data-seed", seed, "--output", seed);

        Assert.Equal(1, exit);
        Assert.Contains("input file", error);
        Assert.Equal("{}", File.ReadAllText(seed));
    }

    [Fact]
    public void The_public_catalog_loader_reads_the_layout_of_the_embedded_catalogs()
    {
        using var stream = typeof(BaselineCatalog).Assembly.GetManifestResourceStream("gpo-baseline-cis2022.json")!;
        var loaded = BaselineCatalog.Load("x", stream);
        Assert.Equal(BaselineCatalog.Cis.Settings.Count, loaded.Settings.Count);
        Assert.Equal(BaselineCatalog.Cis.Name, loaded.Name);
    }
}
