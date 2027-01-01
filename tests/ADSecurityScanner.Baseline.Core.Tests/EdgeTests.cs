using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>Microsoft Edge: the CIS catalog, finding the installation, the user policies and the check next to the baseline of the system.</summary>
public class EdgeTests : IDisposable
{
    private const string UserSid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "edge-tests-" + Guid.NewGuid().ToString("N"));

    public EdgeTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    private static LocalCatalog Edge => LocalCatalog.Applications.Single(c => c.Application == LocalCatalog.MicrosoftEdge);

    private async Task<(int Exit, string Output, JsonElement Json)> RunAsync(string seed, params string[] args)
    {
        var output = new StringWriter();
        var exit = await new BaselineRunner(output, new StringWriter(), new StringReader(string.Empty), interactive: false)
            .RunAsync(new[] { "--simulate", "--data-seed", seed, "--benchmark", "cis-win11" }.Concat(args)
                .Concat(new[] { "--output", Path.Combine(_folder, "run.json") }).ToArray());
        var file = Directory.GetFiles(_folder, "run.json").Single();
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        File.Delete(file);
        return (exit, output.ToString(), document.RootElement.Clone());
    }

    /// <summary>The Windows 11 seed, changed by <paramref name="change"/>.</summary>
    private string SeedWith(Action<JsonObject> change)
    {
        var seed = JsonNode.Parse(File.ReadAllText(Seed("seed-windows11.json")))!.AsObject();
        change(seed);
        var path = Path.Combine(_folder, "seed-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, seed.ToJsonString());
        return path;
    }

    private static JsonElement EdgeChapter(JsonElement json) =>
        json.GetProperty("applicationBaselines").EnumerateArray().Single(a => a.GetProperty("id").GetString() == LocalCatalog.MicrosoftEdge);

    private static JsonElement Item(JsonElement chapter, string id) =>
        chapter.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == id);

    private static Func<string, string, RegistryRead> Registry(params (string Key, string Name, string Value)[] values) =>
        (key, name) => values.FirstOrDefault(v => v.Key == key && v.Name == name) is { Key: not null } v
            ? new RegistryRead(RegistryReadState.Found, Text: v.Value, Kind: "REG_SZ")
            : RegistryRead.NotFound;

    private static bool NoService(string name) => false;

    // ---------------------------------------------------------------- the catalog

    [Fact]
    public void The_edge_catalog_is_the_benchmark_v5_with_computer_policies_only()
    {
        var edge = Edge;
        Assert.Equal("cis-edge", edge.Id);
        Assert.Equal("CIS Microsoft Edge Benchmark v5.0.1", edge.Name);
        Assert.True(edge.IsCis);
        Assert.False(edge.Archived);
        Assert.Null(edge.MinimumVersion);
        Assert.Null(edge.MaximumVersion);
        Assert.Equal(147, edge.Settings.Count);
        Assert.Equal(103, edge.Settings.Count(s => s.Base.Profile == "L1"));
        Assert.Equal(44, edge.Settings.Count(s => s.Base.Profile == "L2"));
        Assert.All(edge.Settings, s =>
        {
            Assert.StartsWith("CISEDGE-", s.Id);
            Assert.Equal("Machine", s.Base.Hive);
            Assert.Equal(CollectorNames.Registry, s.Collector);
            Assert.True(s.Base.Key.StartsWith(@"software\policies\microsoft\edge", StringComparison.Ordinal), s.Id);
        });
        Assert.Equal(new[] { "Microsoft Edge", "Microsoft Edge Update" }, edge.Settings.Select(s => s.Base.Area).Distinct().Order());
        Assert.Equal("SmartScreen settings", edge.Settings.Single(s => s.Id == "CISEDGE-1.34.1").Section);
        Assert.DoesNotContain(LocalCatalog.Builtin, c => c.Id == edge.Id);
    }

    [Fact]
    public void Only_the_extension_settings_are_checked_by_hand()
    {
        var manual = Edge.Settings.Where(s => !s.Automated).Select(s => s.Id);
        Assert.Equal(new[] { "CISEDGE-1.11.2" }, manual);
        // "any REG_DWORD value except 0"
        var period = Edge.Settings.Single(s => s.Id == "CISEDGE-3.3.1").Base;
        Assert.Equal(("ne", (long?)0), (period.Operator, period.ExpectedNumber));
        Assert.Equal(@"software\policies\microsoft\edgeupdate", period.Key);
    }

    [Theory]
    [InlineData("CISEDGE-1.4.1", @"software\policies\microsoft\edge\filesystemreadaskforurls")]
    [InlineData("CISEDGE-1.78", @"software\policies\microsoft\edge\hstspolicybypasslist")]
    [InlineData("CISEDGE-1.85", @"software\policies\microsoft\edge\overridesecurityrestrictionsoninsecureorigin")]
    [InlineData("CISEDGE-1.131", @"software\policies\microsoft\edge\webrtclocalipsallowedurls")]
    public void The_list_policies_of_the_benchmark_are_checked_by_their_first_entry(string id, string key)
    {
        // the audit of the benchmark names a value of the Edge key that a list policy never writes
        var setting = Edge.Settings.Single(s => s.Id == id);
        Assert.Equal((key, "1", "notConfigured"), (setting.Base.Key, setting.Base.Name, setting.Base.Operator));
        Assert.True(setting.AbsentMeets);
    }

    // ---------------------------------------------------------------- detection

    [Fact]
    public void Edge_is_found_by_edge_update_in_both_registry_views_and_else_by_blbeacon()
    {
        var edge = new EdgeApplication();
        Assert.Null(edge.Detect(Registry(), NoService));

        var wow = edge.Detect(Registry((@"software\wow6432node\microsoft\edgeupdate\clients\{56eb18f8-b008-4cbd-b6d2-8c97fe7e9062}", "pv", "131.0.2903.112")), NoService);
        Assert.Equal(("Microsoft Edge", "131.0.2903.112"), (wow!.Product, wow.Version));
        Assert.Empty(wow.Details);

        var native = edge.Detect(Registry((@"software\microsoft\edgeupdate\clients\{56eb18f8-b008-4cbd-b6d2-8c97fe7e9062}", "pv", "130.0.2849.80")), NoService);
        Assert.Equal("130.0.2849.80", native!.Version);

        var beacon = edge.Detect(Registry((@"software\microsoft\edge\blbeacon", "version", "129.0.2792.89")), NoService);
        Assert.Equal("Microsoft Edge 129.0.2792.89", beacon!.Display);

        // Edge Update goes first
        var both = edge.Detect(Registry((@"software\microsoft\edge\blbeacon", "version", "129.0.2792.89"),
            (@"software\wow6432node\microsoft\edgeupdate\clients\{56eb18f8-b008-4cbd-b6d2-8c97fe7e9062}", "pv", "131.0.2903.112")), NoService);
        Assert.Equal("131.0.2903.112", both!.Version);
    }

    [Fact]
    public void Edge_is_checked_after_office_and_every_version_is_covered()
    {
        Assert.Equal(LocalCatalog.MicrosoftEdge, ApplicationDetectors.Ids[1]);
        Assert.True(((IApplicationDetector)new EdgeApplication()).Covers(new ApplicationInstallation("Microsoft Edge", "79.0.309.71"), Edge));
    }

    [Theory]
    [InlineData(@"software\policies\microsoft\edge", true)]
    [InlineData(@"SOFTWARE\Policies\Microsoft\Edge\HSTSPolicyBypassList", true)]
    [InlineData(@"software\policies\microsoft\edgeupdate", false)]
    [InlineData(@"software\policies\google\chrome", false)]
    public void User_policies_stand_in_only_for_policies_of_edge(string key, bool applies) =>
        Assert.Equal(applies, UserPolicyFallback.Applies(key));

    // ---------------------------------------------------------------- the run

    [Fact]
    public async Task Edge_is_checked_against_its_chapters_and_kept_apart_from_the_baseline_of_the_system()
    {
        var (exit, output, json) = await RunAsync(Seed("seed-windows11.json"), "--language", "en");
        Assert.Equal(0, exit);
        Assert.Contains("Microsoft Edge: Microsoft Edge 131.0.2903.112, 103 settings of CIS Microsoft Edge Benchmark v5.0.1", output);

        var edge = EdgeChapter(json);
        Assert.Equal("cis-edge", edge.GetProperty("baseline").GetProperty("id").GetString());
        Assert.True(edge.GetProperty("assessed").GetBoolean());
        Assert.Equal(new[] { "product", "version" }, edge.GetProperty("installation").EnumerateObject().Select(p => p.Name));
        Assert.Equal(44, edge.GetProperty("baseline").GetProperty("excluded").GetProperty("byLevel").GetInt32());
        Assert.Equal(new[] { "Microsoft Edge", "Microsoft Edge Update" }, edge.GetProperty("areas").EnumerateArray().Select(a => a.GetProperty("title").GetString()));
        var text = edge.GetProperty("text").GetString();
        Assert.DoesNotContain("archived", text);
        Assert.Contains("the computer policies are checked", text);

        Assert.DoesNotContain(json.GetProperty("items").EnumerateArray(), i => i.GetProperty("id").GetString()!.StartsWith("CISEDGE-", StringComparison.Ordinal));
        Assert.DoesNotContain("CISEDGE-", json.GetProperty("actionPlan").GetRawText());
    }

    [Fact]
    public async Task A_user_policy_is_named_when_the_computer_policy_is_missing_and_does_not_change_the_rating()
    {
        var (_, _, json) = await RunAsync(Seed("seed-windows11.json"), "--language", "en");
        var noted = EdgeChapter(json).GetProperty("items").EnumerateArray()
            .Where(i => i.GetProperty("setting").GetProperty("note").GetString()?.Contains("A user policy sets the value", StringComparison.Ordinal) == true).ToList();
        var item = Assert.Single(noted);
        Assert.Equal("NotConfigured", item.GetProperty("status").GetString());
        Assert.Contains(UserSid, item.GetProperty("setting").GetProperty("note").GetString());
        Assert.StartsWith(@"HKLM\", item.GetProperty("setting").GetProperty("source").GetProperty("path").GetString());
    }

    [Fact]
    public async Task A_user_policy_next_to_a_computer_policy_is_not_read()
    {
        // the seed sets SmartScreenEnabled as a computer policy; a user policy with another value changes nothing, the computer policy wins
        var seed = SeedWith(root =>
        {
            Assert.Equal(1, (int)root["registry"]![@"software\policies\microsoft\edge|SmartScreenEnabled"]!);
            root["userRegistry"]![UserSid]![@"software\policies\microsoft\edge|SmartScreenEnabled"] = 0;
        });
        var (_, _, json) = await RunAsync(seed, "--language", "en");
        var item = Item(EdgeChapter(json), "CISEDGE-1.34.1");
        Assert.Equal("Compliant", item.GetProperty("status").GetString());
        Assert.DoesNotContain("user policy", item.GetProperty("setting").GetProperty("note").GetString() ?? string.Empty);
    }

    [Fact]
    public async Task The_german_file_explains_the_user_policies_of_edge()
    {
        var (_, _, json) = await RunAsync(Seed("seed-windows11.json"), "--language", "de");
        var text = EdgeChapter(json).GetProperty("text").GetString();
        Assert.Contains("Gefunden: Microsoft Edge 131.0.2903.112.", text);
        Assert.Contains("wurde Edge gegen CIS Microsoft Edge Benchmark v5.0.1 geprüft: 103 Einstellungen.", text);
        Assert.Contains("Fehlt eine, wendet Edge dieselbe Richtlinie als Benutzerrichtlinie an", text);
    }
}
