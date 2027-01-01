using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Collectors;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>
/// The file of the legacy collector (<c>--from-export</c>): the layout of the seed with <c>source</c>, <c>collectorVersion</c> and <c>collectedAt</c>;
/// the run counts as live, says where the values come from and leaves their implementation "not determinable".
/// </summary>
public class ExportTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "export-tests-" + Guid.NewGuid().ToString("N"));

    public ExportTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    /// <summary>A seed turned into an export of the collector: the policy sources removed, the fields of the collector added.</summary>
    private string Export(string seed, Action<JsonObject>? change = null)
    {
        var root = JsonNode.Parse(File.ReadAllText(Seed(seed)))!.AsObject();
        root.Remove("policy");
        root["source"] = ExportedMachineProbe.Source;
        root["collectorVersion"] = "1.0.0";
        root["collectedAt"] = "2026-12-20T09:30:00Z";
        change?.Invoke(root);
        var path = Path.Combine(_folder, Guid.NewGuid().ToString("N") + "-Export.json");
        File.WriteAllText(path, root.ToJsonString());
        return path;
    }

    private async Task<(int Exit, string Output, string Error, JsonElement? Json)> RunAsync(params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var target = Path.Combine(_folder, "out", Guid.NewGuid().ToString("N") + ".json");
        var exit = await new BaselineRunner(output, error, new StringReader(string.Empty), interactive: false)
            .RunAsync(args.Concat(new[] { "--output", target }).ToArray());
        var file = Path.ChangeExtension(target, null) + BaselineOutput.FindingsSuffix;
        if (!File.Exists(file))
        {
            return (exit, output.ToString(), error.ToString(), null);
        }

        using var document = JsonDocument.Parse(File.ReadAllText(file));
        return (exit, output.ToString(), error.ToString(), document.RootElement.Clone());
    }

    [Fact]
    public void An_export_is_read_like_a_seed_and_names_the_collector()
    {
        var probe = ExportedMachineProbe.FromFile(Export("seed-windows81.json"));
        Assert.Equal("win81", probe.GetOsInfo().Release);
        Assert.Equal(ExportedMachineProbe.CollectorName, probe.Origin.Collector);
        Assert.Equal("1.0.0", probe.Origin.Version);
        Assert.Equal(new DateTimeOffset(2026, 12, 20, 9, 30, 0, TimeSpan.Zero), probe.Origin.CollectedAt);
        // without the policy sources the origin of a value is not known
        Assert.NotNull(probe.ReadPolicyLayers(Array.Empty<string>()).Error);
        Assert.NotNull(probe.ReadLocalSecurityPolicy().Error);
        Assert.NotNull(probe.ReadSecurityPolicy().Value);
    }

    [Fact]
    public void A_seed_is_no_export()
    {
        var error = Assert.Throws<InvalidDataException>(() => ExportedMachineProbe.FromFile(Seed("seed-windows81.json")));
        Assert.Contains("legacy-collector", error.Message);
        Assert.Throws<InvalidDataException>(() => ExportedMachineProbe.FromJson("""{ "source": "legacy-collector" }"""));
    }

    [Fact]
    public void The_warning_of_a_security_policy_without_the_domain_policy_is_passed_on()
    {
        var probe = ExportedMachineProbe.FromFile(Export("seed-windowsxp.json", root => root["securityPolicyWarning"] = "secedit /mergedpolicy failed"));
        Assert.Equal("secedit /mergedpolicy failed", probe.ReadSecurityPolicy().Warning);
    }

    [Fact]
    public void From_export_cannot_be_combined_with_the_simulation()
    {
        Assert.Throws<ArgumentException>(() => BaselineContext.FromCommandLine(new[] { "--simulate", "--from-export", "x.json" }));
        Assert.Throws<ArgumentException>(() => BaselineContext.FromCommandLine(new[] { "--from-export" }));
        Assert.Equal("x.json", BaselineContext.FromCommandLine(new[] { "--from-export", "x.json" }).ExportPath);
    }

    [Theory]
    [InlineData("seed-windows81.json", "cis-win81", "Windows 8.1")]
    [InlineData("seed-windows7.json", "cis-win7", "Windows 7")]
    [InlineData("seed-windowsxp.json", "cis-winxp", "Windows XP")]
    public async Task A_run_from_an_export_is_live_names_the_collector_and_leaves_the_implementation_open(string seed, string baseline, string system)
    {
        var (exit, output, _, json) = await RunAsync("--from-export", Export(seed), "--language", "en");
        Assert.Equal(BaselineRunner.Done, exit);
        Assert.Contains("Data source     : export of the Legacy-Collector 1.0.0, collected 2026-12-20 09:30 UTC", output);
        var root = json!.Value;
        Assert.False(root.GetProperty("metadata").GetProperty("simulation").GetBoolean());
        Assert.Equal(baseline, root.GetProperty("scannerData").GetProperty("baseline").GetProperty("id").GetString());
        Assert.StartsWith("Export", root.GetProperty("reportContent").GetProperty("mode").GetString());
        var keys = root.GetProperty("collection").GetProperty("limitations").EnumerateArray().Select(l => l.GetProperty("key").GetString()).ToList();
        Assert.Contains("fromExport", keys);
        Assert.Contains("unsupportedOs", keys);
        Assert.DoesNotContain("simulation", keys);
        var fromExport = root.GetProperty("collection").GetProperty("limitations").EnumerateArray().Single(l => l.GetProperty("key").GetString() == "fromExport");
        Assert.Contains("Legacy-Collector 1.0.0 at 2026-12-20 09:30", fromExport.GetProperty("text").GetString());
        Assert.Contains(system, root.GetProperty("scannerData").GetProperty("os").GetProperty("family").GetString());
        // no policy sources in the export: no value is attributed to a Group Policy object
        var kinds = root.GetProperty("items").EnumerateArray()
            .Select(i => i.GetProperty("setting").GetProperty("implementation"))
            .Where(i => i.ValueKind == JsonValueKind.Object)
            .Select(i => i.GetProperty("kind").GetString())
            .ToList();
        Assert.NotEmpty(kinds);
        Assert.DoesNotContain("GroupPolicy", kinds);
    }

    [Fact]
    public async Task A_file_that_is_not_there_is_an_error()
    {
        var (exit, _, error, json) = await RunAsync("--from-export", Path.Combine(_folder, "missing.json"));
        Assert.Equal(BaselineRunner.Failed, exit);
        Assert.Contains("missing.json", error);
        Assert.Null(json);
    }
}
