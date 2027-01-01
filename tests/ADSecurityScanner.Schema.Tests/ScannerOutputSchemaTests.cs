using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Schema.Tests;

/// <summary>
/// Every findings file the scanner writes follows the schema of format 4.0 (<c>docs/schema/findings.schema.json</c>), checked in full by
/// <see cref="FindingsSchemaValidator"/>: a run on each simulated computer, in German and
/// English, and with the switches that add parts to the file (passive mode, anonymization).
/// </summary>
public class ScannerOutputSchemaTests : IDisposable
{
    private static readonly Lazy<FindingsSchemaValidator> Format4 = new(() => FindingsSchemaValidator.Load(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json")));

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adsec-schema-" + Guid.NewGuid().ToString("N"));

    public ScannerOutputSchemaTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    [Theory]
    [InlineData("seed-server2022-member.json", "cis-server2022", "de")]
    [InlineData("seed-server2022-member.json", "cis-server2022", "en")]
    [InlineData("seed-windows11.json", "cis-win11", "de")]
    [InlineData("seed-windows11.json", "cis-win11", "en")]
    [InlineData("seed-server2022-dc.json", "microsoft-server2022-dc", "de")]
    [InlineData("seed-server2022-dc.json", "microsoft-server2022-dc", "en")]
    public async Task The_findings_file_of_the_baseline_scanner_follows_the_schema(string seed, string baseline, string language)
    {
        await RunBaselineAsync("--simulate", "--data-seed", Seed(seed), "--benchmark", baseline, "--language", language, "--output", Path.Combine(_folder, "run.json"));
        AssertFollowsTheSchema("baseline", "security-baseline-scanner", language);
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task An_anonymized_run_of_the_baseline_scanner_and_a_baseline_for_another_computer_follow_the_schema(string language)
    {
        await RunBaselineAsync("--simulate", "--anonymize", "--data-seed", Seed("seed-server2022-member.json"), "--benchmark", "cis-win11", "--language", language,
            "--output", Path.Combine(_folder, "run.json"));
        var root = AssertFollowsTheSchema("baseline", "security-baseline-scanner", language);
        Assert.Equal("HOST-1 (DOMAIN-1)", root.GetProperty("metadata").GetProperty("target").GetProperty("displayName").GetString());
        Assert.Contains(root.GetProperty("collection").GetProperty("limitations").EnumerateArray(), l => l.GetProperty("key").GetString() == "baselineDoesNotFit");
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task A_run_of_the_baseline_scanner_with_accepted_and_manual_settings_follows_the_schema(string language)
    {
        // a catalog of its own: the Windows 11 catalog with three recommendations that cannot be checked automatically
        using var stream = typeof(ADSecurityScanner.Baseline.Core.Catalog.LocalCatalog).Assembly.GetManifestResourceStream("baseline-cis-win11.json")!;
        var catalog = System.Text.Json.Nodes.JsonNode.Parse(stream)!.AsObject();
        catalog["benchmark"] = "Test catalog Windows 11";
        var manual = 0;
        foreach (var setting in catalog["settings"]!.AsArray())
        {
            setting!["benchmark"] = "Test catalog Windows 11";
            if (manual < 3 && (string?)setting["area"] == "System")
            {
                setting["automated"] = false;
                manual++;
            }
        }
        var catalogFile = Write("catalog.json", catalog.ToJsonString());
        var exceptions = Write("exceptions.json", """
            { "exceptions": [ { "settingId": "CISW11-2.3.1.4", "reason": "Accepted for the test.", "owner": "Test team", "expires": "2099-12-31" },
                              { "settingId": "CISW11-2.3.6.4", "reason": "Accepted for the test.", "owner": "Test team", "expires": "2099-12-31" } ] }
            """);
        await RunBaselineAsync("--simulate", "--data-seed", Seed("seed-windows11.json"), "--catalog", catalogFile, "--exceptions", exceptions,
            "--language", language, "--output", Path.Combine(_folder, "run.json"));
        var counts = AssertFollowsTheSchema("baseline", "security-baseline-scanner", language).GetProperty("rating").GetProperty("counts");
        Assert.Equal(2, counts.GetProperty("accepted").GetInt32());
        Assert.True(counts.GetProperty("manual").GetInt32() > 0);
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task A_run_of_the_baseline_scanner_without_administrator_rights_follows_the_schema(string language)
    {
        // a seed of its own: not elevated, the security policy, the audit policy and the user registry not read
        var seed = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Seed("seed-server2022-member.json")))!.AsObject();
        seed["elevated"] = false;
        seed.Remove("systemAccess");
        seed.Remove("audit");
        seed.Remove("userRegistry");
        await RunBaselineAsync("--simulate", "--data-seed", Write("seed.json", seed.ToJsonString()), "--benchmark", "cis-server2022", "--language", language,
            "--output", Path.Combine(_folder, "run.json"));
        var root = AssertFollowsTheSchema("baseline", "security-baseline-scanner", language);
        Assert.True(root.GetProperty("rating").GetProperty("counts").GetProperty("notAssessable").GetInt32() > 0);
        Assert.Contains(root.GetProperty("collection").GetProperty("limitations").EnumerateArray(), l => l.GetProperty("key").GetString() == "notElevated");
    }

    private string Write(string name, string content)
    {
        var path = Path.Combine(_folder, "input-" + name);
        File.WriteAllText(path, content);
        return path;
    }

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    private static async Task RunBaselineAsync(params string[] args)
    {
        var error = new StringWriter();
        var exit = await new BaselineRunner(new StringWriter(), error, new StringReader(string.Empty), interactive: false).RunAsync(args);
        Assert.True(exit == 0, $"exit code {exit}: {error}");
    }

    [Fact]
    public async Task An_application_other_than_office_needs_only_product_and_version_and_a_known_id()
    {
        await RunBaselineAsync("--simulate", "--data-seed", Seed("seed-windows11.json"), "--benchmark", "cis-win11", "--language", "en", "--output", Path.Combine(_folder, "run.json"));
        var root = JsonNode.Parse(File.ReadAllText(Assert.Single(Directory.GetFiles(_folder, "run.json"))))!;
        // the seed has Office, Edge, Chrome and Defender (product and version) and Firefox (product, version, platform and channel)
        var applications = root["applicationBaselines"]!.AsArray();
        Assert.Equal(new[] { "microsoft-office", "microsoft-edge", "google-chrome", "mozilla-firefox", "microsoft-defender-antivirus" }, applications.Select(a => a!["id"]!.GetValue<string>()));
        Assert.Empty(Format4.Value.Violations(JsonSerializer.SerializeToElement(root)));

        // an application that was found but not checked (Defender in passive mode, or next to a Microsoft baseline) has no baseline, rating and entries
        var other = applications[4]!.DeepClone();
        other["assessed"] = false;
        other["baseline"] = null;
        other["rating"] = null;
        other["areas"] = new JsonArray();
        other["items"] = new JsonArray();
        applications.Add(other);
        Assert.Empty(Format4.Value.Violations(JsonSerializer.SerializeToElement(root)));

        other["id"] = "notepad";
        Assert.Contains(Format4.Value.Violations(JsonSerializer.SerializeToElement(root)), v => v.StartsWith("$.applicationBaselines[5].id:", StringComparison.Ordinal));
    }

    /// <summary>Checks the one findings file of the run against the schema and returns its content.</summary>
    private JsonElement AssertFollowsTheSchema(string documentKind, string tool, string language)
    {
        var file = Assert.Single(Directory.GetFiles(_folder, "run.json"));
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        var root = document.RootElement.Clone();
        var metadata = root.GetProperty("metadata");
        Assert.Equal("4.0", metadata.GetProperty("schemaVersion").GetString());
        Assert.Equal(documentKind, metadata.GetProperty("documentKind").GetString());
        Assert.Equal(tool, metadata.GetProperty("tool").GetProperty("name").GetString());
        Assert.Equal(language, metadata.GetProperty("language").GetString());

        var violations = Format4.Value.Violations(root);
        Assert.True(violations.Count == 0, $"{Path.GetFileName(file)} departs from findings.schema.json:\n{string.Join("\n", violations.Take(30))}");
        return root;
    }
}
