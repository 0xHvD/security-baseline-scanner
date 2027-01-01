using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Reporting;
using ADSecurityScanner.Core.Localization;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The management summary and the title of the report are written by the scanner into the findings file; the report renderer only shows them.</summary>
public class ManagementSummaryTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "baseline-summary-tests-" + Guid.NewGuid().ToString("N"));

    public ManagementSummaryTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static readonly Dictionary<string, int> Implemented = new()
    {
        ["groupPolicy"] = 200, ["localPolicy"] = 30, ["mdm"] = 0, ["localSetting"] = 40, ["default"] = 30, ["unknown"] = 4
    };

    private static BaselineSummaryInput Input(string grade, int percent = 77, int deviates = 55, int high = 18, int notConfigured = 24, int notAssessable = 0, int manual = 0, int accepted = 0,
        Dictionary<string, int>? by = null, bool fits = true, bool elevated = true, bool complete = true, int coverage = 100) =>
        new(grade, percent, percent, coverage, deviates, high, notConfigured, notAssessable, manual, accepted, by ?? Implemented, fits, elevated, complete);

    private static string Text(BaselineSummaryInput input, string language)
    {
        using var scope = Loc.Use(language);
        var summary = BaselineManagementSummary.Build(input);
        Assert.Equal(input.Grade, summary.Grade);
        return summary.Text;
    }

    [Theory]
    [InlineData("A", "nahezu vollständig", "almost completely")]
    [InlineData("B", "weitgehend", "largely follows")]
    [InlineData("C", "nur teilweise", "only partly")]
    [InlineData("D", "weicht deutlich", "clearly deviates")]
    [InlineData("F", "nicht; es besteht dringender", "does not follow the baseline; urgent")]
    [InlineData("N/A", "zu wenige Einstellungen gelesen", "Too few settings could be read")]
    public void The_first_sentence_follows_the_grade(string grade, string german, string english)
    {
        Assert.Contains(german, Text(Input(grade, coverage: 40), "de"));
        Assert.Contains(english, Text(Input(grade, coverage: 40), "en"));
    }

    [Fact]
    public void Every_grade_has_its_own_wording_and_the_urgency_grows_with_it()
    {
        var texts = new[] { "A", "B", "C", "D", "F", "N/A" }.Select(g => Text(Input(g), "de")).ToList();
        Assert.Equal(texts.Count, texts.Distinct().Count());
        Assert.DoesNotContain("Maßnahmenplan", Text(Input("A", deviates: 0, notConfigured: 0), "de"));
        Assert.DoesNotContain("Maßnahmenplan", Text(Input("N/A"), "de"));
        Assert.Contains("im Regelbetrieb", Text(Input("B"), "de"));
        Assert.Contains("zeitnah", Text(Input("C"), "de"));
        Assert.Contains("kurzfristig", Text(Input("D"), "de"));
        Assert.Contains("umgehend", Text(Input("F"), "de"));
        Assert.Contains("routine operations", Text(Input("B"), "en"));
        Assert.Contains("immediately", Text(Input("F"), "en"));
    }

    [Fact]
    public void The_numbers_of_the_summary_are_in_the_text_and_no_grade_means_no_percentage()
    {
        var text = Text(Input("C", percent: 77, deviates: 55, high: 18, notConfigured: 24), "de");
        Assert.Contains("77 % der bewerteten Einstellungen erfüllen sie (gewichtet nach Schwere 77 %, Note C)", text);
        Assert.Contains("55 weichen ab, davon 18 mit hoher Schwere; 24 sind nicht konfiguriert.", text);
        Assert.Contains("77% of the assessed settings meet it (weighted by severity 77%, grade C)", Text(Input("C"), "en"));
        Assert.DoesNotContain("erfüllen sie", Text(Input("N/A"), "de"));
        Assert.DoesNotContain("weichen ab", Text(Input("A", deviates: 0, notConfigured: 0), "de"));
    }

    [Fact]
    public void The_implementation_is_listed_by_kind_in_both_languages_and_left_out_when_it_is_not_known()
    {
        Assert.Contains("Umgesetzt sind die Einstellungen durch: 200 Gruppenrichtlinie, 30 lokale Richtlinie, 40 lokale Einstellung, 30 Windows-Standard, 4 nicht ermittelbar.", Text(Input("C"), "de"));
        Assert.Contains("The settings are implemented by: 200 Group Policy, 30 local policy, 40 local setting, 30 Windows default, 4 not determinable.", Text(Input("C"), "en"));
        var withoutSources = Input("C") with { ByImplementation = null };
        Assert.DoesNotContain("Umgesetzt", Text(withoutSources, "de"));
    }

    [Fact]
    public void What_limits_the_result_is_said()
    {
        var limited = Text(Input("C", notAssessable: 3, manual: 2, accepted: 1, fits: false, elevated: false, complete: false), "de");
        Assert.Contains("3 Einstellungen konnten nicht bewertet werden", limited);
        Assert.Contains("2 Empfehlungen sind von Hand zu prüfen", limited);
        Assert.Contains("1 Abweichungen sind als akzeptiertes Risiko erfasst", limited);
        Assert.Contains("nicht für diesen Rechner geschrieben", limited);
        Assert.Contains("ohne Administratorrechte", limited);
        Assert.Contains("Richtlinienquellen waren unvollständig", limited);
        var plain = Text(Input("C"), "de");
        Assert.DoesNotContain("nicht für diesen Rechner", plain);
        Assert.DoesNotContain("Administratorrechte", plain);
        Assert.DoesNotContain("unvollständig", plain);
    }

    private async Task<JsonElement> RunAsync(string seed, string language, params string[] extra)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "data", "baseline", seed);
        var args = new[] { "--simulate", "--data-seed", path, "--language", language, "--output", Path.Combine(_folder, language) }.Concat(extra).ToArray();
        var exit = await new BaselineRunner(new StringWriter(), new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(args);
        Assert.True(exit is 0 or 3);
        using var document = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(_folder, $"{language}*.json").Single()));
        return document.RootElement.Clone();
    }

    [Theory]
    [InlineData("de", "Rechner")]
    [InlineData("en", "computer")]
    public async Task The_findings_file_carries_the_title_and_the_summary_in_the_language_of_the_file(string language, string word)
    {
        var root = await RunAsync("seed-server2022-member.json", language);
        Assert.Equal("4.0", BaselineJsonExporter.SchemaVersion);
        Assert.Equal("4.0", root.GetProperty("metadata").GetProperty("schemaVersion").GetString());
        Assert.Equal("Baseline Check", root.GetProperty("metadata").GetProperty("reportTitle").GetString());
        var summary = root.GetProperty("managementSummary");
        Assert.Equal(root.GetProperty("rating").GetProperty("grade").GetString(), summary.GetProperty("grade").GetString());
        var text = summary.GetProperty("text").GetString()!;
        Assert.Contains(word, text);
        Assert.Contains(root.GetProperty("scannerData").GetProperty("summary").GetProperty("compliancePercent").GetInt32().ToString(), text);
        Assert.Contains(root.GetProperty("rating").GetProperty("score").GetInt32().ToString(), text);
        Assert.Contains(language == "de" ? "Gruppenrichtlinie" : "Group Policy", text);
    }
}
