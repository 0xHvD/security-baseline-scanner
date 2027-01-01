using System.Text.Json;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The catalogs and the explanations of their settings.</summary>
public class BaselineEvaluatorTests
{
    private static readonly string[] KnownOperators = { "eq", "ne", "ge", "le", "containsall", "accountsexactly", "auditflags", "oneof", "matches", "sameset", "notconfigured" };

    // ---------------------------------------------------------------- the catalog

    public static IEnumerable<object[]> Benchmarks() => BaselineCatalog.Benchmarks.Select(b => new object[] { b.Id });

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void The_catalog_loads_with_unique_ids_and_known_operators(string benchmarkId)
    {
        var settings = BaselineCatalog.ById(benchmarkId).Settings;

        Assert.NotEmpty(settings);
        Assert.Equal(settings.Count, settings.Select(s => s.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.All(settings, s =>
        {
            Assert.False(string.IsNullOrWhiteSpace(s.Title), s.Id);
            Assert.True(KnownOperators.Contains(s.Operator.ToLowerInvariant()) || s.Operator.StartsWith("range:", StringComparison.Ordinal), $"{s.Id}: operator {s.Operator}");
        });
    }

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void No_two_settings_for_domain_controllers_expect_different_values_for_the_same_policy(string benchmarkId)
    {
        var clashes = BaselineCatalog.ById(benchmarkId).Settings
            .Where(s => s.Applicable)
            .GroupBy(s => (s.Group, s.Hive.ToLowerInvariant(), s.Key.ToLowerInvariant(), s.Name.ToLowerInvariant()))
            .Where(g => g.Count() > 1)
            .Select(g => string.Join(" vs ", g.Select(s => s.Id)))
            .ToList();

        Assert.True(clashes.Count == 0, "Contradicting settings: " + string.Join("; ", clashes));
    }

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void Settings_for_member_servers_and_workstations_do_not_apply_to_domain_controllers(string benchmarkId)
    {
        var misplaced = BaselineCatalog.ById(benchmarkId).Settings
            .Where(s => s.Applicable && (s.Title.Contains("(Member Server)", StringComparison.OrdinalIgnoreCase) || s.Title.Contains("(Workstation)", StringComparison.OrdinalIgnoreCase) || s.Title.Contains("(MS only)", StringComparison.OrdinalIgnoreCase)))
            .Select(s => s.Id)
            .ToList();

        Assert.True(misplaced.Count == 0, string.Join(", ", misplaced));
    }

    [Fact]
    public void The_cis_catalog_names_the_recommendation_and_the_profile()
    {
        var cis = BaselineCatalog.Cis.Settings;

        Assert.True(cis.Count > 400);
        Assert.All(cis, s =>
        {
            Assert.False(string.IsNullOrWhiteSpace(s.CisId), s.Id);
            Assert.Contains(s.Profile, new[] { "L1", "L2", "BL", "NG" });
        });
    }

    // ---------------------------------------------------------------- explanations

    /// <summary>
    /// The catalogs that still have settings without an explanation. Remove a catalog when its last
    /// text is written; the test fails until that is done.
    /// </summary>
    private static readonly string[] CatalogsWithoutAllExplanations =
    {
    };

    /// <summary>The settings of every catalog: those of Core and those of Baseline.Core (copied to the test output).</summary>
    private static Dictionary<string, IReadOnlyList<BaselineSetting>> SettingsByCatalog()
    {
        var catalogs = new Dictionary<string, IReadOnlyList<BaselineSetting>>
        {
            ["gpo-baseline"] = BaselineCatalog.Microsoft.Settings,
            ["gpo-baseline-cis2022"] = BaselineCatalog.Cis.Settings,
            ["gpo-baseline-cis-win11"] = BaselineCatalog.CisWindows11.Settings
        };
        foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "catalogs"), "baseline-*.json"))
        {
            using var stream = File.OpenRead(file);
            var id = Path.GetFileNameWithoutExtension(file)["baseline-".Length..];
            catalogs[id] = BaselineCatalog.Load(id, stream).Settings;
        }

        return catalogs;
    }

    [Fact]
    public void Every_setting_of_a_catalog_has_an_explanation_unless_the_catalog_is_listed_as_open()
    {
        var problems = new List<string>();
        var catalogs = SettingsByCatalog();
        problems.AddRange(CatalogsWithoutAllExplanations.Except(catalogs.Keys).Select(id => $"{id}: listed as open, but there is no such catalog"));
        foreach (var (id, settings) in catalogs)
        {
            var missing = settings.Where(s => !BaselineDocs.All.ContainsKey(BaselineDocs.KeyOf(s))).ToList();
            var open = CatalogsWithoutAllExplanations.Contains(id);
            if (missing.Count > 0 && !open)
            {
                problems.Add($"{id}: {missing.Count} settings without an explanation, for example {missing[0].Id} ({BaselineDocs.KeyOf(missing[0])})");
            }

            if (missing.Count == 0 && open)
            {
                problems.Add($"{id}: every setting is explained, remove it from {nameof(CatalogsWithoutAllExplanations)}");
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void Every_explanation_has_a_complete_german_text()
    {
        // read from the resource itself: BaselineDocs falls back to the English text and would hide a gap
        using var stream = typeof(BaselineDocs).Assembly.GetManifestResourceStream("gpo-baseline-docs-de.json");
        using var document = JsonDocument.Parse(stream!);
        var german = document.RootElement.GetProperty("entries").EnumerateObject().ToDictionary(e => e.Name, e => e.Value, StringComparer.OrdinalIgnoreCase);

        Assert.Empty(german.Keys.Except(BaselineDocs.All.Keys, StringComparer.OrdinalIgnoreCase));
        var problems = new List<string>();
        foreach (var (key, doc) in BaselineDocs.All)
        {
            var fields = string.IsNullOrWhiteSpace(doc.Impact) ? new[] { "title", "description", "why" } : new[] { "title", "description", "why", "impact" };
            problems.AddRange(fields
                .Where(field => !german.TryGetValue(key, out var entry) || !entry.TryGetProperty(field, out var text) || string.IsNullOrWhiteSpace(text.GetString()))
                .Select(field => $"{key}: no German {field}"));
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems.Take(40)));
    }

    [Fact]
    public void Every_explanation_belongs_to_a_setting_of_a_catalog_and_is_complete()
    {
        var keys = SettingsByCatalog().Values.SelectMany(settings => settings).Select(BaselineDocs.KeyOf).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var (key, doc) in BaselineDocs.All)
        {
            Assert.True(keys.Contains(key), $"{key} explains no setting of the catalogs");
            Assert.False(string.IsNullOrWhiteSpace(doc.Title), key);
            Assert.False(string.IsNullOrWhiteSpace(doc.Description), key);
            Assert.False(string.IsNullOrWhiteSpace(doc.Why), key);
            if (doc.Values.Count == 0)
            {
                continue; // the list of values is optional: no report shows it
            }

            Assert.All(doc.Values, value => Assert.False(string.IsNullOrWhiteSpace(value.Effect), $"{key} value {value.Value}"));
            Assert.Contains(doc.Values, value => value.Rating == BaselineValueRating.Recommended);
        }
    }

    [Fact]
    public void The_ntlm_level_is_explained_with_every_value_from_0_to_5()
    {
        var setting = BaselineCatalog.Cis.Settings.First(s => s.Name == "LmCompatibilityLevel");

        var doc = BaselineDocs.For(setting);

        Assert.NotNull(doc);
        foreach (var level in new[] { "0", "1", "2", "3", "4", "5" })
        {
            Assert.Contains(doc!.Values, v => v.Value == level);
        }

        Assert.Equal(BaselineValueRating.Recommended, doc!.Values.Single(v => v.Value == "5").Rating);
    }

    [Fact]
    public void Every_setting_maps_to_known_cis_safeguards()
    {
        foreach (var setting in BaselineCatalog.Benchmarks.SelectMany(b => b.Settings))
        {
            var safeguards = BaselineControlMap.For(setting);
            Assert.NotEmpty(safeguards);
            Assert.All(safeguards, id => Assert.NotNull(CisControlCatalog.FindSafeguard(id)));
        }
    }
}
