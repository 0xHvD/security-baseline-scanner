using System.Text.Json;
using Xunit;

namespace ADSecurityScanner.Schema.Tests;

/// <summary>
/// Every findings file under <c>docs/schema/reference-runs/</c> is a committed simulator output. This test validates each of them
/// against <c>findings.schema.json</c> so the reference set cannot drift out of format 4.0 unnoticed.
/// </summary>
public class ReferenceRunsTests
{
    private static readonly Lazy<FindingsSchemaValidator> Format4 =
        new(() => FindingsSchemaValidator.Load(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json")));

    public static IEnumerable<object[]> ReferenceFiles()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "schema", "reference-runs");
        if (!Directory.Exists(root))
        {
            yield break;
        }

        foreach (var file in Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
        {
            yield return new object[] { Path.GetRelativePath(root, file) };
        }
    }

    [Theory]
    [MemberData(nameof(ReferenceFiles))]
    public void A_reference_run_follows_the_schema(string relativePath)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "schema", "reference-runs", relativePath);
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var violations = Format4.Value.Violations(document.RootElement);

        Assert.True(violations.Count == 0,
            $"{relativePath} departs from findings.schema.json:\n{string.Join("\n", violations.Take(30))}");
    }

    [Fact]
    public void The_expected_scanner_language_matrix_is_covered()
    {
        var root = Path.Combine(AppContext.BaseDirectory, "schema", "reference-runs");
        var expected = new[]
        {
            "baseline/baseline-server2022-member-de.json", "baseline/baseline-server2022-member-en.json",
            "baseline/baseline-server2022-dc-cis-de.json", "baseline/baseline-server2022-dc-cis-en.json",
            "baseline/baseline-server2022-dc-microsoft-de.json", "baseline/baseline-server2022-dc-microsoft-en.json",
            "baseline/baseline-win11-cis-de.json", "baseline/baseline-win11-cis-en.json",
            "baseline/baseline-win11-microsoft-25h2-de.json", "baseline/baseline-win11-microsoft-25h2-en.json"
        };

        foreach (var relative in expected)
        {
            var path = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(path), $"Missing reference run: {relative}. Regenerate it as described in docs/schema/reference-runs/README.md.");
        }
    }
}
