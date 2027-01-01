using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace ADSecurityScanner.Schema.Tests;

/// <summary>
/// The validator against the shared cases of <c>docs/schema/examples/validator-cases.json</c>. The renderer tests its own validator
/// (<c>adsr_report/model/findings_schema.py</c>) against the same file (<c>tests/fixtures/format-4.0/validator-cases.json</c>, a byte-for-byte copy of
/// this folder), so the two validators cannot drift apart unnoticed: each case gives whether the value is valid and the JSON paths of the violations.
/// </summary>
public class ValidatorCaseTests
{
    private static readonly string Folder = Path.Combine(AppContext.BaseDirectory, "schema", "examples");

    private static readonly Lazy<JsonElement> Cases = new(() =>
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Folder, "validator-cases.json")));
        return document.RootElement.Clone();
    });

    private static readonly Lazy<FindingsSchemaValidator> Format4 = new(() => FindingsSchemaValidator.Load(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json")));

    public static TheoryData<string> Names(string group)
    {
        var data = new TheoryData<string>();
        foreach (var item in Cases.Value.GetProperty(group).EnumerateArray())
        {
            data.Add(item.GetProperty("name").GetString()!);
        }

        return data;
    }

    public static TheoryData<string> KeywordCases => Names("keywords");

    public static TheoryData<string> RefusedCases => Names("refused");

    public static TheoryData<string> DocumentCases => Names("documents");

    private static JsonElement Case(string group, string name) =>
        Cases.Value.GetProperty(group).EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);

    private static IReadOnlyList<string> PathsOf(IEnumerable<string> violations) =>
        violations.Select(v => v[..v.IndexOf(": ", StringComparison.Ordinal)]).Distinct(StringComparer.Ordinal).ToList();

    private static IReadOnlyList<string> Expected(JsonElement item) => item.GetProperty("paths").EnumerateArray().Select(p => p.GetString()!).ToList();

    [Theory]
    [MemberData(nameof(KeywordCases))]
    public void A_keyword_case_gives_the_expected_result(string name)
    {
        var item = Case("keywords", name);
        var validator = new FindingsSchemaValidator(item.GetProperty("schema"));
        var violations = validator.Violations(item.GetProperty("data"));
        Assert.Equal(item.GetProperty("valid").GetBoolean(), violations.Count == 0);
        Assert.Equal(item.GetProperty("valid").GetBoolean(), validator.Matches(item.GetProperty("data")));
        Assert.Equal(Expected(item), PathsOf(violations));
    }

    [Theory]
    [MemberData(nameof(RefusedCases))]
    public void A_schema_the_validator_does_not_know_is_refused(string name)
    {
        var validator = new FindingsSchemaValidator(Case("refused", name).GetProperty("schema"));
        Assert.Throws<SchemaException>(validator.CheckSchema);
    }

    [Theory]
    [MemberData(nameof(DocumentCases))]
    public void A_document_case_gives_the_expected_result(string name)
    {
        var item = Case("documents", name);
        var document = JsonNode.Parse(File.ReadAllText(Path.Combine(Folder, item.GetProperty("base").GetString()!)))!;
        foreach (var edit in item.GetProperty("edits").EnumerateArray())
        {
            Apply(document, edit);
        }

        using var edited = JsonDocument.Parse(document.ToJsonString());
        var violations = Format4.Value.Violations(edited.RootElement);
        Assert.Equal(item.GetProperty("valid").GetBoolean(), violations.Count == 0);
        Assert.Equal(Expected(item), PathsOf(violations));
    }

    [Fact]
    public void Every_keyword_of_the_validator_has_a_case()
    {
        var used = new HashSet<string>(StringComparer.Ordinal);

        void Collect(JsonElement schema)
        {
            if (schema.ValueKind == JsonValueKind.Object)
            {
                foreach (var member in schema.EnumerateObject())
                {
                    used.Add(member.Name);
                    if (member.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    {
                        Collect(member.Value);
                    }
                }
            }
            else if (schema.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in schema.EnumerateArray())
                {
                    Collect(entry);
                }
            }
        }

        foreach (var item in Cases.Value.GetProperty("keywords").EnumerateArray())
        {
            Collect(item.GetProperty("schema"));
        }

        var missing = FindingsSchemaValidator.Keywords.Where(k => !used.Contains(k)).ToList();
        Assert.True(missing.Count == 0, "keywords without a case: " + string.Join(", ", missing));
    }

    [Theory]
    [InlineData("findings.schema.json")]
    [InlineData("findings-legacy.schema.json")]
    public void The_schemas_use_only_keywords_the_validator_knows(string file) =>
        FindingsSchemaValidator.Load(Path.Combine(AppContext.BaseDirectory, "schema", file)).CheckSchema();

    /// <summary>Sets the value at a JSON pointer (a new member, or an entry of an array) or removes it.</summary>
    private static void Apply(JsonNode document, JsonElement edit)
    {
        var parts = edit.GetProperty("pointer").GetString()!.Split('/').Skip(1).Select(p => p.Replace("~1", "/").Replace("~0", "~")).ToList();
        var node = document;
        foreach (var part in parts.SkipLast(1))
        {
            node = node is JsonArray array ? array[int.Parse(part)]! : node[part]!;
        }

        var last = parts[^1];
        var remove = edit.TryGetProperty("remove", out var flag) && flag.GetBoolean();
        var value = remove ? null : JsonNode.Parse(edit.GetProperty("value").GetRawText());
        switch (node)
        {
            case JsonArray list when remove:
                list.RemoveAt(int.Parse(last));
                break;
            case JsonArray list:
                list[int.Parse(last)] = value;
                break;
            case JsonObject obj when remove:
                obj.Remove(last);
                break;
            case JsonObject obj:
                obj[last] = value;
                break;
        }
    }
}
