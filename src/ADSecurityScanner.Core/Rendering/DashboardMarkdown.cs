using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>
/// The content of the dashboard as Markdown for other programs, made from the same model. The layout is regular: front matter with the data of the run, one
/// heading per section and entry (its id), then "- field: value" lines. Fields without a value are left out. See HOW-TO.md, "Markdown file".
/// </summary>
internal static class DashboardMarkdown
{
    private const int DeepestHeading = 6;

    /// <summary>What only the page needs: texts of the user interface, routes and styles, and plain copies of a formatted text.</summary>
    private static readonly HashSet<string> PageOnly = new(StringComparer.Ordinal)
    {
        "labels", "itemsRoute", "areaChart", "listAreaCodes", "statusShown", "severities", "href", "crit", "css", "route", "icon", "keepOrder", "rec", "forecast"
    };

    public static string Render(JsonElement model)
    {
        var text = new StringBuilder("---\nformat: \"security-scanner-dashboard\"\nformatVersion: 1\n");
        foreach (var field in Fields(model.GetProperty("meta")).Concat(Fields(model)).Where(f => IsScalar(f.Value) && f.Name != "summary"))
        {
            // a JSON string is a valid YAML string
            text.Append(field.Name).Append(": ").Append(field.Value.ValueKind == JsonValueKind.String ? HtmlText.ScriptJson(field.Value.GetString()!) : field.Value.GetRawText()).Append('\n');
        }

        text.Append("---\n\n# ").Append(Line(model.GetProperty("meta").GetProperty("title").GetString()!)).Append('\n');
        foreach (var section in Fields(model).Where(f => f.Name != "meta"))
        {
            if (IsBlock(section.Value) || section.Value.ValueKind == JsonValueKind.Object)
            {
                Block(text, section.Name, section.Value, 2);
            }
            else if (section.Value.ValueKind == JsonValueKind.Array || section.Name == "summary")
            {
                Heading(text, 2, section.Name);
                Field(text, section.Name, section.Value, 0);
            }
        }

        return text.ToString();
    }

    // ---------------------------------------------------------------- headings and tables

    private static void Block(StringBuilder text, string name, JsonElement value, int level)
    {
        Heading(text, level, name);
        if (value.ValueKind == JsonValueKind.Object)
        {
            Body(text, value, level);
        }
        else if (TableOf(value) is { } table)
        {
            Table(text, table.Columns, table.Rows);
        }
        else
        {
            var number = 0;
            foreach (var entry in value.EnumerateArray())
            {
                number++;
                Heading(text, level + 1, KeyOf(entry) ?? $"{number}");
                Body(text, entry, level + 1);
            }
        }
    }

    /// <summary>The fields of an object: the simple ones first, so that none stands below the heading of another one.</summary>
    private static void Body(StringBuilder text, JsonElement value, int level)
    {
        if (TableOf(value) is { } table)
        {
            Table(text, table.Columns, table.Rows);
        }

        var fields = Fields(value).Where(f => TableOf(value) is null || f.Name is not ("columns" or "rows")).ToList();
        foreach (var field in fields.Where(f => !IsBlock(f.Value)))
        {
            Field(text, field.Name, field.Value, 0);
        }

        foreach (var field in fields.Where(f => IsBlock(f.Value)))
        {
            // an entry with a heading of its own needs two levels; below the last level the value stays on one line, as JSON
            if (level + (field.Value.ValueKind == JsonValueKind.Array && TableOf(field.Value) is null ? 2 : 1) > DeepestHeading)
            {
                text.Append("- ").Append(Name(field.Name)).Append(": ").Append(Line(HtmlText.ScriptJson(field.Value))).Append('\n');
            }
            else
            {
                Block(text, field.Name, field.Value, level + 1);
            }
        }
    }

    private static void Heading(StringBuilder text, int level, string name) => text.Append('\n').Append('#', level).Append(' ').Append(Line(Name(name))).Append("\n\n");

    private static void Table(StringBuilder text, IReadOnlyList<string> columns, IEnumerable<IEnumerable<string>> rows)
    {
        void Row(IEnumerable<string> cells) => text.Append("| ").AppendJoin(" | ", cells).Append(" |\n");

        static string Cell(string value) => Encode(value).Replace("\\", "\\\\").Replace("|", "\\|").ReplaceLineEndings("<br>");

        Row(columns.Select(Cell));
        Row(columns.Select(_ => "---"));
        foreach (var row in rows)
        {
            Row(row.Select(Cell));
        }

        text.Append('\n');
    }

    // ---------------------------------------------------------------- "- field: value"

    private static void Field(StringBuilder text, string name, JsonElement value, int depth)
    {
        var indent = new string(' ', depth * 2);
        text.Append(indent).Append("- ").Append(Name(name)).Append(':');
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                text.Append('\n');
                foreach (var field in Fields(value))
                {
                    Field(text, field.Name, field.Value, depth + 1);
                }

                break;
            case JsonValueKind.Array:
                text.Append('\n');
                foreach (var entry in value.EnumerateArray())
                {
                    text.Append(indent).Append("  - ").Append(Line(Scalar(entry))).Append('\n');
                }

                break;
            default:
                var content = name.EndsWith("Html", StringComparison.Ordinal) ? FromHtml(Scalar(value)) : Scalar(value).Trim();
                if (!content.Contains('\n'))
                {
                    text.Append(' ').Append(Line(content)).Append('\n');
                    break;
                }

                // every line of a longer text starts with ">", so no text can look like a heading or a field
                text.Append('\n');
                foreach (var line in content.ReplaceLineEndings("\n").Split('\n'))
                {
                    text.Append(indent).Append("  > ").Append(Encode(line)).Append('\n');
                }

                break;
        }
    }

    // ---------------------------------------------------------------- the model

    private static IEnumerable<JsonProperty> Fields(JsonElement value) => value.EnumerateObject()
        .Where(f => !PageOnly.Contains(f.Name) && !IsEmpty(f.Value))
        .Where(f => !(f.Name == "remediation" && value.TryGetProperty("remediationHtml", out _)));

    private static bool IsScalar(JsonElement value) => value.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array);

    private static bool IsEmpty(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => true,
        JsonValueKind.String => string.IsNullOrWhiteSpace(value.GetString()),
        JsonValueKind.Array => value.GetArrayLength() == 0,
        JsonValueKind.Object => !Fields(value).Any(),
        _ => false
    };

    /// <summary>The value needs a heading: a list of objects or rows, or an object that contains one.</summary>
    private static bool IsBlock(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Array => value.EnumerateArray().Any(e => !IsScalar(e)),
        JsonValueKind.Object => Fields(value).Any(f => IsBlock(f.Value)),
        _ => false
    };

    /// <summary>A list of rows, a list of flat objects without an id, or an object with columns and rows.</summary>
    private static (IReadOnlyList<string> Columns, IEnumerable<IEnumerable<string>> Rows)? TableOf(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            return value.TryGetProperty("columns", out var columns) && value.TryGetProperty("rows", out var rows)
                ? (columns.EnumerateArray().Select(Scalar).ToList(), rows.EnumerateArray().Select(r => r.EnumerateArray().Select(Scalar)))
                : null;
        }

        var entries = value.EnumerateArray().ToList();
        if (entries.All(e => e.ValueKind == JsonValueKind.Array && e.EnumerateArray().All(IsScalar)))
        {
            var width = entries.Max(e => e.GetArrayLength());
            return (Enumerable.Range(1, width).Select(n => $"{n}").ToList(),
                entries.Select(e => e.EnumerateArray().Select(Scalar).Concat(Enumerable.Repeat(string.Empty, width)).Take(width)));
        }

        if (entries.All(e => e.ValueKind == JsonValueKind.Object && !e.TryGetProperty("id", out _) && e.EnumerateObject().All(f => IsScalar(f.Value))))
        {
            var names = entries.SelectMany(e => e.EnumerateObject().Select(f => f.Name)).Where(n => !PageOnly.Contains(n)).Distinct().ToList();
            return (names, entries.Select(e => names.Select(n => e.TryGetProperty(n, out var cell) ? Scalar(cell) : string.Empty)));
        }

        return null;
    }

    private static string? KeyOf(JsonElement entry) => entry.ValueKind != JsonValueKind.Object ? null
        : new[] { "id", "key", "number" }.Where(k => entry.TryGetProperty(k, out var v) && !IsEmpty(v)).Select(k => Scalar(entry.GetProperty(k))).FirstOrDefault();

    // ---------------------------------------------------------------- texts

    private static string Name(string field) => field.EndsWith("Html", StringComparison.Ordinal) ? field[..^4] : field;

    private static string Scalar(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString()!,
        JsonValueKind.Null => string.Empty,
        _ => value.GetRawText()
    };

    private static string Line(string value) => Encode(value.ReplaceLineEndings(" "));

    /// <summary>Names from the directory must not become markup in a viewer; every HTML decoder reads the two entities back.</summary>
    private static string Encode(string value) => value.Replace("&", "&amp;").Replace("<", "&lt;");

    /// <summary>The text of the HTML that <see cref="MarkdownLite"/> wrote, with its lists and the addresses of its links.</summary>
    private static string FromHtml(string html)
    {
        var text = Regex.Replace(html, """<a [^>]*href="([^"]*)"[^>]*>(.*?)</a>""", m => m.Groups[1].Value == m.Groups[2].Value ? m.Groups[1].Value : $"{m.Groups[2].Value} ({m.Groups[1].Value})");
        text = Regex.Replace(text, "<li[^>]*>", "\n- ");
        text = Regex.Replace(text, "<br[^>]*>|</(p|ul|ol|h[1-6]|pre)>", "\n");
        text = WebUtility.HtmlDecode(Regex.Replace(text, "<[^>]+>", string.Empty));
        return Regex.Replace(text, @"\s*\n\s*", "\n").Trim();
    }
}
