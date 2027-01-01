using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Schema.Tests;

/// <summary>The schema uses a keyword or a reference the validator does not know.</summary>
public sealed class SchemaException(string message) : Exception(message);

/// <summary>
/// A small validator for the findings schemas (<c>docs/schema/findings.schema.json</c> and <c>findings-legacy.schema.json</c>), written for the tests so
/// that they need no package. It knows the 19 keywords of JSON Schema 2020-12 that the schemas use and nothing more: a schema with another keyword
/// is refused (<see cref="SchemaException"/>). It follows <c>adsr_report/model/findings_schema.py</c> of the renderer step by step, with the same
/// order of checks and the same JSON paths; both validators are tested against the same cases (<c>docs/schema/examples/validator-cases.json</c>).
/// Extend both before a schema uses a new keyword. <c>format</c> is an annotation and is not checked.
/// </summary>
public sealed class FindingsSchemaValidator
{
    private static readonly HashSet<string> Annotations = new(StringComparer.Ordinal)
    {
        "$schema", "$id", "$comment", "$defs", "title", "description", "format", "default", "examples"
    };

    /// <summary>The keywords the validator checks.</summary>
    public static IReadOnlySet<string> Keywords { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "$ref", "type", "enum", "const", "required", "properties", "additionalProperties", "items", "minItems", "maxItems",
        "minLength", "pattern", "minimum", "maximum", "allOf", "not", "if", "then", "else"
    };

    private static readonly Regex Identifier = new("^[A-Za-z_$][A-Za-z0-9_$-]*$", RegexOptions.CultureInvariant);
    private static readonly Regex IntegerText = new("^-?[0-9]+$", RegexOptions.CultureInvariant);

    private readonly JsonElement _root;
    private readonly Dictionary<string, Regex> _patterns = new(StringComparer.Ordinal);

    public FindingsSchemaValidator(JsonElement root) => _root = root.Clone();

    /// <summary>A validator for the schema in a file.</summary>
    public static FindingsSchemaValidator Load(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        return new FindingsSchemaValidator(document.RootElement);
    }

    /// <summary>
    /// Every place where the document departs from the schema (or from its part at <paramref name="pointer"/>), as <c>&lt;JSON path&gt;: &lt;what is
    /// wrong&gt;</c>, in the order of the document and each only once; empty when it follows the schema.
    /// </summary>
    public IReadOnlyList<string> Violations(JsonElement document, string pointer = "#") =>
        Check(Resolve(pointer), document, "$").Distinct(StringComparer.Ordinal).ToList();

    /// <summary>True when the document follows the schema (or its part at <paramref name="pointer"/>); stops at the first violation.</summary>
    public bool Matches(JsonElement document, string pointer = "#") => !Check(Resolve(pointer), document, "$").Any();

    /// <summary>Throws <see cref="SchemaException"/> when the schema uses a keyword the validator does not know or a reference that leads nowhere.</summary>
    public void CheckSchema() => Walk(_root, "#");

    private void Walk(JsonElement node, string where)
    {
        if (node.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return;
        }

        if (node.ValueKind != JsonValueKind.Object)
        {
            throw new SchemaException($"{where} is not a schema");
        }

        var unknown = node.EnumerateObject().Select(p => p.Name).Where(n => !Keywords.Contains(n) && !Annotations.Contains(n)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new SchemaException($"{where} uses keywords the validator does not know: {string.Join(", ", unknown)}");
        }

        if (node.TryGetProperty("$ref", out var reference))
        {
            Resolve(reference.GetString() ?? string.Empty);
        }

        foreach (var key in new[] { "additionalProperties", "items", "not", "if", "then", "else" })
        {
            if (node.TryGetProperty(key, out var sub))
            {
                Walk(sub, $"{where}/{key}");
            }
        }

        foreach (var key in new[] { "properties", "$defs" })
        {
            if (node.TryGetProperty(key, out var members) && members.ValueKind == JsonValueKind.Object)
            {
                foreach (var member in members.EnumerateObject())
                {
                    Walk(member.Value, $"{where}/{key}/{member.Name}");
                }
            }
        }

        if (node.TryGetProperty("allOf", out var parts) && parts.ValueKind == JsonValueKind.Array)
        {
            var i = 0;
            foreach (var part in parts.EnumerateArray())
            {
                Walk(part, $"{where}/allOf/{i++}");
            }
        }
    }

    private JsonElement Resolve(string pointer)
    {
        if (!pointer.StartsWith('#'))
        {
            throw new SchemaException($"Only references into the schema itself are supported: {pointer}");
        }

        var node = _root;
        foreach (var raw in pointer[1..].Split('/').Where(p => p.Length > 0))
        {
            var part = raw.Replace("~1", "/").Replace("~0", "~");
            if (node.ValueKind != JsonValueKind.Object || !node.TryGetProperty(part, out var next))
            {
                throw new SchemaException($"The reference {pointer} leads nowhere.");
            }

            node = next;
        }

        return node;
    }

    /// <summary>The violations of <paramref name="value"/> against the schema <paramref name="node"/>, lazily.</summary>
    private IEnumerable<string> Check(JsonElement node, JsonElement value, string path)
    {
        if (node.ValueKind == JsonValueKind.True)
        {
            yield break;
        }

        if (node.ValueKind == JsonValueKind.False)
        {
            yield return $"{path}: is not allowed here";
            yield break;
        }

        var unknown = node.EnumerateObject().Select(p => p.Name).Where(n => !Keywords.Contains(n) && !Annotations.Contains(n)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new SchemaException($"The schema uses keywords the validator does not know: {string.Join(", ", unknown)}");
        }

        if (node.TryGetProperty("$ref", out var reference))
        {
            foreach (var found in Check(Resolve(reference.GetString() ?? string.Empty), value, path))
            {
                yield return found;
            }
        }

        if (node.TryGetProperty("type", out var type))
        {
            var types = type.ValueKind == JsonValueKind.Array ? type.EnumerateArray().Select(t => t.GetString()!).ToList() : new List<string> { type.GetString()! };
            if (!types.Any(t => IsType(value, t)))
            {
                yield return $"{path}: is {TypeName(value)}, expected {string.Join(" or ", types)}";
                yield break;
            }
        }

        if (node.TryGetProperty("const", out var constant) && !Same(value, constant))
        {
            yield return $"{path}: is {Show(value)}, expected {Show(constant)}";
        }

        if (node.TryGetProperty("enum", out var options) && !options.EnumerateArray().Any(o => Same(value, o)))
        {
            yield return $"{path}: is {Show(value)}, expected one of {string.Join(", ", options.EnumerateArray().Select(Show))}";
        }

        if (value.ValueKind == JsonValueKind.String)
        {
            var text = value.GetString()!;
            if (node.TryGetProperty("minLength", out var minLength) && text.EnumerateRunes().Count() < minLength.GetInt32())
            {
                yield return minLength.GetInt32() == 1 ? $"{path}: is empty" : $"{path}: is shorter than {minLength.GetInt32()} characters";
            }

            if (node.TryGetProperty("pattern", out var pattern) && !Pattern(pattern.GetString()!).IsMatch(text))
            {
                yield return $"{path}: is {Show(value)}, which does not match {pattern.GetString()}";
            }
        }

        if (value.ValueKind == JsonValueKind.Number)
        {
            if (node.TryGetProperty("minimum", out var minimum) && Compare(value, minimum) < 0)
            {
                yield return $"{path}: is {value.GetRawText()}, the minimum is {minimum.GetRawText()}";
            }

            if (node.TryGetProperty("maximum", out var maximum) && Compare(value, maximum) > 0)
            {
                yield return $"{path}: is {value.GetRawText()}, the maximum is {maximum.GetRawText()}";
            }
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            if (node.TryGetProperty("required", out var required))
            {
                foreach (var name in required.EnumerateArray().Select(r => r.GetString()!))
                {
                    if (!value.TryGetProperty(name, out _))
                    {
                        yield return $"{path}: lacks the required field '{name}'";
                    }
                }
            }

            var known = new HashSet<string>(StringComparer.Ordinal);
            if (node.TryGetProperty("properties", out var properties))
            {
                foreach (var property in properties.EnumerateObject())
                {
                    known.Add(property.Name);
                    if (value.TryGetProperty(property.Name, out var member))
                    {
                        foreach (var found in Check(property.Value, member, Member(path, property.Name)))
                        {
                            yield return found;
                        }
                    }
                }
            }

            if (node.TryGetProperty("additionalProperties", out var additional))
            {
                foreach (var member in value.EnumerateObject().Where(m => !known.Contains(m.Name)))
                {
                    foreach (var found in Check(additional, member.Value, Member(path, member.Name)))
                    {
                        yield return found;
                    }
                }
            }
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            var count = value.GetArrayLength();
            if (node.TryGetProperty("minItems", out var minItems) && count < minItems.GetInt32())
            {
                yield return $"{path}: has {count} entries, at least {minItems.GetInt32()} expected";
            }

            if (node.TryGetProperty("maxItems", out var maxItems) && count > maxItems.GetInt32())
            {
                yield return $"{path}: has {count} entries, at most {maxItems.GetInt32()} expected";
            }

            if (node.TryGetProperty("items", out var items))
            {
                var i = 0;
                foreach (var item in value.EnumerateArray())
                {
                    foreach (var found in Check(items, item, $"{path}[{i}]"))
                    {
                        yield return found;
                    }

                    i++;
                }
            }
        }

        if (node.TryGetProperty("allOf", out var parts))
        {
            foreach (var part in parts.EnumerateArray())
            {
                foreach (var found in Check(part, value, path))
                {
                    yield return found;
                }
            }
        }

        if (node.TryGetProperty("not", out var not) && !Check(not, value, path).Any())
        {
            yield return $"{path}: must not match {Name(not)}";
        }

        if (node.TryGetProperty("if", out var condition))
        {
            var branch = Check(condition, value, path).Any() ? "else" : "then";
            if (node.TryGetProperty(branch, out var rule))
            {
                foreach (var found in Check(rule, value, path))
                {
                    yield return found;
                }
            }
        }
    }

    private Regex Pattern(string pattern)
    {
        if (!_patterns.TryGetValue(pattern, out var regex))
        {
            regex = new Regex(pattern, RegexOptions.CultureInvariant);
            _patterns[pattern] = regex;
        }

        return regex;
    }

    /// <summary>The JSON type of a value; a number is an integer only when it is written without a fraction and an exponent (55.0 is not 55).</summary>
    private static bool IsType(JsonElement value, string name) => name switch
    {
        "null" => value.ValueKind == JsonValueKind.Null,
        "boolean" => value.ValueKind is JsonValueKind.True or JsonValueKind.False,
        "integer" => value.ValueKind == JsonValueKind.Number && IntegerText.IsMatch(value.GetRawText()),
        "number" => value.ValueKind == JsonValueKind.Number,
        "string" => value.ValueKind == JsonValueKind.String,
        "array" => value.ValueKind == JsonValueKind.Array,
        "object" => value.ValueKind == JsonValueKind.Object,
        _ => throw new SchemaException($"Unknown type in the schema: {name}")
    };

    /// <summary>Equality of JSON values: true is not 1, 1.0 is 1, objects compare by their members.</summary>
    private static bool Same(JsonElement a, JsonElement b)
    {
        if (a.ValueKind == JsonValueKind.Number && b.ValueKind == JsonValueKind.Number)
        {
            return Compare(a, b) == 0;
        }

        var aKind = a.ValueKind is JsonValueKind.True or JsonValueKind.False ? JsonValueKind.True : a.ValueKind;
        var bKind = b.ValueKind is JsonValueKind.True or JsonValueKind.False ? JsonValueKind.True : b.ValueKind;
        if (aKind != bKind)
        {
            return false;
        }

        switch (a.ValueKind)
        {
            case JsonValueKind.True or JsonValueKind.False:
                return a.ValueKind == b.ValueKind;
            case JsonValueKind.String:
                return string.Equals(a.GetString(), b.GetString(), StringComparison.Ordinal);
            case JsonValueKind.Null:
                return true;
            case JsonValueKind.Array:
                return a.GetArrayLength() == b.GetArrayLength() && a.EnumerateArray().Zip(b.EnumerateArray()).All(p => Same(p.First, p.Second));
            case JsonValueKind.Object:
                var aMembers = a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                var bMembers = b.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                return aMembers.Count == bMembers.Count && aMembers.All(m => bMembers.TryGetValue(m.Key, out var other) && Same(m.Value, other));
            default:
                return false;
        }
    }

    private static int Compare(JsonElement a, JsonElement b)
    {
        if (decimal.TryParse(a.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture, out var x)
            && decimal.TryParse(b.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture, out var y))
        {
            return x.CompareTo(y);
        }

        return a.GetDouble().CompareTo(b.GetDouble());
    }

    private static string TypeName(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null => "null",
        JsonValueKind.True or JsonValueKind.False => "boolean",
        JsonValueKind.Number => IntegerText.IsMatch(value.GetRawText()) ? "integer" : "a number with a fraction",
        JsonValueKind.String => "string",
        JsonValueKind.Array => "array",
        _ => "object"
    };

    private static string Show(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            return value.GetRawText();
        }

        var text = value.GetString()!;
        return "'" + (text.Length <= 60 ? text : text[..57] + "...") + "'";
    }

    private static string Name(JsonElement node) =>
        node.ValueKind == JsonValueKind.Object && node.TryGetProperty("$ref", out var reference) && reference.GetString() is { } r
            ? r[(r.LastIndexOf('/') + 1)..]
            : "the schema of 'not'";

    private static string Member(string path, string name) =>
        Identifier.IsMatch(name) ? $"{path}.{name}" : $"{path}[{Quoted(name)}]";

    /// <summary>A name as a JSON string the way Python's <c>json.dumps</c> writes it: every character beyond ASCII as <c>\uxxxx</c>.</summary>
    private static string Quoted(string name)
    {
        var text = new System.Text.StringBuilder("\"");
        foreach (var c in name)
        {
            text.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                '\b' => "\\b",
                '\f' => "\\f",
                _ when c < 0x20 || c > 0x7e => $"\\u{(int)c:x4}",
                _ => c.ToString()
            });
        }

        return text.Append('"').ToString();
    }
}
