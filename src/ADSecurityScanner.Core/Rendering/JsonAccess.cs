using System.Text.Json;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>Reads a parsed findings file without throwing: a field that is missing or has another type gives the default.</summary>
internal static class JsonAccess
{
    public static JsonElement Get(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var value) ? value : default;

    public static bool IsObject(this JsonElement e) => e.ValueKind == JsonValueKind.Object;

    public static bool IsArray(this JsonElement e) => e.ValueKind == JsonValueKind.Array;

    /// <summary>The object, or an undefined element whose fields are all missing.</summary>
    public static JsonElement Obj(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Object } value ? value : default;

    public static IEnumerable<JsonElement> Items(this JsonElement e, string name) =>
        e.Get(name) is { ValueKind: JsonValueKind.Array } value ? value.EnumerateArray() : Enumerable.Empty<JsonElement>();

    public static IEnumerable<JsonElement> Objs(this JsonElement e, string name) => e.Items(name).Where(IsObject);

    public static IReadOnlyList<string> Strings(this JsonElement e, string name) =>
        e.Items(name).Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList();

    public static string Str(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.String } value ? value.GetString()! : string.Empty;

    /// <summary>The text without white space around it.</summary>
    public static string Text(this JsonElement e, string name) => e.Str(name).Trim();

    public static int? Int(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Number } value && value.TryGetInt32(out var n) ? n : null;

    public static decimal? Number(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Number } value && value.TryGetDecimal(out var n) ? n : null;

    public static bool IsTrue(this JsonElement e, string name) => e.Get(name).ValueKind == JsonValueKind.True;

    public static bool IsFalse(this JsonElement e, string name) => e.Get(name).ValueKind == JsonValueKind.False;

    /// <summary>The cell of a table as text.</summary>
    public static string Cell(this JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString()!,
        JsonValueKind.Null or JsonValueKind.Undefined => string.Empty,
        _ => e.GetRawText()
    };
}
