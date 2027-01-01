using System.Text.Json;
using System.Text.Json.Serialization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// The explanations of the baseline settings (<c>Resources/gpo-baseline-docs.json</c>): why a value is security relevant, what it does
/// and what every possible value means. An entry is shared by all benchmark settings that configure the same value, so the Microsoft
/// and the CIS entry of "LAN Manager authentication level" show the same text. Not every setting has an entry yet; the report shows
/// the explanation where one exists.
/// </summary>
public static class BaselineDocs
{
    private const string ResourceName = "gpo-baseline-docs.json";

    private static readonly Lazy<IReadOnlyDictionary<string, BaselineDoc>> Loaded = new(Load);

    public static IReadOnlyDictionary<string, BaselineDoc> All => Loaded.Value;

    /// <summary>Key under which the explanation of <paramref name="setting"/> is stored (lower case).</summary>
    public static string KeyOf(BaselineSetting setting) => setting.Group switch
    {
        BaselineGroup.UserRight => $"right|{setting.Name.ToLowerInvariant()}",
        BaselineGroup.AuditPolicy => $"audit|{setting.Name.ToLowerInvariant()}",
        BaselineGroup.AccountPolicy or BaselineGroup.SecurityOption => $"systemaccess|{setting.Name.ToLowerInvariant()}",
        _ => $"registry|{PolicyValue.NormalizeKey(setting.Key)}|{setting.Name.ToLowerInvariant()}"
    };

    /// <summary>The explanation of a setting in the language of the current run (English where there is no German text).</summary>
    public static BaselineDoc? For(BaselineSetting setting)
    {
        var key = KeyOf(setting);
        var doc = All.GetValueOrDefault(key);
        return doc is not null && Localization.Loc.IsGerman && German.Value.TryGetValue(key, out var de) ? Localize(doc, de) : doc;
    }

    private static readonly Lazy<IReadOnlyDictionary<string, GermanDoc>> German = new(LoadGerman);

    private sealed class GermanDoc
    {
        public string? Title { get; set; }

        public string? Description { get; set; }

        public string? Why { get; set; }

        public string? Impact { get; set; }

        public Dictionary<string, GermanValue>? Values { get; set; }
    }

    private sealed class GermanValue
    {
        public string? Label { get; set; }

        public string? Effect { get; set; }
    }

    private static BaselineDoc Localize(BaselineDoc doc, GermanDoc de) => doc with
    {
        Title = de.Title ?? doc.Title,
        Description = de.Description ?? doc.Description,
        Why = de.Why ?? doc.Why,
        Impact = de.Impact ?? doc.Impact,
        Values = doc.Values.Select(v => de.Values is not null && de.Values.TryGetValue(v.Value, out var t) ? v with { Label = t.Label ?? v.Label, Effect = t.Effect ?? v.Effect } : v).ToList()
    };

    private static IReadOnlyDictionary<string, GermanDoc> LoadGerman()
    {
        using var stream = typeof(BaselineDocs).Assembly.GetManifestResourceStream("gpo-baseline-docs-de.json");
        if (stream is null)
        {
            return new Dictionary<string, GermanDoc>();
        }

        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        using var document = JsonDocument.Parse(stream);
        var entries = document.RootElement.GetProperty("entries").Deserialize<Dictionary<string, GermanDoc>>(options) ?? new();
        return new Dictionary<string, GermanDoc>(entries, StringComparer.OrdinalIgnoreCase);
    }

    private static IReadOnlyDictionary<string, BaselineDoc> Load()
    {
        using var stream = typeof(BaselineDocs).Assembly.GetManifestResourceStream(ResourceName);
        if (stream is null)
        {
            Console.Error.WriteLine($"[BaselineDocs] Embedded resource '{ResourceName}' not found.");
            return new Dictionary<string, BaselineDoc>();
        }

        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, Converters = { new JsonStringEnumConverter() } };
        using var document = JsonDocument.Parse(stream);
        var entries = document.RootElement.GetProperty("entries").Deserialize<Dictionary<string, BaselineDoc>>(options) ?? new();
        return new Dictionary<string, BaselineDoc>(entries, StringComparer.OrdinalIgnoreCase);
    }
}
