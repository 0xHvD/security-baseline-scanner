using System.Text.Json;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>A Windows default value and where it comes from.</summary>
public sealed record BaselineDefault(JsonElement Value, string Note);

/// <summary>
/// Windows defaults that already meet a baseline recommendation (<c>Resources/gpo-baseline-defaults.json</c>). Without this, a setting
/// that no GPO configures is reported as "not configured" even where the default is the recommended value, which fills the report with
/// findings that are none.
/// </summary>
public static class BaselineDefaults
{
    private const string ResourceName = "gpo-baseline-defaults.json";

    private static readonly Lazy<IReadOnlyDictionary<string, BaselineDefault>> Loaded = new(Load);

    public static IReadOnlyDictionary<string, BaselineDefault> All => Loaded.Value;

    public static BaselineDefault? For(BaselineSetting setting) => All.GetValueOrDefault(BaselineDocs.KeyOf(setting));

    private static IReadOnlyDictionary<string, BaselineDefault> Load()
    {
        using var stream = typeof(BaselineDefaults).Assembly.GetManifestResourceStream(ResourceName);
        if (stream is null)
        {
            Console.Error.WriteLine($"[BaselineDefaults] Embedded resource '{ResourceName}' not found.");
            return new Dictionary<string, BaselineDefault>();
        }

        using var document = JsonDocument.Parse(stream);
        var result = new Dictionary<string, BaselineDefault>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in document.RootElement.GetProperty("entries").EnumerateObject())
        {
            result[entry.Name] = new BaselineDefault(entry.Value.GetProperty("value").Clone(), entry.Value.GetProperty("note").GetString() ?? string.Empty);
        }

        return result;
    }
}
