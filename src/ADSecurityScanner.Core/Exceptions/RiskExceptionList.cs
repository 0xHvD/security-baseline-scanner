using System.Text.Json;
using System.Text.Json.Serialization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Exceptions;

/// <summary>One accepted risk: a check or a single baseline setting that the organisation has decided to live with.</summary>
public sealed record RiskException
{
    /// <summary>Id of the check (<c>PC-GPB-205</c>, <c>AE001</c>). Either this or <see cref="SettingId"/>.</summary>
    public string? Id { get; init; }

    /// <summary>Id of a baseline setting (<c>CIS-18.10.7.1</c>, <c>GPB-R385</c>, <c>CISW11-2.3.7.1</c>).</summary>
    public string? SettingId { get; init; }

    /// <summary>Why the risk is accepted (required).</summary>
    public string Reason { get; init; } = string.Empty;

    /// <summary>Who owns the risk and the compensating control.</summary>
    public string? Owner { get; init; }

    /// <summary>Who approved the exception.</summary>
    public string? ApprovedBy { get; init; }

    /// <summary>The exception ends on this date (ISO 8601, for example 2027-06-30). After it the finding counts again.</summary>
    public DateOnly? Expires { get; init; }

    public string Key => Id ?? SettingId ?? string.Empty;

    public bool IsExpired(DateOnly today) => Expires is { } end && end < today;
}

/// <summary>
/// The accepted risks of an assessment (<c>--exceptions &lt;file.json&gt;</c>, see docs/EXCEPTIONS.md). An exception removes a finding
/// from the posture score as long as it has not expired; it stays visible in the report with its reason, owner and end date.
/// </summary>
public sealed class RiskExceptionList
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new DateOnlyConverter() }
    };

    public static RiskExceptionList Empty { get; } = new(Array.Empty<RiskException>());

    public RiskExceptionList(IReadOnlyList<RiskException> entries) => Entries = entries;

    public IReadOnlyList<RiskException> Entries { get; }

    /// <summary>The setting exceptions that are still in force on <paramref name="today"/>, by setting id.</summary>
    public IReadOnlyDictionary<string, RiskException> ActiveSettings(DateOnly today) =>
        Entries.Where(e => e.SettingId is not null && !e.IsExpired(today))
            .GroupBy(e => e.SettingId!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="InvalidDataException">The file is not valid; the message names what to correct.</exception>
    public static RiskExceptionList Load(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"The exceptions file '{path}' was not found.", path);
        }

        FileModel? model;
        try
        {
            model = JsonSerializer.Deserialize<FileModel>(File.ReadAllText(path), Options);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The exceptions file '{path}' is not valid: {ex.Message}", ex);
        }

        var entries = model?.Exceptions ?? new List<RiskException>();
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            var where = $"The exceptions file '{path}', entry {i + 1}";
            if (entry is null)
            {
                throw new InvalidDataException($"{where} is empty (null).");
            }

            // "" means "not given", as in the check below
            entry = entries[i] = entry with
            {
                Id = string.IsNullOrWhiteSpace(entry.Id) ? null : entry.Id,
                SettingId = string.IsNullOrWhiteSpace(entry.SettingId) ? null : entry.SettingId
            };
            if (string.IsNullOrWhiteSpace(entry.Id) == string.IsNullOrWhiteSpace(entry.SettingId))
            {
                throw new InvalidDataException($"{where}: give exactly one of \"id\" (check) and \"settingId\" (baseline setting).");
            }

            if (string.IsNullOrWhiteSpace(entry.Reason))
            {
                throw new InvalidDataException($"{where} ({entry.Key}): \"reason\" is required. An accepted risk needs a justification.");
            }
        }

        var duplicates = entries.GroupBy(e => e.Key, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (duplicates.Count > 0)
        {
            throw new InvalidDataException($"The exceptions file '{path}' lists {string.Join(", ", duplicates)} more than once.");
        }

        return new RiskExceptionList(entries);
    }

    /// <summary>Notes for the report: exceptions without an end date, expired ones and ones that match nothing.</summary>
    public IReadOnlyList<string> Review(DateOnly today, IEnumerable<string> knownCheckIds, IEnumerable<string> knownSettingIds)
    {
        var checks = knownCheckIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var settings = knownSettingIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var notes = new List<string>();
        foreach (var entry in Entries)
        {
            if (entry.Id is not null && !checks.Contains(entry.Id))
            {
                notes.Add($"[Exceptions] {entry.Id}: no check with this id exists; the entry has no effect.");
            }
            else if (entry.SettingId is not null && !settings.Contains(entry.SettingId))
            {
                notes.Add($"[Exceptions] {entry.SettingId}: no baseline setting with this id exists; the entry has no effect.");
            }
            else if (entry.IsExpired(today))
            {
                notes.Add($"[Exceptions] {entry.Key}: the exception expired on {entry.Expires:yyyy-MM-dd}; the finding counts again. Renew or remove the entry.");
            }
            else if (entry.Expires is null)
            {
                notes.Add($"[Exceptions] {entry.Key}: the exception has no end date. Accepted risks should be reviewed regularly; add \"expires\".");
            }
        }

        return notes;
    }

    private sealed class FileModel
    {
        public List<RiskException>? Exceptions { get; set; }
    }

    private sealed class DateOnlyConverter : JsonConverter<DateOnly>
    {
        public override DateOnly Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var text = reader.GetString();
            if (!DateOnly.TryParseExact(text, "yyyy-MM-dd", out var date))
            {
                throw new JsonException($"'{text}' is not a date; use yyyy-MM-dd.");
            }

            return date;
        }

        public override void Write(Utf8JsonWriter writer, DateOnly value, JsonSerializerOptions options) => writer.WriteStringValue(value.ToString("yyyy-MM-dd"));
    }
}
