using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>Text helpers of the documents: HTML encoding, plurals, numbers, dates and the embedded JSON.</summary>
internal static class HtmlText
{
    private static readonly JsonSerializerOptions Relaxed = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static readonly string[] MonthsEnglish = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sept", "Oct", "Nov", "Dec" };

    private static readonly string[] MonthsLongEnglish =
        { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };

    private static readonly string[] MonthsLongGerman =
        { "Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember" };

    /// <summary>Escapes the HTML special characters; umlauts and typographic characters stay as they are (the file is UTF-8).</summary>
    public static string Esc(string? text) => string.IsNullOrEmpty(text)
        ? string.Empty
        : text.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&#39;");

    public static bool Blank(string? text) => string.IsNullOrWhiteSpace(text);

    public static string DateShort(DateTimeOffset value, bool german)
    {
        // CultureInfo is not used: a server with invariant globalization would write other month names
        var v = value.ToLocalTime();
        return german ? $"{v.Day}.{v.Month}.{v.Year}" : $"{v.Day} {MonthsEnglish[v.Month - 1]} {v.Year}";
    }

    public static string DateLong(DateTimeOffset value, bool german)
    {
        var v = value.ToLocalTime();
        return german
            ? $"{v.Day}. {MonthsLongGerman[v.Month - 1]} {v.Year}, {v.Hour:00}:{v.Minute:00}"
            : $"{v.Day} {MonthsLongEnglish[v.Month - 1]} {v.Year}, {v.Hour:00}:{v.Minute:00}";
    }

    /// <summary>JSON for a script element of the page: no text can close the element or open a comment.</summary>
    public static string ScriptJson(object model) =>
        JsonSerializer.Serialize(model, Relaxed).Replace("</", "<\\/").Replace("<!--", "\\u003c!--");
}
