using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>What the person who starts the scan adds to the dashboard: the customer and the author.</summary>
public sealed record DocumentOptions(string? Customer = null, string? Author = null);

/// <summary>Writes the dashboard, as HTML and as Markdown, next to a findings file at the end of a run.</summary>
internal static class DocumentWriter
{
    /// <summary>
    /// Writes both files and one line per file. The findings file is already on the disk: whatever fails here is reported and gives
    /// <c>false</c>, it never ends the run with an exception.
    /// </summary>
    public static async Task<bool> WriteAsync(string findingsPath, DocumentOptions options, Func<FindingsModel, DocumentOptions, DashboardRenderer> dashboard,
        TextWriter output, TextWriter error, Func<string, string> translate)
    {
        try
        {
            var document = dashboard(new FindingsModel(await File.ReadAllTextAsync(findingsPath)), options);
            var stem = Path.Combine(Path.GetDirectoryName(findingsPath) ?? string.Empty, ReportOutput.StemOf(findingsPath));

            async Task Write(string message, string path, string text)
            {
                await OutputProtection.WriteTextAsync(path, text);
                output.WriteLine(string.Format(translate(message), path));
            }

            await Write("Dashboard written to {0}", stem + ".html", document.Render());
            await Write("Dashboard as Markdown written to {0}", stem + ".md", document.RenderMarkdown());
            return true;
        }
        catch (Exception ex)
        {
            error.WriteLine($"[ERROR] The dashboard of '{findingsPath}' could not be written: {ex.Message} The findings file is complete.");
            return false;
        }
    }
}
