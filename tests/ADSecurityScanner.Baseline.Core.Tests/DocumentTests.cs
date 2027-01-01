using ADSecurityScanner.Baseline.Core.Cli;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The report, the technical appendix and the dashboard that a run writes next to its findings file.</summary>
public class DocumentTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "baseline-documents-" + Guid.NewGuid().ToString("N"));

    public DocumentTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private async Task<(int Exit, string Error)> RunAsync(params string[] args)
    {
        var error = new StringWriter();
        var seed = Path.Combine(AppContext.BaseDirectory, "data", "baseline", "seed-windows11.json");
        var exit = await new BaselineRunner(new StringWriter(), error, new StringReader(string.Empty), interactive: false)
            .RunAsync(new[] { "--simulate", "--data-seed", seed, "--output", Path.Combine(_folder, "run.json") }.Concat(args).ToArray());
        return (exit, error.ToString());
    }

    private string Read(string name) => File.ReadAllText(Path.Combine(_folder, name));

    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    public async Task A_run_writes_the_dashboard_as_html_and_markdown_in_the_language_of_the_file(string language)
    {
        var (exit, _) = await RunAsync("--language", language);

        Assert.Equal(BaselineRunner.Done, exit);
        Assert.Equal(new[] { "run.html", "run.json", "run.md" }, Directory.GetFiles(_folder).Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
        var dashboard = Read("run.html");
        Assert.Contains("\"route\":\"office\"", dashboard);
        Assert.DoesNotContain("{{FONT", dashboard);
        var markdown = Read("run.md");
        Assert.Contains($"language: \"{language}\"", markdown);
        Assert.Contains("\n#### microsoft-office\n", markdown);
        Assert.Contains("\n- expected: ", markdown);
    }

    [Fact]
    public async Task The_customer_and_the_author_are_in_the_dashboard_and_cannot_add_markup()
    {
        await RunAsync("--language", "en", "--customer", "</script><b>Example", "--author", "A. Author");

        Assert.Contains("\"author\":\"A. Author\"", Read("run.html"));
        Assert.Contains("author: \"A. Author\"", Read("run.md"));
        Assert.DoesNotContain("</script><b>Example", Read("run.html") + Read("run.md"));
    }

    [Fact]
    public async Task No_report_writes_only_the_findings_file()
    {
        var (exit, _) = await RunAsync("--language", "en", "--no-report");
        Assert.Equal(BaselineRunner.Done, exit);
        Assert.Equal("run.json", Path.GetFileName(Assert.Single(Directory.GetFiles(_folder))));

        Assert.Equal(BaselineRunner.InvalidCommandLine, (await RunAsync("--no-report", "--customer", "Example")).Exit);
    }

    [Fact]
    public async Task A_document_that_cannot_be_written_gives_exit_code_1_and_keeps_the_findings_file()
    {
        Directory.CreateDirectory(Path.Combine(_folder, "run.md"));

        var (exit, error) = await RunAsync("--language", "en");

        Assert.Equal(BaselineRunner.Failed, exit);
        Assert.Contains("The findings file is complete.", error);
        Assert.True(File.Exists(Path.Combine(_folder, "run.json")));
    }
}
