using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The banner of the interactive start names the security-baseline-scanner and not the ad-security-scanner.</summary>
public sealed class BaselineBannerTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void The_banner_names_the_tool_the_project_and_the_version(bool unicode)
    {
        var output = new StringWriter();

        BaselineBanner.Write(output, "Security Baseline Check", unicode);

        var text = output.ToString();
        Assert.Contains("Security Baseline Check", text);
        Assert.Contains("Security Scanner " + ToolInfo.Version(), text);
        Assert.Contains("security-baseline-scanner", text);
        Assert.Equal(unicode, text.Contains("███████╗"));
        Assert.True(unicode || text.All(c => c < 128));
        Assert.DoesNotContain("AD-Security", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("A D - S E C", text);
        Assert.DoesNotContain("Active Directory", text);
    }

    [Fact]
    public void Every_row_of_the_frame_is_equally_wide_so_that_the_frame_closes()
    {
        var output = new StringWriter();

        BaselineBanner.Write(output, "Security Baseline Check");

        var box = output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.StartsWith('║') || l.StartsWith('╔') || l.StartsWith('╠') || l.StartsWith('╚')).ToList();
        Assert.NotEmpty(box);
        Assert.All(box, l => Assert.Equal(box[0].Length, l.Length));
    }
}
