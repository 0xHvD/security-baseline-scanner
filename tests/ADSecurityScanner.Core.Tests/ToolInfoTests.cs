using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The names and the version in <c>metadata.tool</c> of the findings files.</summary>
public sealed class ToolInfoTests
{
    [Fact]
    public void The_product_and_the_tools_have_the_names_of_the_project()
    {
        Assert.Equal("Security Scanner", ToolInfo.Product);
        Assert.Equal("ad-security-scanner", ToolInfo.AdName);
        Assert.Equal("security-baseline-scanner", ToolInfo.BaselineName);
    }

    [Theory]
    [InlineData("0.9.0", "v0.9.0")]
    [InlineData("v0.9.0", "v0.9.0")]
    [InlineData("1.12.3.0", "v1.12.3")]
    [InlineData("0.9.0+3f2a9c1d", "v0.9.0")]
    [InlineData("1.0.0-rc.1+3f2a9c1d", "v1.0.0")]
    [InlineData("1.0", "unknown")]
    [InlineData("", "unknown")]
    [InlineData(null, "unknown")]
    [InlineData("preview", "unknown")]
    public void The_version_is_written_as_vMAJOR_MINOR_PATCH(string? input, string expected)
    {
        Assert.Equal(expected, ToolInfo.Format(input));
    }

    [Fact]
    public void The_version_of_the_assembly_has_the_format()
    {
        // The number itself is set once in Directory.Build.props; the test only fixes the format that the findings files carry.
        Assert.Matches(@"^v\d+\.\d+\.\d+$", ToolInfo.Version());
    }
}
