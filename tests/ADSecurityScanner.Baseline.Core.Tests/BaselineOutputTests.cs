using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

public class BaselineOutputTests
{
    [Fact]
    public void An_output_path_that_already_ends_with_the_suffix_is_used_as_it_is()
    {
        var path = Path.Combine(Path.GetTempPath(), "run.json");

        var single = BaselineOutput.ResolveAll(path, new OsInfo(), false, new[] { "en" });
        var several = BaselineOutput.ResolveAll(path, new OsInfo(), false, new[] { "en", "de" });

        Assert.Equal(path, single[0].JsonPath);
        Assert.Equal("run-de.json", Path.GetFileName(several[1].JsonPath));
    }
}
