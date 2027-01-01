using ADSecurityScanner.Baseline.Core.Cli;

namespace ADSecurityScanner.Baseline;

/// <summary>
/// Security baseline check of the local Windows computer: compares the computer with a CIS or Microsoft security baseline and writes the
/// findings JSON.
/// </summary>
internal static class Program
{
    /// <summary>Exit codes: 0 done, 1 error, 2 invalid command line, 3 done but too little could be assessed for a grade, 4 done, deviations found (--fail-on).</summary>
    private static Task<int> Main(string[] args) => new BaselineRunner().RunAsync(args);
}
