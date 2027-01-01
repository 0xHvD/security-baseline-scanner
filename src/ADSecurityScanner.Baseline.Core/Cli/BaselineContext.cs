using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Core.Rendering;

namespace ADSecurityScanner.Baseline.Core.Cli;

/// <summary>
/// The options of a run (<c>security-baseline-scanner --help</c>). The directory scanners have their own context with options for
/// domains, passive mode and history, which do not apply here.
/// </summary>
public sealed record BaselineContext
{
    /// <summary>Which kind of baseline is taken when none is named and several fit (<c>--benchmark cis|microsoft</c>); CIS by default.</summary>
    public BenchmarkChoice Benchmark { get; init; } = BenchmarkChoice.Cis;

    /// <summary>The id of the baseline to check (<c>--benchmark cis-server2022</c>); <c>null</c>: the one that fits this computer, or the choice in the dialog.</summary>
    public string? CatalogId { get; init; }

    /// <summary>Whether <c>--benchmark</c> was given: then the dialog does not ask which baseline to use.</summary>
    public bool BenchmarkGiven { get; init; }

    /// <summary>CIS level: 1 (profile L1) or 2 (L1, L2 and the add-on profiles).</summary>
    public int Level { get; init; } = 1;

    /// <summary><c>null</c>: detected from the computer.</summary>
    public MachineRole? Role { get; init; }

    public string? OutputPath { get; init; }

    /// <summary>Empty when not given on the command line.</summary>
    public IReadOnlyList<string> Languages { get; init; } = Array.Empty<string>();

    public string? ExceptionsPath { get; init; }

    public IReadOnlyList<string> CatalogPaths { get; init; } = Array.Empty<string>();

    public bool Anonymize { get; init; }

    public bool Simulate { get; init; }

    public string? DataSeedPath { get; init; }

    /// <summary>
    /// <c>--from-export</c>: the file of the legacy collector (Windows XP, 7, 8.1) to assess instead of the local computer. The run counts as live, not as a
    /// simulation; it works on any system.
    /// </summary>
    public string? ExportPath { get; init; }

    public bool Diagnostics { get; init; }

    /// <summary><c>high</c>, <c>medium</c> or <c>any</c>: exit code 4 when a deviation of at least that severity remains; <c>null</c>: never.</summary>
    public string? FailOn { get; init; }

    /// <summary>
    /// What <c>--customer</c> and <c>--author</c> put on the dashboard that is written after the scan; <c>null</c> with <c>--no-report</c>: only the findings
    /// file is written.
    /// </summary>
    public DocumentOptions? Documents { get; init; } = new();

    public bool Help { get; init; }

    /// <summary>
    /// The applications that are not checked, also when they are installed, by id, with the option that named them: <c>--skip-app &lt;id&gt;</c> (may be
    /// given several times) or <c>--no-office</c> (short for <c>--skip-app microsoft-office</c>). The runner rejects an id it does not know.
    /// </summary>
    public IReadOnlyDictionary<string, string> SkippedApplications { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary><c>--no-apps</c>: no application is checked, only the baseline of the operating system.</summary>
    public bool NoApplications { get; init; }

    /// <summary>The option that leaves out the application <paramref name="id"/>, or <c>null</c> when it is checked.</summary>
    public string? SkippedBy(string id) => NoApplications ? "--no-apps" : SkippedApplications.GetValueOrDefault(id);

    public static IReadOnlyList<string> SupportedLanguages { get; } = new[] { "en", "de" };

    public string? Language => Languages.Count > 0 ? Languages[0] : null;

    public BaselineContext WithLanguages(IEnumerable<string> languages) => this with { Languages = languages.Distinct().ToList() };

    /// <summary>Parses the command line. An unknown option, a stray value or an option without its value is an error: a mistyped option must not be ignored.</summary>
    /// <exception cref="ArgumentException">The command line is invalid.</exception>
    public static BaselineContext FromCommandLine(IReadOnlyList<string> args)
    {
        var context = new BaselineContext();
        var catalogs = new List<string>();
        var skipped = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? customer = null;
        string? author = null;
        var noReport = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            string Value()
            {
                if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    throw new ArgumentException($"The option {arg} needs a value.");
                }

                return args[++i];
            }

            switch (arg.ToLowerInvariant())
            {
                case "--help" or "-h" or "-?":
                    context = context with { Help = true };
                    break;
                case "--benchmark":
                    context = ParseBenchmark(context, Value());
                    break;
                case "--level":
                    context = context with { Level = ParseLevel(Value()) };
                    break;
                case "--role":
                    context = context with { Role = ParseRole(Value()) };
                    break;
                case "--output":
                    context = context with { OutputPath = Value() };
                    break;
                case "--language":
                    context = context with { Languages = ParseLanguages(Value()) };
                    break;
                case "--exceptions":
                    context = context with { ExceptionsPath = Value() };
                    break;
                case "--catalog":
                    catalogs.Add(Value());
                    break;
                case "--anonymize":
                    context = context with { Anonymize = true };
                    break;
                case "--simulate":
                    context = context with { Simulate = true };
                    break;
                case "--data-seed":
                    context = context with { DataSeedPath = Value() };
                    break;
                case "--from-export":
                    context = context with { ExportPath = Value() };
                    break;
                case "--diagnostics":
                    context = context with { Diagnostics = true };
                    break;
                case "--no-office":
                    skipped.TryAdd(Catalog.LocalCatalog.MicrosoftOffice, "--no-office");
                    break;
                case "--skip-app":
                    skipped.TryAdd(Value().Trim().ToLowerInvariant(), "--skip-app");
                    break;
                case "--no-apps":
                    context = context with { NoApplications = true };
                    break;
                case "--customer":
                    customer = Value();
                    break;
                case "--author":
                    author = Value();
                    break;
                case "--no-report":
                    noReport = true;
                    break;
                case "--fail-on":
                    context = context with { FailOn = ParseFailOn(Value()) };
                    break;
                default:
                    throw new ArgumentException(arg.StartsWith("--", StringComparison.Ordinal) ? $"Unknown option {arg}." : $"Unexpected value '{arg}'.");
            }
        }

        if (!string.IsNullOrWhiteSpace(context.DataSeedPath) && !context.Simulate)
        {
            throw new ArgumentException("--data-seed needs --simulate.");
        }

        if (!string.IsNullOrWhiteSpace(context.ExportPath) && context.Simulate)
        {
            throw new ArgumentException("--from-export reads the values of a real computer and cannot be combined with --simulate.");
        }

        if (noReport && (customer ?? author) is not null)
        {
            throw new ArgumentException("--customer and --author stand on the dashboard and cannot be combined with --no-report.");
        }

        return context with { CatalogPaths = catalogs, SkippedApplications = skipped, Documents = noReport ? null : new DocumentOptions(customer, author) };
    }

    /// <summary>cis, microsoft and bsi take the baseline of that kind that fits the computer; anything else is the id of a baseline (checked once the catalogs are known).</summary>
    private static BaselineContext ParseBenchmark(BaselineContext context, string value)
    {
        var text = value.Trim();
        return text.ToLowerInvariant() switch
        {
            "cis" => context with { Benchmark = BenchmarkChoice.Cis, CatalogId = null, BenchmarkGiven = true },
            "microsoft" or "ms" => context with { Benchmark = BenchmarkChoice.Microsoft, CatalogId = null, BenchmarkGiven = true },
            "bsi" => context with { Benchmark = BenchmarkChoice.Bsi, CatalogId = null, BenchmarkGiven = true },
            "all" => throw new ArgumentException("A run checks one baseline, not several. Use --benchmark <id> (for example cis-server2022), cis or microsoft, or leave it out to choose in the dialog."),
            "" => throw new ArgumentException("The option --benchmark needs a value."),
            _ => context with { CatalogId = text, BenchmarkGiven = true }
        };
    }

    private static int ParseLevel(string value) => value.Trim().ToLowerInvariant() switch
    {
        "1" or "l1" => 1,
        "2" or "l2" => 2,
        _ => throw new ArgumentException($"Unknown level '{value}'. Use 1 or 2.")
    };

    private static MachineRole? ParseRole(string value) => value.Trim().ToLowerInvariant() switch
    {
        "auto" => null,
        "workstation" => MachineRole.Workstation,
        "member-server" => MachineRole.MemberServer,
        "domain-controller" => MachineRole.DomainController,
        _ => throw new ArgumentException($"Unknown role '{value}'. Use auto, workstation, member-server or domain-controller.")
    };

    private static string ParseFailOn(string value) => value.Trim().ToLowerInvariant() switch
    {
        "high" => "high",
        "medium" => "medium",
        "any" => "any",
        _ => throw new ArgumentException($"Unknown value '{value}' for --fail-on. Use high, medium or any.")
    };

    private static IReadOnlyList<string> ParseLanguages(string value)
    {
        var parts = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(p => p.ToLowerInvariant()).ToList();
        if (parts.Contains("all"))
        {
            return SupportedLanguages;
        }

        var unknown = parts.FirstOrDefault(p => !SupportedLanguages.Contains(p));
        if (unknown is not null || parts.Count == 0)
        {
            throw new ArgumentException($"Unknown language '{unknown ?? value}'. Use en, de, en,de or all.");
        }

        return parts.Distinct().ToList();
    }
}
