using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Policy;

/// <summary>One entry of the list of applied Group Policy objects (<c>...\Group Policy\State\Machine\GPO-List\&lt;n&gt;</c> in the registry).</summary>
public sealed record GpoListEntry(int Index, string Name, string? Id, string? Link)
{
    /// <summary>The local Group Policy is in the list too; it has no GUID and no folder in the policy cache.</summary>
    public bool IsLocal => string.Equals(Link, "Local", StringComparison.OrdinalIgnoreCase) || Id is null || !Guid.TryParse(Id, out _);
}

/// <summary>
/// What the Windows probe finds in the registry and where the policy files lie; the builder reads the files. <c>HistoryFolder</c> is
/// <c>%ProgramData%\Microsoft\Group Policy\History</c> (a copy of the files of every applied GPO), <c>LocalGpoFolder</c> is
/// <c>%SystemRoot%\System32\GroupPolicy</c> (the local Group Policy), <c>MachineList</c> the applied GPOs of the computer (<c>null</c> when the
/// list does not exist) and <c>UserLists</c> the same per user (SID).
/// </summary>
public sealed record PolicyEnvironment(
    string HistoryFolder,
    string LocalGpoFolder,
    bool DomainJoined,
    IReadOnlyList<GpoListEntry>? MachineList,
    IReadOnlyDictionary<string, IReadOnlyList<GpoListEntry>?> UserLists,
    MdmInfo Mdm);

/// <summary>
/// Reads the policy sources of a computer from the files Windows keeps: the copy of every applied Group Policy object in the policy cache and
/// the local Group Policy. Plain file access with the parsers of the directory scanners, so it runs (and is tested) on every platform.
/// </summary>
public static partial class PolicyLayerBuilder
{
    [GeneratedRegex(@"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}")]
    private static partial Regex GuidInText();

    /// <summary>The GUID with braces out of a text (the <c>GPOName</c> value, or a path such as the <c>FileSysPath</c>), or <c>null</c>.</summary>
    public static string? FindGuid(params string?[] texts) =>
        texts.Where(t => !string.IsNullOrEmpty(t)).Select(t => GuidInText().Match(t!)).FirstOrDefault(m => m.Success)?.Value.ToUpperInvariant();

    public static PolicyLayerData Build(PolicyEnvironment environment, IReadOnlyCollection<string> userSids)
    {
        var warnings = new List<string>();
        var machine = BuildScope(environment, environment.MachineList, null, "computer", warnings);
        var users = new Dictionary<string, PolicyLayerScope>(StringComparer.OrdinalIgnoreCase);
        foreach (var sid in userSids)
        {
            users[sid] = BuildScope(environment, environment.UserLists.GetValueOrDefault(sid), sid, $"user {sid}", warnings);
        }

        return new PolicyLayerData(machine, users, environment.Mdm, environment.DomainJoined, warnings);
    }

    /// <summary>
    /// The applied GPOs from the highest precedence down. The registry numbers them; which end is the strongest is read from the position of the
    /// local Group Policy, which always has the lowest precedence. Without a local entry the first one is taken as the strongest.
    /// </summary>
    public static IReadOnlyList<GpoListEntry> OrderByPrecedence(IReadOnlyList<GpoListEntry> list)
    {
        var sorted = list.OrderBy(e => e.Index).ToList();
        if (sorted.Count > 1 && sorted.FindIndex(e => e.IsLocal) == 0)
        {
            sorted.Reverse();
        }

        return sorted.Where(e => !e.IsLocal).ToList();
    }

    private static PolicyLayerScope BuildScope(PolicyEnvironment environment, IReadOnlyList<GpoListEntry>? list, string? sid, string scopeName, List<string> warnings)
    {
        var hive = sid is null ? PolicyHive.Machine : PolicyHive.User;
        var layers = new List<PolicyLayer>();
        var problems = new List<string>();
        if (list is null && environment.DomainJoined)
        {
            problems.Add($"The list of the Group Policy objects applied to the {scopeName} was not found, so the domain policy cannot be read.");
        }

        var precedence = 1;
        foreach (var entry in OrderByPrecedence(list ?? Array.Empty<GpoListEntry>()))
        {
            var values = new List<PolicyValue>();
            if (entry.Id is null || !ReadCachedGpo(Path.Combine(environment.HistoryFolder, entry.Id), sid, values))
            {
                problems.Add($"The cached policy files of '{entry.Name}' ({entry.Id ?? "no id"}) were not found in {environment.HistoryFolder}.");
                precedence++;
                continue;
            }

            layers.Add(new PolicyLayer(PolicyLayerKind.DomainGpo, entry.Name, entry.Id, entry.Link, precedence++, values.Where(v => v.Hive == hive)));
        }

        var local = new List<PolicyValue>();
        if (ReadLocalGpo(environment.LocalGpoFolder, hive, local) && local.Any(v => v.Hive == hive))
        {
            layers.Add(new PolicyLayer(PolicyLayerKind.LocalGpo, "Local Group Policy", null, null, precedence, local.Where(v => v.Hive == hive)));
        }

        foreach (var problem in problems)
        {
            warnings.Add(problem);
        }

        return new PolicyLayerScope(layers, problems.Count == 0, problems.Count == 0 ? null : string.Join(" ", problems));
    }

    /// <summary>The policy files of one applied GPO. The computer scope reads <c>Machine\</c>, a user scope the folder of the user (or <c>User\</c>).</summary>
    private static bool ReadCachedGpo(string folder, string? sid, List<PolicyValue> values)
    {
        if (!Directory.Exists(folder))
        {
            return false;
        }

        if (sid is null)
        {
            return GpoFolderReader.TryReadValues(folder, values);
        }

        return ReadUserPol(new[] { Path.Combine(folder, sid, "Registry.pol"), Path.Combine(folder, "User", "Registry.pol") }, values);
    }

    private static bool ReadLocalGpo(string folder, PolicyHive hive, List<PolicyValue> values)
    {
        if (!Directory.Exists(folder))
        {
            return false;
        }

        if (hive == PolicyHive.Machine)
        {
            return GpoFolderReader.TryReadValues(folder, values);
        }

        return ReadUserPol(new[] { Path.Combine(folder, "User", "Registry.pol") }, values);
    }

    private static bool ReadUserPol(IEnumerable<string> candidates, List<PolicyValue> values)
    {
        foreach (var path in candidates.Where(File.Exists))
        {
            try
            {
                if (RegistryPolParser.Parse(File.ReadAllBytes(path), PolicyHive.User) is { } parsed)
                {
                    values.AddRange(parsed);
                }

                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        // a GPO without user settings has no file for the user: it defines nothing, which is a complete answer
        return true;
    }
}
