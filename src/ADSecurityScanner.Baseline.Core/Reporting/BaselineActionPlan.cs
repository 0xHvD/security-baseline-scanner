using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Baseline.Core.Reporting;

/// <summary>
/// One setting as the action plan needs it, with the values as they are written to the findings file: id, status, severity, the name of its area,
/// <c>implementation.kind</c> (<c>null</c> without an implementation), the layer of the implementation and the overridden values that name a layer
/// (both masked with <c>--anonymize</c>).
/// </summary>
public sealed record PlanSetting(string Id, string Status, string Severity, string Area, string? Kind, WrittenLayer? Layer, IReadOnlyList<WrittenOverride> Overridden);

/// <summary>
/// The action plan of a baseline run (<c>actionPlan</c> of format 4.0). The open settings (Deviates, NotConfigured) are grouped by where they have to be
/// changed, as the report renderer grouped them up to layout 1.4: a Group Policy object that sets a wrong value, a Group Policy object that a local value
/// overrides, the local policy, MDM, local settings without a policy, settings that nothing configures, settings whose source is not known, and, for a
/// setting without an implementation, its area. Each kind of group is a phase, in this order; an empty phase is left out. Within a phase the packages
/// are ordered by the weight of their settings (high 3, medium 2, low 1), their number and their title; within a package the settings by severity and
/// id. The score before and after each package is the weighted conformity with the settings of the package and of every package before it counted as
/// met. The baseline plan gives no time (<c>when</c> is empty). A package of a Group Policy object (a wrong value or an overridden one) names that
/// object (<c>gpo</c>), with the values of its layer as written (masked with <c>--anonymize</c>).
/// </summary>
public static class BaselineActionPlan
{
    /// <summary>The kinds of groups in the order of the phases: what can be changed most directly first.</summary>
    private static readonly string[] GroupOrder = { "gpo", "override", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown", "area" };

    private static readonly string[] Kinds = { "GroupPolicy", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown" };

    private sealed class Package(string id, string group, string title, string goal, WrittenLayer? layer)
    {
        public string Id { get; } = id;
        public WrittenLayer? Layer { get; } = layer;
        public string Group { get; } = group;
        public string Title { get; } = title;
        public string Goal { get; } = goal;
        public List<PlanSetting> Settings { get; } = new();
        public int Weight => Settings.Sum(s => BaselineActionPlan.Weight(s.Severity));
    }

    /// <summary>
    /// Builds the plan. <paramref name="packages"/> holds the titles and goals of the groups (<see cref="ReportContent.Packages"/>); a group of a Group Policy
    /// object is named by the object, a group of an area by the area. The scores are <c>null</c> when no setting could be rated.
    /// </summary>
    public static PlanDocument Build(IReadOnlyList<PlanSetting> settings, IReadOnlyDictionary<string, ReportPackage> packages)
    {
        var groups = new Dictionary<string, Package>(StringComparer.Ordinal);

        Package Group(string key, string group, string title, WrittenLayer? layer = null)
        {
            if (!groups.TryGetValue(key, out var package))
            {
                var own = packages.TryGetValue(group, out var text) ? text : new ReportPackage(string.Empty, string.Empty);
                var shown = title.Length > 0 ? title : own.Title.Length > 0 ? own.Title : group;
                package = new Package(key, group, shown, own.Goal.Length > 0 ? own.Goal : shown, layer);
                groups[key] = package;
            }

            return package;
        }

        foreach (var setting in settings.Where(s => DisplayStatus.OfSetting(s.Status) == DisplayStatus.Fail))
        {
            if (setting.Kind is null)
            {
                Group("area:" + setting.Area, "area", setting.Area).Settings.Add(setting);
            }
            else if (setting.Kind == "GroupPolicy" && setting.Layer is { } layer)
            {
                Group("gpo:" + (layer.Id ?? layer.Name), "gpo", layer.Name, layer).Settings.Add(setting);
            }
            else if (setting.Kind == "LocalSetting" && setting.Overridden.FirstOrDefault(o => o.Layer is not null)?.Layer is { } first)
            {
                Group("override:" + (first.Id ?? first.Name), "override", first.Name, first).Settings.Add(setting);
            }
            else
            {
                var kind = Kinds.Contains(setting.Kind) && setting.Kind != "GroupPolicy" ? setting.Kind : "Unknown";
                Group(kind, kind, string.Empty).Settings.Add(setting);
            }
        }

        var ordered = groups.Values
            .OrderBy(p => Array.IndexOf(GroupOrder, p.Group))
            .ThenByDescending(p => p.Weight)
            .ThenByDescending(p => p.Settings.Count)
            .ThenBy(p => p.Title.ToLowerInvariant(), StringComparer.Ordinal)
            .ToList();
        foreach (var package in ordered)
        {
            package.Settings.Sort((a, b) =>
            {
                var bySeverity = Weight(b.Severity).CompareTo(Weight(a.Severity));
                return bySeverity != 0 ? bySeverity : NaturalOrder.Instance.Compare(a.Id, b.Id);
            });
        }

        var now = Score(settings, new HashSet<string>(StringComparer.Ordinal));
        var met = new HashSet<string>(StringComparer.Ordinal);
        var current = now;
        var phases = new List<PlanPhaseDocument>();
        foreach (var group in GroupOrder)
        {
            var documents = new List<PlanPackageDocument>();
            foreach (var package in ordered.Where(p => p.Group == group))
            {
                met.UnionWith(package.Settings.Select(s => s.Id));
                var after = Score(settings, met);
                documents.Add(new PlanPackageDocument(package.Id, package.Title, package.Goal, null, null, package.Settings.Count, package.Settings.Count,
                    current, after, package.Settings.Select(s => s.Id).ToList(),
                    // only a Group Policy object of the domain is named: a change overridden by the local Group Policy has no GPO to fix
                    package.Layer is { Kind: "domain-gpo" } layer ? new PackageGpo(layer.Name, layer.Id, layer.Link) : null));
                current = after;
            }

            if (documents.Count > 0)
            {
                phases.Add(new PlanPhaseDocument(phases.Count + 1, BaselineReportContent.PhaseTitle(group), string.Empty, current, documents));
            }
        }

        return new PlanDocument(now, BaselineReportContent.PlanNote(ordered.Sum(p => p.Settings.Count), ordered.Count), phases);
    }

    /// <summary>
    /// The weighted conformity (as <c>LocalSummary.WeightedCompliancePercent</c>) if the settings in <paramref name="met"/> met the baseline; <c>null</c> when
    /// no setting could be rated.
    /// </summary>
    private static int? Score(IReadOnlyList<PlanSetting> settings, IReadOnlySet<string> met)
    {
        var assessed = settings.Where(s => s.Status is "Compliant" or "DefaultCompliant" or "Deviates" or "NotConfigured").ToList();
        var all = assessed.Sum(s => Weight(s.Severity));
        if (assessed.Count == 0 || all == 0)
        {
            return null;
        }

        var good = assessed.Where(s => s.Status is "Compliant" or "DefaultCompliant" || met.Contains(s.Id)).Sum(s => Weight(s.Severity));
        return (int)Math.Round(good * 100.0 / all, MidpointRounding.AwayFromZero);
    }

    /// <summary>High 3, Medium 2, Low 1, as the weighted conformity.</summary>
    internal static int Weight(string severity) => severity.ToLowerInvariant() switch
    {
        "high" => 3,
        "medium" => 2,
        _ => 1
    };

    /// <summary>Natural order of ids: the digit runs compare as numbers, the rest case-insensitively (CIS-2.3.1.9 before CIS-2.3.1.10).</summary>
    internal sealed class NaturalOrder : IComparer<string>
    {
        public static readonly NaturalOrder Instance = new();

        private static readonly Regex Parts = new(@"(\d+)", RegexOptions.CultureInvariant);

        public int Compare(string? x, string? y)
        {
            var a = Parts.Split(x ?? string.Empty).Where(p => p.Length > 0).ToArray();
            var b = Parts.Split(y ?? string.Empty).Where(p => p.Length > 0).ToArray();
            for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
            {
                var aNumber = char.IsAsciiDigit(a[i][0]);
                var bNumber = char.IsAsciiDigit(b[i][0]);
                int c;
                if (aNumber && bNumber)
                {
                    c = System.Numerics.BigInteger.Parse(a[i], System.Globalization.CultureInfo.InvariantCulture)
                        .CompareTo(System.Numerics.BigInteger.Parse(b[i], System.Globalization.CultureInfo.InvariantCulture));
                }
                else if (aNumber != bNumber)
                {
                    // as the renderer: a number (0, n) sorts before a text (1, s)
                    c = aNumber ? -1 : 1;
                }
                else
                {
                    c = string.Compare(a[i].ToLowerInvariant(), b[i].ToLowerInvariant(), StringComparison.Ordinal);
                }

                if (c != 0)
                {
                    return c;
                }
            }

            return a.Length.CompareTo(b.Length);
        }
    }
}
