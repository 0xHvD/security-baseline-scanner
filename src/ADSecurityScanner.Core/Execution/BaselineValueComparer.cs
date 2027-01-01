using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Compares one value with the expectation of a baseline setting and describes the expectation as text. It has no dependency on Group
/// Policy or the directory, so a tool that reads the value from another source (the local baseline scanner) can use it. The logic matches
/// <c>BaselineEvaluator</c> of the ad-security-scanner: change the rules in both projects.
/// </summary>
public static class BaselineValueComparer
{
    /// <summary>
    /// Whether <paramref name="value"/> meets the expectation of <paramref name="setting"/>. The <c>accountsExactly</c> and
    /// <c>auditFlags</c> operators compare accounts and audit flags and are not handled here.
    /// </summary>
    public static bool Compare(BaselineSetting setting, PolicyValue value)
    {
        var number = value.Number ?? (long.TryParse(value.Text, out var parsed) ? parsed : null);
        if (BaselineSpecialValues.Compare(setting, value, number) is { } special)
        {
            return special;
        }

        switch (setting.Operator.ToLowerInvariant())
        {
            case "containsall":
                var present = (value.Text ?? string.Empty).Split(new[] { ',', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return setting.ExpectedList.All(e => present.Contains(e, StringComparer.OrdinalIgnoreCase));
            case "oneof":
                return number is { } chosen && setting.ExpectedList.Any(e => long.TryParse(e, out var allowed) && allowed == chosen);
            case "matches":
                return Regex.IsMatch(value.Text ?? number?.ToString() ?? string.Empty, setting.ExpectedText ?? string.Empty, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
            case "sameset":
                var actualSet = (value.Text ?? string.Empty).Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
                return actualSet.SetEquals(setting.ExpectedList);
            case "ne":
                return setting.ExpectedNumber is { } notExpected ? number != notExpected : !MatchesText(setting, value, number);
            case "ge":
                return number is { } ge && setting.ExpectedNumber is { } min && ge >= min;
            case "le":
                return number is { } le && setting.ExpectedNumber is { } max && le <= max;
            case var op when op.StartsWith("range:", StringComparison.Ordinal):
                var bounds = op["range:".Length..].Split('-');
                return number is { } n && n >= long.Parse(bounds[0]) && n <= long.Parse(bounds[1]);
            default:
                return setting.ExpectedNumber is { } equal
                    ? number == equal
                    : MatchesText(setting, value, number);
        }
    }

    /// <summary>The expectation as text for a report ("at least 14", "1 or 2", "no accounts", "Success and Failure").</summary>
    public static string DescribeExpected(BaselineSetting setting)
    {
        switch (setting.Operator.ToLowerInvariant())
        {
            case "ge": return $"at least {setting.ExpectedNumber}";
            case "le": return $"at most {setting.ExpectedNumber}";
            case "ne": return $"not {(setting.ExpectedNumber?.ToString() ?? setting.ExpectedText)}";
            case "containsall": return string.Join(", ", setting.ExpectedList);
            case "sameset": return "exactly " + string.Join(", ", setting.ExpectedList);
            case "oneof": return string.Join(" or ", setting.ExpectedList);
            case "matches": return setting.ExpectedText == ".+" ? "any non-empty value" : $"matches {setting.ExpectedText}";
            case "notconfigured": return "not configured (no policy sets the value)";
            case "accountsexactly": return setting.ExpectedList.Count == 0 ? "no accounts" : string.Join(", ", setting.ExpectedList.Select(a => PrivilegedSids.TryDescribe(a, out var n) ? n : a));
            case "accountsinclude": return "at least " + string.Join(", ", setting.ExpectedList.Select(a => PrivilegedSids.TryDescribe(a, out var n) ? n : a));
            case "auditflags": return AuditPolicy.Describe((int)(setting.ExpectedNumber ?? 0));
            case var op when op.StartsWith("range:", StringComparison.Ordinal): return op["range:".Length..].Replace("-", " to ", StringComparison.Ordinal);
            default: return setting.ExpectedNumber?.ToString() ?? setting.ExpectedText ?? string.Empty;
        }
    }

    /// <summary>The audit flags (1 success, 2 failure) as text, for example "Success and Failure" or "No Auditing".</summary>
    public static string DescribeAuditFlags(int flags) => AuditPolicy.Describe(flags);

    /// <summary>The name of a well-known SID (for example "Administrators" for S-1-5-32-544), or <c>null</c> when it is none.</summary>
    public static string? DescribeSid(string sid) => PrivilegedSids.TryDescribe(sid, out var name) ? name : null;

    // a text expectation such as "1" is met by the number 1 as well: the baseline does not know whether the policy writes REG_SZ or REG_DWORD
    private static bool MatchesText(BaselineSetting setting, PolicyValue value, long? number)
    {
        var expectedText = setting.ExpectedText?.Trim();
        if (string.Equals(value.Text?.Trim(), expectedText, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return number is { } actual && long.TryParse(expectedText, out var expectedNumber) && actual == expectedNumber;
    }
}
