namespace ADSecurityScanner.Core.Models;

/// <summary>How a value of a setting should be rated.</summary>
public enum BaselineValueRating
{
    /// <summary>The value the baseline asks for.</summary>
    Recommended,

    /// <summary>Acceptable, but weaker than the recommendation or only right in a special situation.</summary>
    Acceptable,

    /// <summary>Weak: the setting still allows an attack or leaves a protection off.</summary>
    Weak,

    /// <summary>Insecure: avoid.</summary>
    Insecure,

    /// <summary>Neutral information such as "not configured: Windows default applies".</summary>
    Info
}

/// <summary>One possible value of a setting and what it does.</summary>
public sealed record BaselineDocValue
{
    /// <summary>The value as stored (<c>0</c>, <c>5</c>, <c>Enabled</c>).</summary>
    public string Value { get; init; } = string.Empty;

    /// <summary>The label of the value in the Group Policy editor.</summary>
    public string Label { get; init; } = string.Empty;

    /// <summary>What the value does on the system.</summary>
    public string Effect { get; init; } = string.Empty;

    public BaselineValueRating Rating { get; init; } = BaselineValueRating.Info;
}

public sealed record BaselineDocReference(string Title, string Url);

/// <summary>
/// Explanation of one policy setting: why it matters for security, what it does and what each possible value means. Shared by every
/// benchmark entry that sets the same registry value, user right, audit subcategory or account policy item.
/// </summary>
public sealed record BaselineDoc
{
    /// <summary>Plain name of the setting, for example "LAN Manager authentication level".</summary>
    public string Title { get; init; } = string.Empty;

    /// <summary>One or two sentences: what the setting controls.</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>Why the setting is security relevant: the attack or weakness it prevents.</summary>
    public string Why { get; init; } = string.Empty;

    /// <summary>Every possible value with its effect.</summary>
    public IReadOnlyList<BaselineDocValue> Values { get; init; } = Array.Empty<BaselineDocValue>();

    /// <summary>What can break when the recommended value is applied.</summary>
    public string Impact { get; init; } = string.Empty;

    public IReadOnlyList<BaselineDocReference> References { get; init; } = Array.Empty<BaselineDocReference>();
}
