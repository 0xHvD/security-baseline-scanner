namespace ADSecurityScanner.Baseline.Core.Policy;

/// <summary>How a setting is implemented on the computer: who is responsible for the value in force.</summary>
public enum ImplementationKind
{
    /// <summary>A Group Policy object of the domain sets the value.</summary>
    GroupPolicy,

    /// <summary>The local Group Policy or the local security policy sets the value.</summary>
    LocalPolicy,

    /// <summary>The computer is managed by a mobile device management (Intune and others) and the value is not set by any other policy.</summary>
    Mdm,

    /// <summary>The value exists, but no policy claims it (script, settings app, <c>netsh</c>, installer), or it differs from what the policy says.</summary>
    LocalSetting,

    /// <summary>Nothing is configured: the Windows default is in force.</summary>
    Default,

    /// <summary>The source could not be determined; the scanner does not guess.</summary>
    Unknown
}

/// <summary>Whether the source was found in a policy file (<see cref="Confirmed"/>) or follows from the absence of any other source (<see cref="Inferred"/>).</summary>
public enum ImplementationConfidence
{
    Confirmed,
    Inferred
}

/// <summary>A source that also defines the setting, but with another value than the one in force.</summary>
public sealed record OverriddenValue(LayerRef Layer, string Value);

/// <summary>
/// The result of the attribution of one setting. The assessment (compliant, deviates, ...) is independent of it: the implementation says how the
/// value came to be, not whether it is good. <c>Basis</c> says what the decision rests on (for example <c>policy-cache</c>, <c>local-gpo</c>,
/// <c>no-policy-claims</c>, <c>mdm-enrollment</c>, <c>not-set</c>), <c>Layer</c> is the source that sets the value in force (Group Policy and
/// local policy), <c>Overridden</c> are sources that define another value for the setting than the one in force.
/// </summary>
public sealed record Implementation(
    ImplementationKind Kind,
    ImplementationConfidence Confidence,
    string Basis,
    LayerRef? Layer = null,
    IReadOnlyList<OverriddenValue>? Overridden = null,
    string? Note = null)
{
    public static Implementation Unknown(string basis, string? note) => new(ImplementationKind.Unknown, ImplementationConfidence.Inferred, basis, Note: note);
}
