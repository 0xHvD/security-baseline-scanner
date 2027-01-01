namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>The values of the advanced audit policy.</summary>
public static class AuditPolicy
{
    private const int Success = 1;
    private const int Failure = 2;

    public static string Describe(int setting) => setting switch
    {
        Success => "success",
        Failure => "failure",
        Success | Failure => "success and failure",
        _ => "no auditing"
    };
}
