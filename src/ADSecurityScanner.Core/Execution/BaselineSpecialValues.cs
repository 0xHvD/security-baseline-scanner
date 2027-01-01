using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Values that do not mean what their number or text says. A limit of 0 or -1 is "no limit" for some settings, so "at most 60 days" must not accept
/// "never expires"; a lockout "until an administrator unlocks the account" is written as -1 although it is the longest one; and a renamed built-in
/// account must not carry the default name of another Windows language. <c>BaselineEvaluator</c> of the ad-security-scanner and <see cref="BaselineValueComparer"/> both ask here first.
/// </summary>
internal static class BaselineSpecialValues
{
    /// <summary>Settings where 0 (or -1 in a security template) switches the limit off.</summary>
    private static readonly HashSet<string> ZeroIsUnlimited = new(StringComparer.OrdinalIgnoreCase)
    {
        "MaximumPasswordAge", "MaxIdleTime", "MaxDisconnectionTime", "MaxConnectionTime", "ScreenSaveTimeOut", "InactivityTimeoutSecs"
    };

    /// <summary>The names Windows gives the built-in administrator account, by language of the system.</summary>
    private static readonly HashSet<string> AdministratorNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Administrator", "Administrateur", "Administrador", "Administratör", "Järjestelmänvalvoja", "Rendszergazda", "Администратор"
    };

    /// <summary>The names Windows gives the built-in guest account, by language of the system.</summary>
    private static readonly HashSet<string> GuestNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Guest", "Gast", "Invité", "Invitado", "Convidado", "Gäst", "Gæst", "Gjest", "Vieras", "Vendég", "Gość", "Гость"
    };

    /// <summary>The answer for a special value, or <c>null</c> when the normal comparison decides.</summary>
    public static bool? Compare(BaselineSetting setting, PolicyValue value, long? number)
    {
        var op = setting.Operator.ToLowerInvariant();
        if (op == "le" && number <= 0 && ZeroIsUnlimited.Contains(setting.Name))
        {
            return false;
        }

        if ((op == "ge" || op.StartsWith("range:", StringComparison.Ordinal)) && number is (0 or -1) && setting.Name.Equals("LockoutDuration", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (op == "ne" && value.Text?.Trim() is { } name)
        {
            if (setting.Name.Equals("NewAdministratorName", StringComparison.OrdinalIgnoreCase) && AdministratorNames.Contains(name))
            {
                return false;
            }

            if (setting.Name.Equals("NewGuestName", StringComparison.OrdinalIgnoreCase) && GuestNames.Contains(name))
            {
                return false;
            }
        }

        return null;
    }
}
