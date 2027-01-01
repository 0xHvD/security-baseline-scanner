using System.Globalization;
using System.Text;

namespace ADSecurityScanner.Baseline.Core.Models;

/// <summary>Where a preference of Firefox is set, from the strongest place down.</summary>
public enum PrefKind
{
    /// <summary><c>lockPref()</c> in the autoconfig file (mozilla.cfg), or <c>pref(…, locked)</c> in a default preference file: nobody can change it.</summary>
    Locked,

    /// <summary><c>pref()</c> in the autoconfig file: set again at every start; the user can change it until the next start.</summary>
    Autoconfig,

    /// <summary><c>user_pref()</c> in prefs.js or user.js of a Firefox profile: set by the user (settings, about:config) or by a script.</summary>
    User,

    /// <summary>
    /// A default value: <c>pref()</c> in a file of <c>defaults\pref</c> in the installation folder, or <c>defaultPref()</c> in the autoconfig file. A user
    /// value of a profile wins over it.
    /// </summary>
    Default
}

/// <summary>The value of a preference as Firefox keeps it: a boolean (<c>true</c>, <c>false</c>), an integer or a text.</summary>
public sealed record PrefValue(string Text, string Type)
{
    public const string Bool = "bool";
    public const string Int = "int";
    public const string String = "string";

    public static PrefValue Of(bool value) => new(value ? "true" : "false", Bool);

    public static PrefValue Of(long value) => new(value.ToString(CultureInfo.InvariantCulture), Int);

    public static PrefValue Of(string value) => new(value, String);

    /// <summary>The number of an integer preference; <c>null</c> for a boolean or a text.</summary>
    public long? Number => Type == Int && long.TryParse(Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary>The value as the report shows it: a text in quotes, a boolean or a number as it is.</summary>
    public string Display => Type == String ? $"\"{Text}\"" : Text;
}

/// <summary>One preference set in a file: its name (as Firefox spells it, case matters), its value, how it is set and the file (as the report shows it).</summary>
public sealed record PrefEntry(string Name, PrefValue Value, PrefKind Kind, string File);

/// <summary>
/// A profile of Firefox: the user it belongs to (SID), the folder name of the profile, the file the user values come from (prefs.js, user.js) and the
/// user values. <see cref="Error"/>: the files of the profile could not be read.
/// </summary>
public sealed record FirefoxProfile(string User, string Name, string File, IReadOnlyList<PrefEntry> Prefs, string? Error = null)
{
    /// <summary>The profile as the report names it, for example <c>S-1-5-21-…-1001\abcd1234.default-esr</c>.</summary>
    public string Label => $@"{User}\{Name}";
}

/// <summary>
/// The preferences of an installation of Firefox (about:config), read without changing anything: the default preference files in
/// <c>defaults\pref</c> of the installation folder, the autoconfig file they name (<c>general.config.filename</c>, mozilla.cfg) and the prefs.js and user.js
/// of every Firefox profile found. <see cref="Resolve"/> gives the value in force the way Firefox works it out.
/// </summary>
public sealed record FirefoxPreferences(
    string InstallDirectory,
    IReadOnlyList<PrefEntry> Installation,
    IReadOnlyList<FirefoxProfile> Profiles,
    string? AutoconfigFile,
    IReadOnlyList<string> Warnings)
{
    /// <summary>
    /// The entry in force for <paramref name="name"/> in <paramref name="profile"/> (or for a new profile when it is <c>null</c>): a locked value, else the
    /// value the autoconfig file sets at every start, else the user value of the profile, else a default value; <c>null</c> when none sets it (then the
    /// built-in default of Firefox applies, which the scanner does not know). Within one kind the last entry wins, as in Firefox. Names are compared
    /// case-sensitively like Firefox does: <c>Network.dns.disablePrefetch</c> is another preference than <c>network.dns.disablePrefetch</c>.
    /// </summary>
    public PrefEntry? Resolve(string name, FirefoxProfile? profile)
    {
        PrefEntry? Last(IEnumerable<PrefEntry> entries, PrefKind kind) => entries.LastOrDefault(e => e.Kind == kind && e.Name.Equals(name, StringComparison.Ordinal));

        return Last(Installation, PrefKind.Locked)
            ?? Last(Installation, PrefKind.Autoconfig)
            ?? (profile is null ? null : Last(profile.Prefs, PrefKind.User))
            ?? Last(Installation, PrefKind.Default);
    }

    /// <summary>Whether the value in force does not depend on the profile (it is locked or set at every start).</summary>
    public bool IsEnforced(string name) => Resolve(name, null) is { Kind: PrefKind.Locked or PrefKind.Autoconfig };
}

/// <summary>
/// Reads the preference calls of a preference file of Firefox (<c>pref</c>, <c>user_pref</c>, <c>sticky_pref</c>, and in the autoconfig file
/// <c>lockPref</c>, <c>defaultPref</c>). Only calls with a literal name and value are understood; the autoconfig file is JavaScript, so a call with a
/// computed value (<c>lockPref("x", getenv("USER"))</c>) or inside a condition is counted in <see cref="Result.NotUnderstood"/> instead of guessed.
/// Comments (<c>//</c>, <c>/* */</c>, <c>#</c> at the start of a line) are skipped outside of texts.
/// </summary>
public static class FirefoxPrefsParser
{
    /// <summary>A call that was read: the function, the name and the value; <paramref name="Locked"/> is the attribute <c>locked</c> of <c>pref()</c>.</summary>
    public sealed record Call(string Function, string Name, PrefValue Value, bool Locked);

    /// <summary>The calls read and the number of preference calls that could not be read (computed values).</summary>
    public sealed record Result(IReadOnlyList<Call> Calls, int NotUnderstood);

    private static readonly string[] Functions = { "lockPref", "defaultPref", "user_pref", "sticky_pref", "pref", "clearPref", "unlockPref" };

    public static Result Parse(string text)
    {
        var code = StripComments(text);
        var calls = new List<Call>();
        var notUnderstood = 0;
        var i = 0;
        while (i < code.Length)
        {
            var function = FunctionAt(code, i);
            if (function is null)
            {
                i = code[i] is '"' or '\'' ? SkipString(code, i) : i + 1;
                continue;
            }

            var position = i + function.Length;
            // clearPref and unlockPref undo a value; the scanner does not follow them, so they count as not understood
            if (TryReadCall(code, ref position, function, out var call) && call is not null && function is not ("clearPref" or "unlockPref"))
            {
                calls.Add(call);
            }
            else
            {
                notUnderstood++;
            }

            i = Math.Max(position, i + function.Length);
        }

        return new Result(calls, notUnderstood);
    }

    /// <summary>
    /// The text of an autoconfig file: Firefox shifts every byte by <c>general.config.obscure_value</c> (13 when the default files do not set it) before it
    /// reads the file; 0 means plain text.
    /// </summary>
    public static string DecodeAutoconfig(byte[] bytes, long obscureValue)
    {
        if (obscureValue == 0)
        {
            return Encoding.UTF8.GetString(bytes);
        }

        var shifted = new byte[bytes.Length];
        for (var n = 0; n < bytes.Length; n++)
        {
            shifted[n] = unchecked((byte)(bytes[n] - obscureValue));
        }

        return Encoding.UTF8.GetString(shifted);
    }

    private static string? FunctionAt(string code, int i)
    {
        if (i > 0 && (char.IsLetterOrDigit(code[i - 1]) || code[i - 1] is '_' or '.' or '$'))
        {
            return null;
        }

        foreach (var function in Functions)
        {
            if (string.CompareOrdinal(code, i, function, 0, function.Length) != 0)
            {
                continue;
            }

            var after = i + function.Length;
            var next = after;
            while (next < code.Length && char.IsWhiteSpace(code[next]))
            {
                next++;
            }

            if (next < code.Length && code[next] == '(' && (after >= code.Length || !(char.IsLetterOrDigit(code[after]) || code[after] == '_')))
            {
                return function;
            }
        }

        return null;
    }

    /// <summary>Reads "(name, value[, locked|sticky])"; a call to clearPref or unlockPref is read but yields no value.</summary>
    private static bool TryReadCall(string code, ref int i, string function, out Call? call)
    {
        call = null;
        Skip(code, ref i);
        if (i >= code.Length || code[i] != '(')
        {
            return false;
        }

        i++;
        Skip(code, ref i);
        if (!TryReadString(code, ref i, out var name))
        {
            return false;
        }

        Skip(code, ref i);
        if (function is "clearPref" or "unlockPref")
        {
            if (i < code.Length && code[i] == ')')
            {
                i++;
                call = new Call(function, name, PrefValue.Of(string.Empty), false);
                return true;
            }

            return false;
        }

        if (i >= code.Length || code[i] != ',')
        {
            return false;
        }

        i++;
        Skip(code, ref i);
        if (!TryReadValue(code, ref i, out var value))
        {
            return false;
        }

        Skip(code, ref i);
        var locked = false;
        if (i < code.Length && code[i] == ',')
        {
            i++;
            Skip(code, ref i);
            var start = i;
            while (i < code.Length && char.IsLetter(code[i]))
            {
                i++;
            }

            var attribute = code[start..i];
            if (attribute is not ("locked" or "sticky"))
            {
                return false;
            }

            locked = attribute == "locked";
            Skip(code, ref i);
        }

        if (i >= code.Length || code[i] != ')')
        {
            return false;
        }

        i++;
        call = new Call(function, name, value!, locked);
        return true;
    }

    private static bool TryReadValue(string code, ref int i, out PrefValue? value)
    {
        value = null;
        if (i >= code.Length)
        {
            return false;
        }

        if (code[i] is '"' or '\'')
        {
            if (!TryReadString(code, ref i, out var text))
            {
                return false;
            }

            value = PrefValue.Of(text);
            return true;
        }

        var start = i;
        if (code[i] is '-' or '+')
        {
            i++;
        }

        while (i < code.Length && (char.IsLetterOrDigit(code[i]) || code[i] == '_'))
        {
            i++;
        }

        var word = code[start..i];
        if (word == "true" || word == "false")
        {
            value = PrefValue.Of(word == "true");
            return true;
        }

        if (long.TryParse(word, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number))
        {
            value = PrefValue.Of(number);
            return true;
        }

        i = start;
        return false;
    }

    private static bool TryReadString(string code, ref int i, out string text)
    {
        text = string.Empty;
        if (i >= code.Length || code[i] is not ('"' or '\''))
        {
            return false;
        }

        var quote = code[i];
        var builder = new StringBuilder();
        for (var n = i + 1; n < code.Length; n++)
        {
            var c = code[n];
            if (c == '\\' && n + 1 < code.Length)
            {
                n++;
                builder.Append(code[n] switch { 'n' => '\n', 't' => '\t', 'r' => '\r', var other => other });
                continue;
            }

            if (c == quote)
            {
                text = builder.ToString();
                i = n + 1;
                return true;
            }

            if (c == '\n')
            {
                return false;
            }

            builder.Append(c);
        }

        return false;
    }

    private static int SkipString(string code, int i)
    {
        var quote = code[i];
        for (var n = i + 1; n < code.Length; n++)
        {
            if (code[n] == '\\')
            {
                n++;
                continue;
            }

            if (code[n] == quote || code[n] == '\n')
            {
                return n + 1;
            }
        }

        return code.Length;
    }

    private static void Skip(string code, ref int i)
    {
        while (i < code.Length && char.IsWhiteSpace(code[i]))
        {
            i++;
        }
    }

    /// <summary>The text without comments; texts in quotes are kept as they are (a URL holds "//").</summary>
    private static string StripComments(string text)
    {
        var builder = new StringBuilder(text.Length);
        var lineStart = true;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c is '"' or '\'')
            {
                var end = SkipString(text, i);
                builder.Append(text, i, end - i);
                i = end - 1;
                lineStart = false;
                continue;
            }

            if (c == '/' && i + 1 < text.Length && text[i + 1] == '/')
            {
                while (i < text.Length && text[i] != '\n')
                {
                    i++;
                }

                builder.Append('\n');
                lineStart = true;
                continue;
            }

            if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
            {
                var end = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? text.Length : end + 1;
                builder.Append(' ');
                continue;
            }

            if (c == '#' && lineStart)
            {
                while (i < text.Length && text[i] != '\n')
                {
                    i++;
                }

                builder.Append('\n');
                continue;
            }

            builder.Append(c);
            if (c == '\n')
            {
                lineStart = true;
            }
            else if (!char.IsWhiteSpace(c))
            {
                lineStart = false;
            }
        }

        return builder.ToString();
    }
}
