using System.Globalization;
using ADSecurityScanner.Baseline.Core.Models;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// Reads the preference files of an installation of Firefox, read only, the way Firefox reads them at the start:
/// <list type="number">
/// <item>every <c>*.js</c> file of <c>defaults\pref</c> in the installation folder, in the order of their names: <c>pref()</c> sets a default value,
/// <c>pref(…, locked)</c> locks it;</item>
/// <item>the autoconfig file that <c>general.config.filename</c> names (usually mozilla.cfg in the installation folder), decoded by
/// <c>general.config.obscure_value</c> (13 when not set): <c>lockPref()</c> locks a value, <c>pref()</c> sets it at every start, <c>defaultPref()</c>
/// sets a default value;</item>
/// <item>prefs.js and then user.js of every Firefox profile listed in profiles.ini of the given Firefox data folders: <c>user_pref()</c>.</item>
/// </list>
/// An autoconfig file that is loaded from a server (<c>autoadmin.global_config_url</c>) and the preferences of the policy <c>Preferences</c>
/// (policies.json or Group Policy) are not read; a warning says so when the files point to them.
/// </summary>
public static class FirefoxPreferenceReader
{
    /// <summary>A Firefox data folder of a user: the SID and the folder that holds profiles.ini (<c>%APPDATA%\Mozilla\Firefox</c>).</summary>
    public sealed record UserFolder(string Sid, string FirefoxDirectory);

    /// <summary>How the report shows the Firefox data folder of a user.</summary>
    public const string AppDataLabel = @"%APPDATA%\Mozilla\Firefox";

    public static FirefoxPreferences Read(string installDirectory, IEnumerable<UserFolder> users)
    {
        var warnings = new List<string>();
        var installation = new List<PrefEntry>();
        var defaults = Path.Combine(installDirectory, "defaults", "pref");
        if (Directory.Exists(defaults))
        {
            foreach (var file in Directory.GetFiles(defaults, "*.js").OrderBy(f => Path.GetFileName(f), StringComparer.OrdinalIgnoreCase))
            {
                var label = $@"{installDirectory.TrimEnd('\\', '/')}\defaults\pref\{Path.GetFileName(file)}";
                var parsed = FirefoxPrefsParser.Parse(File.ReadAllText(file));
                installation.AddRange(parsed.Calls.Select(c => new PrefEntry(c.Name, c.Value, c.Locked ? PrefKind.Locked : PrefKind.Default, label)));
                Note(warnings, parsed.NotUnderstood, label);
            }
        }

        string? autoconfig = null;
        var fileName = installation.LastOrDefault(e => e.Name == "general.config.filename" && e.Value.Type == PrefValue.String)?.Value.Text;
        if (!string.IsNullOrWhiteSpace(fileName))
        {
            autoconfig = fileName;
            var path = Path.Combine(installDirectory, fileName);
            var label = $@"{installDirectory.TrimEnd('\\', '/')}\{fileName}";
            if (File.Exists(path))
            {
                var obscure = installation.LastOrDefault(e => e.Name == "general.config.obscure_value")?.Value.Number ?? 13;
                var parsed = FirefoxPrefsParser.Parse(FirefoxPrefsParser.DecodeAutoconfig(File.ReadAllBytes(path), obscure));
                installation.AddRange(parsed.Calls.Select(c => new PrefEntry(c.Name, c.Value, AutoconfigKind(c), label)));
                Note(warnings, parsed.NotUnderstood, label);
            }
            else
            {
                warnings.Add($"The default preferences name the autoconfig file '{fileName}', but it does not exist in the installation folder of Firefox.");
            }
        }

        if (installation.Any(e => e.Name == "autoadmin.global_config_url"))
        {
            warnings.Add("Firefox loads a further autoconfig file from a server (autoadmin.global_config_url); the scanner does not read it, so values it sets are missing.");
        }

        var profiles = new List<FirefoxProfile>();
        foreach (var user in users)
        {
            profiles.AddRange(ReadProfiles(user));
        }

        return new FirefoxPreferences(installDirectory, installation, profiles, autoconfig, warnings);
    }

    /// <summary>The profiles of one user: profiles.ini lists them (<c>[Profile0] Path=Profiles/x.default-esr IsRelative=1</c>).</summary>
    public static IReadOnlyList<FirefoxProfile> ReadProfiles(UserFolder user)
    {
        var ini = Path.Combine(user.FirefoxDirectory, "profiles.ini");
        if (!File.Exists(ini))
        {
            return Array.Empty<FirefoxProfile>();
        }

        var profiles = new List<FirefoxProfile>();
        foreach (var (path, relative) in ProfilePaths(File.ReadAllText(ini)))
        {
            var folder = relative ? Path.Combine(user.FirefoxDirectory, path.Replace('/', Path.DirectorySeparatorChar)) : path;
            var label = relative ? $@"{AppDataLabel}\{path.Replace('/', '\\')}" : path;
            var name = Path.GetFileName(folder.TrimEnd('\\', '/'));
            try
            {
                var prefs = new List<PrefEntry>();
                foreach (var file in new[] { "prefs.js", "user.js" })
                {
                    var full = Path.Combine(folder, file);
                    if (File.Exists(full))
                    {
                        prefs.AddRange(FirefoxPrefsParser.Parse(File.ReadAllText(full)).Calls
                            .Select(c => new PrefEntry(c.Name, c.Value, PrefKind.User, $@"{label}\{file}")));
                    }
                }

                profiles.Add(new FirefoxProfile(user.Sid, name, $@"{label}\prefs.js", prefs));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                profiles.Add(new FirefoxProfile(user.Sid, name, $@"{label}\prefs.js", Array.Empty<PrefEntry>(), ex.Message));
            }
        }

        return profiles;
    }

    /// <summary>The profile folders of profiles.ini: <c>Path</c> and <c>IsRelative</c> of every <c>[Profile…]</c> section.</summary>
    public static IReadOnlyList<(string Path, bool Relative)> ProfilePaths(string ini)
    {
        var found = new List<(string, bool)>();
        string? section = null, path = null;
        var relative = true;

        void Flush()
        {
            if (section is not null && section.StartsWith("Profile", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(path))
            {
                found.Add((path.Trim(), relative));
            }
        }

        foreach (var raw in ini.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                Flush();
                section = line[1..^1];
                path = null;
                relative = true;
                continue;
            }

            var equals = line.IndexOf('=');
            if (equals <= 0)
            {
                continue;
            }

            var key = line[..equals].Trim();
            var value = line[(equals + 1)..].Trim();
            if (key.Equals("Path", StringComparison.OrdinalIgnoreCase))
            {
                path = value;
            }
            else if (key.Equals("IsRelative", StringComparison.OrdinalIgnoreCase))
            {
                relative = value != "0";
            }
        }

        Flush();
        return found;
    }

    private static PrefKind AutoconfigKind(FirefoxPrefsParser.Call call) => call.Function switch
    {
        "lockPref" => PrefKind.Locked,
        "defaultPref" => PrefKind.Default,
        _ => call.Locked ? PrefKind.Locked : PrefKind.Autoconfig
    };

    private static void Note(List<string> warnings, int notUnderstood, string file)
    {
        if (notUnderstood > 0)
        {
            warnings.Add(string.Format(CultureInfo.InvariantCulture,
                "Preference calls in {1} that were not read: {0}. Their values are computed, or they undo a value (clearPref, unlockPref).", notUnderstood, file));
        }
    }
}
