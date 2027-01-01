using System.Globalization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Converts the <c>[Registry Values]</c> section of a GptTmpl.inf security template (Security Options) into policy values.
/// Entries look like <c>MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5</c>: path, then
/// <c>type,data</c> with type 1 = string, 3 = binary, 4 = DWORD, 7 = multi string.
/// </summary>
internal static class SecurityTemplateValueParser
{
    public static IReadOnlyList<PolicyValue> Convert(IEnumerable<KeyValuePair<string, string>> registryValues)
    {
        var values = new List<PolicyValue>();
        foreach (var (path, raw) in registryValues)
        {
            var separator = path.LastIndexOf('\\');
            if (separator <= path.IndexOf('\\'))   // "MACHINE\Foo" has a hive but no key
            {
                continue;
            }

            var hivePart = path[..path.IndexOf('\\')];
            var hive = hivePart.Equals("USER", StringComparison.OrdinalIgnoreCase) ? PolicyHive.User : PolicyHive.Machine;
            var key = path[(path.IndexOf('\\') + 1)..separator];
            var name = path[(separator + 1)..];

            var comma = raw.IndexOf(',');
            if (comma <= 0 || !int.TryParse(raw[..comma], NumberStyles.Integer, CultureInfo.InvariantCulture, out var type))
            {
                continue;
            }

            var data = raw[(comma + 1)..].Trim();
            long? number = null;
            string? text = null;
            switch (type)
            {
                case 4:
                    if (long.TryParse(data, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
                    {
                        number = parsed;
                    }
                    else if (data.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                             && long.TryParse(data[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out parsed))
                    {
                        number = parsed;
                    }

                    break;
                case 7:
                    text = string.Join('|', data.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                default:
                    text = data.Trim('"');
                    break;
            }

            values.Add(new PolicyValue
            {
                Hive = hive,
                Key = PolicyValue.NormalizeKey(key),
                Name = name.ToLowerInvariant(),
                Number = number,
                Text = text
            });
        }

        return values;
    }
}
