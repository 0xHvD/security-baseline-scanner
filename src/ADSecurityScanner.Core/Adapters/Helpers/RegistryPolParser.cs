using System.Text;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the binary registry policy files (Registry.pol) of Group Policy Objects, format [MS-GPREG] 2.2:
/// the signature "PReg", a version, then entries of the form <c>[key;valueName;type;size;data]</c> in UTF-16LE.
/// </summary>
internal static class RegistryPolParser
{
    private const uint Signature = 0x67655250; // "PReg"
    private const int HeaderLength = 8;

    private const int RegSz = 1;
    private const int RegExpandSz = 2;
    private const int RegDword = 4;
    private const int RegMultiSz = 7;
    private const int RegQword = 11;

    /// <summary>
    /// Parses the file content. Malformed trailing data is ignored; <c>null</c> is returned when the signature is wrong.
    /// </summary>
    public static IReadOnlyList<PolicyValue>? Parse(byte[] data, PolicyHive hive)
    {
        if (data.Length < HeaderLength || BitConverter.ToUInt32(data, 0) != Signature)
        {
            return null;
        }

        var values = new List<PolicyValue>();
        var position = HeaderLength;
        try
        {
            while (position + 2 <= data.Length)
            {
                ExpectChar(data, ref position, '[');
                var key = ReadString(data, ref position);
                ExpectChar(data, ref position, ';');
                var name = ReadString(data, ref position);
                ExpectChar(data, ref position, ';');
                var type = (int)ReadUInt32(data, ref position);
                ExpectChar(data, ref position, ';');
                var size = (int)ReadUInt32(data, ref position);
                ExpectChar(data, ref position, ';');
                if (size < 0 || size > data.Length - position)
                {
                    break;
                }

                var payload = data.AsSpan(position, size);
                position += size;
                ExpectChar(data, ref position, ']');

                // "**del.<name>" removes the value of a GPO of lower precedence; the other control entries ("**DeleteValues",
                // "**DelVals", "**SecureKey") are not settings
                if (name.StartsWith("**del.", StringComparison.OrdinalIgnoreCase))
                {
                    values.Add(new PolicyValue { Hive = hive, Key = PolicyValue.NormalizeKey(key), Name = name["**del.".Length..].ToLowerInvariant(), Deleted = true });
                    continue;
                }

                if (name.StartsWith("**", StringComparison.Ordinal))
                {
                    continue;
                }

                values.Add(CreateValue(hive, key, name, type, payload));
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or OverflowException)
        {
            // keep what was read so far
        }

        return values;
    }

    private static PolicyValue CreateValue(PolicyHive hive, string key, string name, int type, ReadOnlySpan<byte> payload)
    {
        long? number = null;
        string? text = null;
        switch (type)
        {
            case RegDword when payload.Length >= 4:
                number = BitConverter.ToUInt32(payload);
                break;
            case RegQword when payload.Length >= 8:
                number = (long)BitConverter.ToUInt64(payload);
                break;
            case RegSz:
            case RegExpandSz:
                text = Encoding.Unicode.GetString(payload).TrimEnd('\0');
                break;
            case RegMultiSz:
                text = string.Join('|', Encoding.Unicode.GetString(payload).Split('\0', StringSplitOptions.RemoveEmptyEntries));
                break;
        }

        return new PolicyValue
        {
            Hive = hive,
            Key = PolicyValue.NormalizeKey(key),
            Name = name.ToLowerInvariant(),
            Number = number,
            Text = text
        };
    }

    private static void ExpectChar(byte[] data, ref int position, char expected)
    {
        if (position + 2 > data.Length || BitConverter.ToChar(data, position) != expected)
        {
            throw new InvalidDataException($"Expected '{expected}' at offset {position}.");
        }

        position += 2;
    }

    private static string ReadString(byte[] data, ref int position)
    {
        var start = position;
        while (position + 2 <= data.Length && BitConverter.ToUInt16(data, position) != 0)
        {
            position += 2;
        }

        if (position + 2 > data.Length)
        {
            throw new InvalidDataException("Unterminated string.");
        }

        var text = Encoding.Unicode.GetString(data, start, position - start);
        position += 2; // terminator
        return text;
    }

    private static uint ReadUInt32(byte[] data, ref int position)
    {
        if (position + 4 > data.Length)
        {
            throw new InvalidDataException("Truncated number.");
        }

        var value = BitConverter.ToUInt32(data, position);
        position += 4;
        return value;
    }
}
