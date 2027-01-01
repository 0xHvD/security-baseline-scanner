// Shared by the legacy collector (net40) and the tests of Baseline.Core (net10): no Windows API, no System.Text.Json, no tuples, no records.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Baseline.Legacy.Shared
{
    /// <summary>One registry value to read: the hive (M = HKEY_LOCAL_MACHINE, U = the loaded user profiles), the key without hive and the value name.</summary>
    public sealed class CollectEntry
    {
        public CollectEntry(bool user, string key, string name)
        {
            User = user;
            Key = key;
            Name = name;
        }

        public bool User { get; private set; }

        public string Key { get; private set; }

        public string Name { get; private set; }
    }

    /// <summary>The list of registry values (collect-list.txt, written by tools/build_legacy_collect_list.py): tab separated, # starts a comment.</summary>
    public static class CollectList
    {
        public static List<CollectEntry> Parse(string text)
        {
            var entries = new List<CollectEntry>();
            foreach (var raw in text.Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.Trim().Length == 0 || line.StartsWith("#", StringComparison.Ordinal))
                {
                    continue;
                }

                var parts = line.Split('\t');
                if (parts.Length != 3 || (parts[0] != "M" && parts[0] != "U"))
                {
                    throw new InvalidDataException("Invalid line in the collect list: " + line);
                }

                entries.Add(new CollectEntry(parts[0] == "U", parts[1], parts[2]));
            }

            return entries;
        }
    }

    /// <summary>A value that was read: its type and data, or why it could not be read. A value that does not exist is not written at all.</summary>
    public sealed class ReadValue
    {
        private ReadValue()
        {
        }

        /// <summary>REG_DWORD, REG_QWORD, REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ or REG_BINARY; <c>null</c> for an error.</summary>
        public string Kind { get; private set; }

        public long Number { get; private set; }

        public string Text { get; private set; }

        public string[] List { get; private set; }

        public string Error { get; private set; }

        public static ReadValue Dword(long value) => new ReadValue { Kind = "REG_DWORD", Number = value };

        public static ReadValue Qword(long value) => new ReadValue { Kind = "REG_QWORD", Number = value };

        public static ReadValue String(string kind, string value) => new ReadValue { Kind = kind, Text = value ?? string.Empty };

        public static ReadValue Multi(string[] values) => new ReadValue { Kind = "REG_MULTI_SZ", List = values ?? new string[0] };

        public static ReadValue Failed(string error) => new ReadValue { Error = error ?? "unknown error" };

        /// <summary>The value in the layout of the seed: a number is a DWORD, a text a REG_SZ, a list a REG_MULTI_SZ, an object any other type or an error.</summary>
        public void Write(JsonWriter json)
        {
            if (Error != null)
            {
                json.BeginObject().Property("error").Value(Error).EndObject();
            }
            else if (Kind == "REG_DWORD")
            {
                json.Value(Number);
            }
            else if (Kind == "REG_SZ")
            {
                json.Value(Text);
            }
            else if (Kind == "REG_MULTI_SZ")
            {
                json.BeginArray();
                foreach (var item in List)
                {
                    json.Value(item);
                }

                json.EndArray();
            }
            else
            {
                json.BeginObject().Property("kind").Value(Kind).Property("value");
                if (Kind == "REG_QWORD")
                {
                    json.Value(Number);
                }
                else
                {
                    json.Value(Text);
                }

                json.EndObject();
            }
        }
    }

    /// <summary>
    /// Everything the legacy collector read, written as the export file: the layout of the simulation seed (SimulatedMachineProbe) plus
    /// <c>source</c>, <c>collectorVersion</c>, <c>collectedAt</c>, the text of <c>secedit /export</c> (<c>secedit</c>) and the names of the local
    /// accounts (<c>accounts</c>). The scanner reads it with <c>--from-export</c> (ExportedMachineProbe).
    /// </summary>
    public sealed class ExportDocument
    {
        public const string Source = "legacy-collector";

        private static readonly Regex DomainSid = new Regex(@"S-1-5-21-\d+-\d+-\d+-\d+", RegexOptions.IgnoreCase);

        public ExportDocument()
        {
            Registry = new SortedDictionary<string, ReadValue>(StringComparer.OrdinalIgnoreCase);
            UserRegistry = new SortedDictionary<string, SortedDictionary<string, ReadValue>>(StringComparer.OrdinalIgnoreCase);
            Services = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            Accounts = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        public string CollectorVersion { get; set; }

        public DateTime CollectedAtUtc { get; set; }

        public bool Elevated { get; set; }

        public int Build { get; set; }

        public int? Ubr { get; set; }

        public string Edition { get; set; }

        /// <summary>Only when the edition could not be read (Windows XP has no EditionID): the product name.</summary>
        public string Caption { get; set; }

        public string ProductType { get; set; }

        public string Hostname { get; set; }

        public string Domain { get; set; }

        public bool DomainJoined { get; set; }

        public string Architecture { get; set; }

        /// <summary>"key|value name" to the value of HKEY_LOCAL_MACHINE.</summary>
        public SortedDictionary<string, ReadValue> Registry { get; private set; }

        /// <summary>SID of a loaded profile to "key|value name" to the value.</summary>
        public SortedDictionary<string, SortedDictionary<string, ReadValue>> UserRegistry { get; private set; }

        /// <summary>The names of the installed services (lower case).</summary>
        public SortedSet<string> Services { get; private set; }

        /// <summary>The text of <c>secedit /export</c>; <c>null</c> when it failed (<see cref="SecurityPolicyError"/>).</summary>
        public string SecEdit { get; set; }

        public string SecurityPolicyError { get; set; }

        /// <summary>Set when only the local security policy could be read (<c>/mergedpolicy</c> failed).</summary>
        public string SecurityPolicyWarning { get; set; }

        /// <summary>The Advanced Audit Policy (subcategory GUID to flags); <c>null</c> on Windows XP, which has only the categories of secedit.</summary>
        public SortedDictionary<string, int> Audit { get; set; }

        public string AuditPolicyError { get; set; }

        /// <summary>The SIDs of local accounts to their names (see <see cref="LocalAccountCandidates"/>).</summary>
        public SortedDictionary<string, string> Accounts { get; private set; }

        public static string KeyOf(string key, string name) => key + "|" + name;

        /// <summary>The SIDs of accounts of a computer or a domain in the text of secedit (<c>*S-1-5-21-…-1001</c>): the collector looks up which are local.</summary>
        public static List<string> LocalAccountCandidates(string secedit)
        {
            var sids = new List<string>();
            if (secedit == null)
            {
                return sids;
            }

            foreach (Match match in DomainSid.Matches(secedit))
            {
                if (!sids.Contains(match.Value, StringComparer.OrdinalIgnoreCase))
                {
                    sids.Add(match.Value);
                }
            }

            return sids;
        }

        /// <summary>The revision of a build from BuildLabEx (<c>7601.24544.amd64fre…</c> -> 24544); Windows before 10 has no UBR value.</summary>
        public static int? RevisionOf(string buildLabEx)
        {
            if (string.IsNullOrEmpty(buildLabEx))
            {
                return null;
            }

            var parts = buildLabEx.Split('.');
            int revision;
            return parts.Length > 1 && int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out revision) ? revision : (int?)null;
        }

        public string ToJson()
        {
            var json = new JsonWriter();
            json.BeginObject();
            json.Property("source").Value(Source);
            json.Property("collectorVersion").Value(CollectorVersion ?? "?");
            json.Property("collectedAt").Value(CollectedAtUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
            json.Property("elevated").Value(Elevated);
            json.Property("os").BeginObject();
            json.Property("build").Value(Build);
            if (Ubr.HasValue)
            {
                json.Property("ubr").Value(Ubr.Value);
            }

            json.Property("edition").Value(Edition ?? string.Empty);
            if (!string.IsNullOrEmpty(Caption))
            {
                json.Property("caption").Value(Caption);
            }

            json.Property("productType").Value(ProductType ?? "WinNT");
            json.Property("hostname").Value(Hostname ?? string.Empty);
            json.Property("domain").Value(Domain ?? string.Empty);
            json.Property("domainJoined").Value(DomainJoined);
            json.Property("architecture").Value(Architecture ?? "X86");
            json.EndObject();

            json.Property("registry").BeginObject();
            foreach (var entry in Registry)
            {
                json.Property(entry.Key);
                entry.Value.Write(json);
            }

            json.EndObject();
            json.Property("userRegistry").BeginObject();
            foreach (var user in UserRegistry)
            {
                json.Property(user.Key).BeginObject();
                foreach (var entry in user.Value)
                {
                    json.Property(entry.Key);
                    entry.Value.Write(json);
                }

                json.EndObject();
            }

            json.EndObject();
            json.Property("services").BeginArray();
            foreach (var service in Services)
            {
                json.Value(service.ToLowerInvariant());
            }

            json.EndArray();
            if (SecEdit != null)
            {
                json.Property("secedit").Value(SecEdit);
            }

            if (SecurityPolicyError != null)
            {
                json.Property("securityPolicyError").Value(SecurityPolicyError);
            }

            if (SecurityPolicyWarning != null)
            {
                json.Property("securityPolicyWarning").Value(SecurityPolicyWarning);
            }

            json.Property("accounts").BeginObject();
            foreach (var account in Accounts)
            {
                json.Property(account.Key).Value(account.Value);
            }

            json.EndObject();
            if (Audit != null)
            {
                json.Property("audit").BeginObject();
                foreach (var entry in Audit)
                {
                    json.Property(entry.Key).Value(entry.Value);
                }

                json.EndObject();
            }

            if (AuditPolicyError != null)
            {
                json.Property("auditPolicyError").Value(AuditPolicyError);
            }

            json.EndObject();
            return json.ToString();
        }
    }

    /// <summary>A small JSON writer (the .NET Framework 4.0 has no JSON serializer that writes plain objects): one entry per line, UTF-16 escapes as JSON wants them.</summary>
    public sealed class JsonWriter
    {
        private readonly StringBuilder _text = new StringBuilder();
        private readonly Stack<bool> _first = new Stack<bool>();
        private bool _afterProperty;

        public JsonWriter BeginObject() => Open('{');

        public JsonWriter EndObject() => Close('}');

        public JsonWriter BeginArray() => Open('[');

        public JsonWriter EndArray() => Close(']');

        public JsonWriter Property(string name)
        {
            Separate();
            AppendString(name);
            _text.Append(": ");
            _afterProperty = true;
            return this;
        }

        public JsonWriter Value(string value)
        {
            Separate();
            if (value == null)
            {
                _text.Append("null");
            }
            else
            {
                AppendString(value);
            }

            return this;
        }

        public JsonWriter Value(long value)
        {
            Separate();
            _text.Append(value.ToString(CultureInfo.InvariantCulture));
            return this;
        }

        public JsonWriter Value(bool value)
        {
            Separate();
            _text.Append(value ? "true" : "false");
            return this;
        }

        public override string ToString() => _text.ToString();

        private JsonWriter Open(char bracket)
        {
            Separate();
            _text.Append(bracket);
            _first.Push(true);
            return this;
        }

        private JsonWriter Close(char bracket)
        {
            var empty = _first.Pop();
            if (!empty)
            {
                _text.Append('\n').Append(' ', _first.Count);
            }

            _text.Append(bracket);
            return this;
        }

        private void Separate()
        {
            if (_afterProperty)
            {
                _afterProperty = false;
                return;
            }

            if (_first.Count == 0)
            {
                return;
            }

            if (!_first.Peek())
            {
                _text.Append(',');
            }

            _first.Pop();
            _first.Push(false);
            _text.Append('\n').Append(' ', _first.Count);
        }

        private void AppendString(string value)
        {
            _text.Append('"');
            foreach (var c in value)
            {
                switch (c)
                {
                    case '"': _text.Append("\\\""); break;
                    case '\\': _text.Append("\\\\"); break;
                    case '\n': _text.Append("\\n"); break;
                    case '\r': _text.Append("\\r"); break;
                    case '\t': _text.Append("\\t"); break;
                    default:
                        if (c < 0x20)
                        {
                            _text.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            _text.Append(c);
                        }

                        break;
                }
            }

            _text.Append('"');
        }
    }
}
