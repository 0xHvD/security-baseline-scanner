using System.Text;
using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Catalog;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Engine;
using ADSecurityScanner.Baseline.Core.Selection;
using ADSecurityScanner.Baseline.Legacy.Shared;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>
/// The parts of the legacy collector without Windows API (src/ADSecurityScanner.Baseline.Legacy/Shared, compiled into these tests): the list of
/// registry values, the JSON writer and the export file, which the scanner must read to the same results as the seed it was made of.
/// </summary>
public class LegacyCollectorTests
{
    private static readonly string[] ArchivedCatalogs = { "cis-winxp", "cis-win7", "cis-win81" };

    private static string Seed(string name) => Path.Combine(AppContext.BaseDirectory, "data", "baseline", name);

    [Fact]
    public void The_collect_list_names_every_registry_value_of_the_archived_catalogs_and_nothing_else()
    {
        var list = CollectList.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "legacy", "collect-list.txt")));
        var actual = list.Select(e => (e.User ? "U" : "M") + "|" + PolicyValue.NormalizeKey(e.Key) + "|" + e.Name.ToLowerInvariant()).ToHashSet();
        var expected = new HashSet<string>();
        foreach (var setting in LocalCatalog.Builtin.Where(c => ArchivedCatalogs.Contains(c.Id)).SelectMany(c => c.Settings))
        {
            if (setting.Collector != CollectorNames.Registry || setting.Base.Key == "manual")
            {
                continue;
            }

            var user = setting.Base.Hive.Equals("User", StringComparison.OrdinalIgnoreCase);
            var key = PolicyValue.NormalizeKey(setting.Base.Key);
            expected.Add((user ? "U" : "M") + "|" + key + "|" + setting.Base.Name.ToLowerInvariant());
            if (!user && EffectiveFallback.For(key) is { } fallback)
            {
                expected.Add("M|" + fallback + "|" + setting.Base.Name.ToLowerInvariant());
            }
        }

        // after a change of a catalog: python3 tools/build_legacy_collect_list.py
        Assert.Equal(expected.OrderBy(e => e, StringComparer.Ordinal), actual.OrderBy(e => e, StringComparer.Ordinal));
        Assert.Equal(list.Count, actual.Count);
    }

    [Fact]
    public void A_bad_line_of_the_collect_list_is_an_error() =>
        Assert.Throws<InvalidDataException>(() => CollectList.Parse("# comment\nX\tsoftware\\x\tName\n"));

    [Fact]
    public void The_json_writer_escapes_what_json_needs_and_nothing_else()
    {
        var text = "a\"b\\c\nd\te\u0001 ä €";
        var json = new JsonWriter().BeginObject().Property("t").Value(text).Property("n").Value(-5).Property("b").Value(false)
            .Property("e").BeginArray().EndArray().Property("o").BeginObject().EndObject().EndObject().ToString();
        using var document = JsonDocument.Parse(json);
        Assert.Equal(text, document.RootElement.GetProperty("t").GetString());
        Assert.Equal(-5, document.RootElement.GetProperty("n").GetInt32());
        Assert.Equal(0, document.RootElement.GetProperty("e").GetArrayLength());
        Assert.Contains("\\u0001", json);
        Assert.Contains("ä €", json);
    }

    [Fact]
    public void The_local_account_sids_and_the_revision_of_the_build_are_found()
    {
        Assert.Equal(new[] { "S-1-5-21-1-2-3-1002" }, ExportDocument.LocalAccountCandidates("SeDenyBatchLogonRight = *S-1-5-32-546,*S-1-5-21-1-2-3-1002\nX = *S-1-5-21-1-2-3-1002"));
        Assert.Equal(24544, ExportDocument.RevisionOf("7601.24544.amd64fre.win7sp1_ldr_escrow.200102-1707"));
        Assert.Null(ExportDocument.RevisionOf("2600.xpsp_sp3_qfe.130704-0421"));
    }

    [Theory]
    [InlineData("seed-windowsxp.json", "cis-winxp")]
    [InlineData("seed-windows7.json", "cis-win7")]
    [InlineData("seed-windows81.json", "cis-win81")]
    public void An_export_of_the_collector_gives_the_results_of_the_seed_it_was_made_of(string seed, string catalogId)
    {
        var json = File.ReadAllText(Seed(seed));
        var export = ExportedMachineProbe.FromJson(ToExport(json));
        var simulated = SimulatedMachineProbe.FromJson(json);
        var fromSeed = Evaluate(simulated, catalogId);
        var fromExport = Evaluate(export, catalogId);
        Assert.Equal(fromSeed.Count, fromExport.Count);
        Assert.Equal(fromSeed, fromExport);
        Assert.Contains(fromExport.Values, s => s == "Deviates");
        Assert.Contains(fromExport.Values, s => s == "Compliant");
    }

    private static Dictionary<string, string> Evaluate(IMachineProbe probe, string catalogId)
    {
        var os = probe.GetOsInfo();
        var selected = Assert.Single(BaselineSelector.Select(os, LocalCatalog.Builtin, new SelectionRequest(BenchmarkChoice.Cis, 2, Array.Empty<LocalCatalog>(), catalogId)).Catalogs);
        var snapshot = MachineSnapshot.Collect(probe, os, selected.Settings);
        return LocalBaselineEngine.Evaluate(selected, snapshot, 2, RiskExceptionList.Empty).Results.ToDictionary(r => r.Setting.Base.Id, r => r.Status.ToString());
    }

    /// <summary>What the collector would write on the computer of the seed: the registry as read values, the security policy as the text of secedit.</summary>
    private static string ToExport(string seedJson)
    {
        using var document = JsonDocument.Parse(seedJson);
        var root = document.RootElement;
        var os = root.GetProperty("os");
        var export = new ExportDocument
        {
            CollectorVersion = "1.0.0",
            CollectedAtUtc = new DateTime(2026, 12, 20, 9, 30, 0, DateTimeKind.Utc),
            Elevated = true,
            Build = os.GetProperty("build").GetInt32(),
            Ubr = os.TryGetProperty("ubr", out var ubr) ? ubr.GetInt32() : null,
            Edition = os.GetProperty("edition").GetString(),
            ProductType = os.GetProperty("productType").GetString(),
            Hostname = os.GetProperty("hostname").GetString(),
            Domain = os.GetProperty("domain").GetString(),
            DomainJoined = os.GetProperty("domainJoined").GetBoolean(),
            Architecture = "X64"
        };
        foreach (var entry in root.GetProperty("registry").EnumerateObject())
        {
            export.Registry[entry.Name] = Read(entry.Value);
        }

        if (root.TryGetProperty("userRegistry", out var users))
        {
            foreach (var user in users.EnumerateObject())
            {
                var values = new SortedDictionary<string, ReadValue>(StringComparer.OrdinalIgnoreCase);
                foreach (var entry in user.Value.EnumerateObject())
                {
                    values[entry.Name] = Read(entry.Value);
                }

                export.UserRegistry[user.Name] = values;
            }
        }

        // secedit writes SIDs with a star; a local account named in the seed (Support_388945a0) becomes a SID that the collector looks up
        var secedit = new StringBuilder("[Unicode]\r\nUnicode=yes\r\n[System Access]\r\n");
        foreach (var entry in root.GetProperty("systemAccess").EnumerateObject())
        {
            secedit.Append(entry.Name).Append(" = ").Append(entry.Value.ValueKind == JsonValueKind.String ? entry.Value.GetString() : entry.Value.ToString()).Append("\r\n");
        }

        if (root.TryGetProperty("eventAudit", out var eventAudit))
        {
            secedit.Append("[Event Audit]\r\n");
            foreach (var entry in eventAudit.EnumerateObject())
            {
                secedit.Append(entry.Name).Append(" = ").Append(entry.Value.GetInt32()).Append("\r\n");
            }
        }

        secedit.Append("[Privilege Rights]\r\n");
        var local = 1000;
        foreach (var right in root.GetProperty("privilegeRights").EnumerateObject())
        {
            var accounts = new List<string>();
            foreach (var account in right.Value.EnumerateArray().Select(a => a.GetString()!))
            {
                if (account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                {
                    accounts.Add("*" + account);
                    continue;
                }

                var sid = export.Accounts.FirstOrDefault(a => a.Value == account).Key ?? $"S-1-5-21-9-9-9-{++local}";
                export.Accounts[sid] = account;
                accounts.Add("*" + sid);
            }

            if (accounts.Count > 0)
            {
                secedit.Append(right.Name).Append(" = ").Append(string.Join(",", accounts)).Append("\r\n");
            }
        }

        export.SecEdit = secedit.ToString();
        if (root.TryGetProperty("audit", out var audit) && audit.EnumerateObject().Any())
        {
            export.Audit = new SortedDictionary<string, int>(audit.EnumerateObject().ToDictionary(e => e.Name, e => e.Value.GetInt32()), StringComparer.OrdinalIgnoreCase);
        }

        return export.ToJson();
    }

    private static ReadValue Read(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Number => ReadValue.Dword(value.GetInt64()),
        JsonValueKind.Array => ReadValue.Multi(value.EnumerateArray().Select(e => e.GetString() ?? string.Empty).ToArray()),
        _ => ReadValue.String("REG_SZ", value.GetString() ?? string.Empty)
    };
}
