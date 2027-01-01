using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Regression tests for the defects of the bug hunt in the collectors' pure helpers: malformed input must not lose data,
/// overflow or turn "unreadable" into "clean".
/// </summary>
public class HelperRobustnessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "adsecscan-robust-" + Guid.NewGuid().ToString("N"));

    public HelperRobustnessTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    // ---- Registry.pol ----

    private static byte[] PolEntry(string key, string name, int type, byte[] data, int? declaredSize = null)
    {
        var bytes = new List<byte>();
        void Char(char c) => bytes.AddRange(BitConverter.GetBytes(c));
        void Str(string s) { bytes.AddRange(Encoding.Unicode.GetBytes(s)); bytes.AddRange(new byte[] { 0, 0 }); }

        Char('['); Str(key); Char(';'); Str(name); Char(';');
        bytes.AddRange(BitConverter.GetBytes(type)); Char(';');
        bytes.AddRange(BitConverter.GetBytes(declaredSize ?? data.Length)); Char(';');
        bytes.AddRange(data); Char(']');
        return bytes.ToArray();
    }

    private static byte[] Pol(params byte[][] entries) =>
        BitConverter.GetBytes(0x67655250u).Concat(BitConverter.GetBytes(1)).Concat(entries.SelectMany(e => e)).ToArray();

    [Fact]
    public void A_registry_pol_entry_with_a_huge_size_keeps_the_entries_before_it_and_does_not_throw()
    {
        var bytes = Pol(
            PolEntry(@"Software\X", "Good", 4, BitConverter.GetBytes(7)),
            PolEntry(@"Software\X", "Evil", 4, BitConverter.GetBytes(1), declaredSize: int.MaxValue));

        var values = RegistryPolParser.Parse(bytes, PolicyHive.Machine)!;

        var good = Assert.Single(values);
        Assert.Equal(7, good.Number);
    }

    // ---- security templates and audit files ----

    [Fact]
    public void A_registry_value_without_a_key_does_not_throw_and_does_not_lose_the_other_values()
    {
        var values = SecurityTemplateValueParser.Convert(new Dictionary<string, string>
        {
            [@"MACHINE\Foo"] = "4,1",
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous"] = "4,1"
        });

        var value = Assert.Single(values);
        Assert.Equal("restrictanonymous", value.Name);
    }

    [Fact]
    public void Per_user_audit_rows_are_not_the_machine_wide_setting()
    {
        const string csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
                           ",System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n" +
                           ",User:S-1-5-21-1-2-3-1105,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n";

        var values = AuditPolicyParser.ParseAuditCsv(csv);

        Assert.All(values.Where(v => v.Name == "logon"), v => Assert.Equal(3, v.Number));
        Assert.Equal(2, values.Count);
    }

    // ---- CA security descriptor ----

    // ---- GPP scan ----

    // ---- intervals and distinguished names ----
}
