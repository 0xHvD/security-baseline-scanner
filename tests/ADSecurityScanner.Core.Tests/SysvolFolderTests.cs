using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The file readers of the policy and GPP collectors, run on a GPO folder that is built on disk like the one in SYSVOL:
/// security template, advanced audit policy, Registry.pol and preference files go through the real parsers.
/// </summary>
public class SysvolFolderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "adsecscan-sysvol-" + Guid.NewGuid().ToString("N"));

    public SysvolFolderTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Gpo(string name)
    {
        var path = Path.Combine(_root, name);
        Directory.CreateDirectory(path);
        return path;
    }

    private static void Write(string gpo, string relative, string content, Encoding? encoding = null)
    {
        var path = Path.Combine(gpo, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, encoding ?? new UTF8Encoding(false));
    }

    private static byte[] PolEntry(string key, string name, int type, byte[] data)
    {
        var bytes = new List<byte>();
        void Char(char c) => bytes.AddRange(BitConverter.GetBytes(c));
        void Str(string s) { bytes.AddRange(Encoding.Unicode.GetBytes(s)); bytes.AddRange(new byte[] { 0, 0 }); }

        Char('['); Str(key); Char(';'); Str(name); Char(';');
        bytes.AddRange(BitConverter.GetBytes(type)); Char(';');
        bytes.AddRange(BitConverter.GetBytes(data.Length)); Char(';');
        bytes.AddRange(data); Char(']');
        return bytes.ToArray();
    }

    private static byte[] Pol(params byte[][] entries) =>
        BitConverter.GetBytes(0x67655250u).Concat(BitConverter.GetBytes(1)).Concat(entries.SelectMany(e => e)).ToArray();

    private const string Template = """
        [Unicode]
        Unicode=yes
        [Event Audit]
        AuditDSAccess = 3
        [Registry Values]
        MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
        MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity=4,2
        [Privilege Rights]
        SeDenyNetworkLogonRight = *S-1-5-21-1-2-3-512,Guest
        [Group Membership]
        *S-1-5-32-544__Members = *S-1-5-21-1-2-3-1105
        [Version]
        signature="$CHICAGO$"
        """;

    [Fact]
    public void A_missing_folder_is_unreadable_and_an_empty_one_is_readable_without_values()
    {
        var values = new List<PolicyValue>();

        Assert.False(GpoFolderReader.TryReadValues(Path.Combine(_root, "does-not-exist"), values));
        Assert.True(GpoFolderReader.TryReadValues(Gpo("{3}"), values));
        Assert.Empty(values);
    }

    [Fact]
    public void Corrupt_files_do_not_stop_the_other_files_of_the_gpo_from_being_read()
    {
        var gpo = Gpo("{4}");
        Write(gpo, "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", Template, Encoding.Unicode);
        File.WriteAllBytes(Path.Combine(gpo, "Machine", "Registry.pol"), new byte[] { 1, 2, 3 });
        Write(gpo, "Machine/Microsoft/Windows NT/Audit/audit.csv", "garbage\r\nmore,garbage\r\n");

        var values = new List<PolicyValue>();
        var ok = GpoFolderReader.TryReadValues(gpo, values);

        Assert.True(ok);
        Assert.Contains(values, v => v.Name == "lmcompatibilitylevel");
    }

    // ---- GPP preferences ----

    private const string Cpassword = "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ";

    [Fact]
    public void A_gpo_folder_is_read_from_the_template_the_audit_csv_and_both_registry_pol_files()
    {
        var gpo = Gpo("{1}");
        Write(gpo, "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", Template, Encoding.Unicode);
        Write(gpo, "Machine/Microsoft/Windows NT/Audit/audit.csv",
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
            ",System,Audit Directory Service Changes,{0CCE923C-69AE-11D9-BED3-505054503030},Success,,1\r\n");
        File.WriteAllBytes(Path.Combine(gpo, "Machine", "Registry.pol"),
            Pol(PolEntry(@"Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 4, BitConverter.GetBytes(1))));
        Directory.CreateDirectory(Path.Combine(gpo, "User"));
        File.WriteAllBytes(Path.Combine(gpo, "User", "Registry.pol"),
            Pol(PolEntry(@"Software\Policies\Microsoft\Windows\Personalization", "NoLockScreen", 4, BitConverter.GetBytes(1))));

        var values = new List<PolicyValue>();
        var ok = GpoFolderReader.TryReadValues(gpo, values);

        Assert.True(ok);
        Assert.Contains(values, v => v.Hive == PolicyHive.Machine && v.Name == "lmcompatibilitylevel" && v.Number == 5);
        Assert.Contains(values, v => v.Hive == PolicyHive.Machine && v.Name == "ldapserverintegrity" && v.Number == 2);
        Assert.Contains(values, v => v.Hive == PolicyHive.Machine && v.Name == "enablescriptblocklogging" && v.Number == 1);
        Assert.Contains(values, v => v.Hive == PolicyHive.User && v.Name == "nolockscreen");
        var rights = Assert.Single(values, v => v.Key == PolicyValue.UserRightsKey);
        Assert.Equal("sedenynetworklogonright", rights.Name);
        Assert.Equal("S-1-5-21-1-2-3-512|Guest", rights.Text);
        Assert.Contains(values, v => v.Key == PolicyValue.GroupMembershipKey && v.Text == "S-1-5-21-1-2-3-1105");
        Assert.Contains(values, v => v.Key == PolicyValue.LegacyAuditKey);
    }
}
