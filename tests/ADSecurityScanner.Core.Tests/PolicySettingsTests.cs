using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PolicySettingsTests
{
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

    [Fact]
    public void Registry_pol_dword_string_and_multi_string_values_are_read()
    {
        var bytes = Pol(
            PolEntry(@"Software\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic", 4, BitConverter.GetBytes(1)),
            PolEntry(@"Software\Policies\Microsoft\Windows\WinRM\Service", "IPv4Filter", 1, Encoding.Unicode.GetBytes("*\0")),
            PolEntry(@"System\X", "Pipes", 7, Encoding.Unicode.GetBytes("a\0b\0\0")),
            PolEntry(@"System\X", "**del.Gone", 1, Encoding.Unicode.GetBytes("\0")));

        var values = RegistryPolParser.Parse(bytes, PolicyHive.Machine)!;

        Assert.Equal(4, values.Count);
        Assert.True(values[3].Deleted);   // "**del.Gone" is a tombstone, not a setting
        Assert.Equal("gone", values[3].Name);
        var dword = values[0];
        Assert.Equal(@"software\policies\microsoft\windows\winrm\service", dword.Key);
        Assert.Equal("allowunencryptedtraffic", dword.Name);
        Assert.Equal(1, dword.Number);
        Assert.Equal("*", values[1].Text);
        Assert.Equal("a|b", values[2].Text);
    }

    [Fact]
    public void Registry_pol_with_a_wrong_signature_is_rejected_and_truncated_data_keeps_the_valid_prefix()
    {
        Assert.Null(RegistryPolParser.Parse(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, PolicyHive.Machine));

        var good = PolEntry("K", "N", 4, BitConverter.GetBytes(7));
        var truncated = Pol(good).Concat(new byte[] { 0x5B, 0x00, 0x41 }).ToArray();
        var values = RegistryPolParser.Parse(truncated, PolicyHive.User)!;

        Assert.Single(values);
        Assert.Equal(PolicyHive.User, values[0].Hive);
        Assert.Equal(7, values[0].Number);
    }

    [Fact]
    public void Security_template_registry_values_become_policy_values()
    {
        var values = SecurityTemplateValueParser.Convert(new Dictionary<string, string>
        {
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel"] = "4,5",
            [@"MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\NullSessionPipes"] = "7,browser,spoolss",
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\LsaCfgFlags"] = "4,0x2",
            [@"MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\LegalNoticeText"] = "1,Hello"
        });

        Assert.Equal(4, values.Count);
        Assert.Equal(5, values[0].Number);
        Assert.Equal(@"system\currentcontrolset\control\lsa", values[0].Key);
        Assert.Equal("lmcompatibilitylevel", values[0].Name);
        Assert.Equal("browser|spoolss", values[1].Text);
        Assert.Equal(2, values[2].Number);
        Assert.Equal("Hello", values[3].Text);
    }
}
