using System.Text;
using ADSecurityScanner.Baseline.Core.Collectors;
using ADSecurityScanner.Baseline.Core.Policy;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>The policy sources of a computer: the copies of the applied Group Policy objects and the local Group Policy, read from files.</summary>
public class PolicyLayerBuilderTests : IDisposable
{
    private const string GpoA = "{8E3A5B21-4C7D-4F0A-9B1E-2D6F7A8C9E01}";
    private const string GpoB = "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}";
    private const string Sid = "S-1-5-21-1-2-3-1001";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "policy-tests-" + Guid.NewGuid().ToString("N"));

    public PolicyLayerBuilderTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    private string History => Path.Combine(_root, "History");

    private string LocalGpo => Path.Combine(_root, "GroupPolicy");

    /// <summary>A Registry.pol: "PReg", version 1, then <c>[key;name;type;size;data]</c> in UTF-16LE.</summary>
    private static void WritePol(string path, params (string Key, string Name, uint Number)[] dwords)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var stream = new MemoryStream();
        stream.Write(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
        foreach (var (key, name, number) in dwords)
        {
            void Char(char c) => stream.Write(Encoding.Unicode.GetBytes(c.ToString()));
            void Text(string text) => stream.Write(Encoding.Unicode.GetBytes(text + "\0"));
            Char('['); Text(key); Char(';'); Text(name); Char(';');
            stream.Write(BitConverter.GetBytes(4u)); Char(';');
            stream.Write(BitConverter.GetBytes(4u)); Char(';');
            stream.Write(BitConverter.GetBytes(number)); Char(']');
        }

        File.WriteAllBytes(path, stream.ToArray());
    }

    private static GpoListEntry Entry(int index, string name, string? id, string? link = "DC=corp,DC=example,DC=com") => new(index, name, id, link);

    private PolicyEnvironment Environment(IReadOnlyList<GpoListEntry>? machine, bool domainJoined = true, IReadOnlyDictionary<string, IReadOnlyList<GpoListEntry>?>? users = null, MdmInfo? mdm = null) =>
        new(History, LocalGpo, domainJoined, machine, users ?? new Dictionary<string, IReadOnlyList<GpoListEntry>?>(), mdm ?? MdmInfo.None);

    [Fact]
    public void Cached_group_policy_objects_become_layers_from_the_strongest_down()
    {
        WritePol(Path.Combine(History, GpoA, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 1));
        WritePol(Path.Combine(History, GpoB, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 0), (@"Software\Policies\T", "W", 5));
        var data = PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "Strong", GpoA), Entry(1, "Weak", GpoB), Entry(2, "Local Group Policy", null, "Local") }), Array.Empty<string>());

        Assert.True(data.Machine.Complete);
        Assert.Equal(new[] { "Strong", "Weak" }, data.Machine.Layers.Select(l => l.Name));
        Assert.Equal(new[] { 1, 2 }, data.Machine.Layers.Select(l => l.Precedence));
        Assert.Equal(1, data.Machine.Layers[0].Find(PolicyHive.Machine, @"software\policies\t", "v")!.Number);
        Assert.Equal(0, data.Machine.Layers[1].Find(PolicyHive.Machine, @"SOFTWARE\Policies\T", "V")!.Number);
        Assert.Equal(2, data.Machine.Layers[1].Count);
        Assert.Equal(GpoA, data.Machine.Layers[0].Id);
        Assert.Equal("DC=corp,DC=example,DC=com", data.Machine.Layers[0].Link);
    }

    [Fact]
    public void The_direction_of_the_list_follows_the_position_of_the_local_group_policy()
    {
        // the local Group Policy always has the lowest precedence: when it is listed first, the list runs from the weakest to the strongest
        WritePol(Path.Combine(History, GpoA, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 1));
        WritePol(Path.Combine(History, GpoB, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 0));
        var data = PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "Local Group Policy", null, "Local"), Entry(1, "First", GpoA), Entry(2, "Last", GpoB) }), Array.Empty<string>());
        Assert.Equal(new[] { "Last", "First" }, data.Machine.Layers.Select(l => l.Name));
        Assert.Equal(1, data.Machine.Layers[0].Precedence);
    }

    [Fact]
    public void A_group_policy_object_without_cached_files_makes_the_scope_incomplete()
    {
        WritePol(Path.Combine(History, GpoA, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 1));
        var data = PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "Readable", GpoA), Entry(1, "Missing files", GpoB) }), Array.Empty<string>());

        Assert.False(data.Machine.Complete);
        Assert.Contains("Missing files", data.Machine.Problem);
        Assert.Single(data.Machine.Layers);
        Assert.Contains(data.Warnings, w => w.Contains("Missing files"));
        // the policy that is readable still counts
        Assert.Equal("Readable", data.Machine.Layers[0].Name);
    }

    [Fact]
    public void The_local_group_policy_is_the_last_layer_and_only_exists_when_it_has_settings()
    {
        Assert.Empty(PolicyLayerBuilder.Build(Environment(Array.Empty<GpoListEntry>(), domainJoined: false), Array.Empty<string>()).Machine.Layers);

        WritePol(Path.Combine(History, GpoA, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 1));
        WritePol(Path.Combine(LocalGpo, "Machine", "Registry.pol"), (@"Software\Policies\T", "V", 7));
        var data = PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "Domain", GpoA) }), Array.Empty<string>());
        Assert.Equal(new[] { PolicyLayerKind.DomainGpo, PolicyLayerKind.LocalGpo }, data.Machine.Layers.Select(l => l.Kind));
        Assert.Equal(7, data.Machine.Layers[1].Find(PolicyHive.Machine, @"software\policies\t", "v")!.Number);
        Assert.Equal(2, data.Machine.Layers[1].Precedence);
    }

    [Fact]
    public void Without_a_list_a_workgroup_computer_is_complete_and_a_domain_member_is_not()
    {
        Assert.True(PolicyLayerBuilder.Build(Environment(null, domainJoined: false), Array.Empty<string>()).Machine.Complete);
        var member = PolicyLayerBuilder.Build(Environment(null, domainJoined: true), Array.Empty<string>());
        Assert.False(member.Machine.Complete);
        Assert.Contains("was not found", member.Machine.Problem);
    }

    [Fact]
    public void The_security_template_and_the_audit_policy_of_a_cached_object_are_read_too()
    {
        var folder = Path.Combine(History, GpoA, "Machine", "Microsoft", "Windows NT");
        Directory.CreateDirectory(Path.Combine(folder, "SecEdit"));
        Directory.CreateDirectory(Path.Combine(folder, "Audit"));
        File.WriteAllText(Path.Combine(folder, "SecEdit", "GptTmpl.inf"),
            "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\n[Privilege Rights]\r\nSeNetworkLogonRight = *S-1-5-32-544\r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse=4,1\r\n");
        File.WriteAllText(Path.Combine(folder, "Audit", "audit.csv"),
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n");
        var layer = Assert.Single(PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "A", GpoA) }), Array.Empty<string>()).Machine.Layers);

        Assert.Equal(14, layer.Find(PolicyHive.Machine, PolicyValue.SystemAccessKey, "minimumpasswordlength")!.Number);
        Assert.Equal("S-1-5-32-544", layer.Find(PolicyHive.Machine, PolicyValue.UserRightsKey, "senetworklogonright")!.Text);
        Assert.Equal(1, layer.Find(PolicyHive.Machine, @"system\currentcontrolset\control\lsa", "limitblankpassworduse")!.Number);
        Assert.Equal(3, layer.Find(PolicyHive.Machine, PolicyValue.AdvancedAuditKey, "0cce9215-69ae-11d9-bed3-505054503030")!.Number);
    }

    [Fact]
    public void A_user_scope_reads_the_user_policy_of_its_profile()
    {
        WritePol(Path.Combine(History, GpoA, Sid, "Registry.pol"), (@"Software\Policies\U", "V", 1));
        WritePol(Path.Combine(History, GpoA, "Machine", "Registry.pol"), (@"Software\Policies\M", "V", 1));
        var users = new Dictionary<string, IReadOnlyList<GpoListEntry>?> { [Sid] = new[] { Entry(0, "A", GpoA) } };
        var data = PolicyLayerBuilder.Build(Environment(new[] { Entry(0, "A", GpoA) }, users: users), new[] { Sid });

        var user = data.Users[Sid];
        Assert.True(user.Complete);
        Assert.Equal(1, Assert.Single(user.Layers).Find(PolicyHive.User, @"software\policies\u", "v")!.Number);
        // the computer scope does not see the user value and the user scope does not see the computer value
        Assert.Null(data.Machine.Layers[0].Find(PolicyHive.User, @"software\policies\u", "v"));
        Assert.Null(user.Layers[0].Find(PolicyHive.Machine, @"software\policies\m", "v"));
    }

    [Fact]
    public void A_user_without_a_list_is_incomplete_on_a_domain_member()
    {
        var data = PolicyLayerBuilder.Build(Environment(Array.Empty<GpoListEntry>()), new[] { Sid });
        Assert.True(data.Machine.Complete);
        Assert.False(data.Users[Sid].Complete);
    }

    [Theory]
    [InlineData("{8e3a5b21-4c7d-4f0a-9b1e-2d6f7a8c9e01}", null, null, "{8E3A5B21-4C7D-4F0A-9B1E-2D6F7A8C9E01}")]
    [InlineData("LocalGPO", null, null, null)]
    [InlineData(null, "cn={1b9d4e62-7a3c-4d58-8f20-c5e6a1b7d302},cn=policies,cn=system,DC=corp", null, "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}")]
    [InlineData("", null, @"\\corp\SysVol\corp\Policies\{4F7C2A90-3B1E-4A6D-8C55-9E0D1F2A3B04}\Machine", "{4F7C2A90-3B1E-4A6D-8C55-9E0D1F2A3B04}")]
    public void The_guid_is_found_in_the_name_the_path_or_the_distinguished_name(string? name, string? dsPath, string? fileSysPath, string? expected) =>
        Assert.Equal(expected, PolicyLayerBuilder.FindGuid(name, dsPath, fileSysPath));

    [Fact]
    public void The_registry_values_of_the_local_security_export_are_parsed()
    {
        var data = SecEditParser.Parse("[System Access]\r\nMinimumPasswordLength = 14\r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1\r\nMACHINE\\Software\\X\\Banner=1,\"Hello\"\r\n[Privilege Rights]\r\nSeNetworkLogonRight = *S-1-5-32-544\r\n");
        Assert.Equal("14", data.SystemAccess["MinimumPasswordLength"]);
        Assert.Equal(new[] { "S-1-5-32-544" }, data.PrivilegeRights["SeNetworkLogonRight"]);
        Assert.Equal(2, data.RegistryValues!.Count);
        Assert.Equal(1, data.RegistryValues.Single(v => v.Name == "nolmhash").Number);
        Assert.Equal("Hello", data.RegistryValues.Single(v => v.Name == "banner").Text);
    }
}
