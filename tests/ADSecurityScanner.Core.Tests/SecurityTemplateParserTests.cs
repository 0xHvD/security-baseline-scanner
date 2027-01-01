using ADSecurityScanner.Core.Adapters.Helpers;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class SecurityTemplateParserTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-inf-" + Guid.NewGuid().ToString("N"));

    public SecurityTemplateParserTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private GptTmplParser Parse(string content)
    {
        var path = Path.Combine(_directory, "GptTmpl.inf");
        File.WriteAllText(path, content);
        return GptTmplParser.Parse(path);
    }

    private const string Template = """
        [Unicode]
        Unicode=yes
        ; a comment
        [System Access]
        MinimumPasswordLength = 7
        LDAPServerIntegrity = 2
        [Event Audit]
        AuditDSAccess = 3
        AuditAccountManage = 0
        [Registry Values]
        MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
        MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature=4,1
        MACHINE\System\CurrentControlSet\Control\Lsa\RunAsPPL=4,0x1
        [Version]
        signature="$CHICAGO$"
        """;

    [Fact]
    public void Sections_are_split_into_their_dictionaries()
    {
        var template = Parse(Template);

        Assert.Equal("7", template.SystemAccess["MinimumPasswordLength"]);
        Assert.Equal("3", template.EventAudit["AuditDSAccess"]);
        Assert.Equal(3, template.RegistryValues.Count);
        Assert.Contains("GptTmpl.inf", template.Detail);
    }

    [Fact]
    public void Keys_are_case_insensitive_and_unknown_sections_are_ignored()
    {
        var template = Parse(Template);

        Assert.True(template.SystemAccess.ContainsKey("ldapserverintegrity"));
        Assert.False(template.SystemAccess.ContainsKey("signature"));
        Assert.False(template.RegistryValues.ContainsKey("signature"));
    }

    [Fact]
    public void Lines_outside_a_section_and_malformed_lines_are_skipped()
    {
        var template = Parse("""
            orphan = value
            [System Access]
            no equals sign
            Good = 1
            """);

        Assert.Equal("1", template.SystemAccess["Good"]);
        Assert.Single(template.SystemAccess);
    }

    [Fact]
    public void An_empty_template_yields_empty_sections()
    {
        var template = Parse(string.Empty);

        Assert.Empty(template.SystemAccess);
        Assert.Empty(template.RegistryValues);
        Assert.Empty(template.EventAudit);
    }

    [Fact]
    public void Template_values_flow_through_the_security_option_converter()
    {
        var values = SecurityTemplateValueParser.Convert(Parse(Template).RegistryValues);

        Assert.Contains(values, v => v.Key == @"system\currentcontrolset\control\lsa" && v.Name == "lmcompatibilitylevel" && v.Number == 5);
        Assert.Contains(values, v => v.Name == "runasppl" && v.Number == 1);
    }
}
