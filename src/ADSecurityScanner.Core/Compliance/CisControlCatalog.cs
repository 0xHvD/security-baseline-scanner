namespace ADSecurityScanner.Core.Compliance;

/// <summary>One of the 18 CIS Controls.</summary>
public sealed record CisControl(int Number, string Name);

/// <summary>
/// One safeguard of a CIS Control, for example <c>5.4</c>. The title is a short paraphrase, not the official wording.
/// <c>ImplementationGroup</c> is the lowest implementation group (1 to 3) that includes the safeguard in the CIS Controls document.
/// </summary>
public sealed record CisSafeguard(string Id, string Title, int ImplementationGroup = 1)
{
    public int Control => int.Parse(Id[..Id.IndexOf('.')], System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>
/// The CIS Critical Security Controls (v8.1 numbering) and the safeguards that the scanner checks can be related to.
/// Only safeguards that a directory assessment can speak to are listed; the control list itself is complete.
/// Titles are short paraphrases written for this tool. The official wording and the implementation groups are in the
/// CIS Controls document, which is the authority for the numbering.
/// </summary>
public static class CisControlCatalog
{
    public const string Version = "v8.1";

    public static IReadOnlyList<CisControl> Controls { get; } = new CisControl[]
    {
        new(1, "Inventory and control of enterprise assets"),
        new(2, "Inventory and control of software assets"),
        new(3, "Data protection"),
        new(4, "Secure configuration of enterprise assets and software"),
        new(5, "Account management"),
        new(6, "Access control management"),
        new(7, "Continuous vulnerability management"),
        new(8, "Audit log management"),
        new(9, "Email and web browser protections"),
        new(10, "Malware defenses"),
        new(11, "Data recovery"),
        new(12, "Network infrastructure management"),
        new(13, "Network monitoring and defense"),
        new(14, "Security awareness and skills training"),
        new(15, "Service provider management"),
        new(16, "Application software security"),
        new(17, "Incident response management"),
        new(18, "Penetration testing")
    };

    public static IReadOnlyList<CisSafeguard> Safeguards { get; } = new CisSafeguard[]
    {
        new("1.1", "Maintain an inventory of enterprise assets", 1),
        new("1.2", "Address unauthorized assets", 1),
        new("2.2", "Use only supported software", 1),
        new("2.3", "Address unauthorized software", 1),
        new("3.3", "Configure data access control lists", 1),
        new("3.10", "Encrypt sensitive data in transit", 2),
        new("3.11", "Encrypt sensitive data at rest", 2),
        new("4.1", "Maintain a secure configuration process", 1),
        new("4.4", "Implement and manage a firewall on servers", 1),
        new("4.7", "Manage default accounts", 1),
        new("4.8", "Disable unnecessary services", 2),
        new("5.1", "Maintain an inventory of accounts", 1),
        new("5.2", "Use unique passwords", 1),
        new("5.3", "Disable dormant accounts", 1),
        new("5.4", "Restrict administrator privileges to dedicated administrator accounts", 1),
        new("5.5", "Maintain an inventory of service accounts", 2),
        new("6.2", "Establish an access revoking process", 1),
        new("6.5", "Require MFA for administrative access", 1),
        new("6.8", "Define and maintain role-based access control", 3),
        new("7.3", "Perform automated operating system patch management", 1),
        new("7.7", "Remediate detected vulnerabilities", 2),
        new("8.2", "Collect audit logs", 1),
        new("8.3", "Ensure adequate audit log storage", 1),
        new("8.4", "Standardize time synchronization", 2),
        new("8.5", "Collect detailed audit logs", 2),
        new("8.8", "Collect command-line audit logs", 2),
        new("10.1", "Deploy and maintain anti-malware software", 1),
        new("10.5", "Enable anti-exploitation features", 2),
        new("11.1", "Maintain a data recovery process", 1),
        new("11.2", "Perform automated backups", 1),
        new("11.3", "Protect recovery data", 1),
        new("11.5", "Test data recovery", 2),
        new("12.2", "Establish a secure network architecture", 2),
        new("12.6", "Use secure network management and communication protocols", 2),
        new("12.8", "Use dedicated computing resources for administrative tasks", 3),
    };

    private static readonly Dictionary<string, CisSafeguard> SafeguardIndex =
        Safeguards.ToDictionary(s => s.Id, StringComparer.Ordinal);

    public static CisControl? FindControl(int number) => Controls.FirstOrDefault(c => c.Number == number);

    public static CisSafeguard? FindSafeguard(string id) => SafeguardIndex.GetValueOrDefault(id);
}
