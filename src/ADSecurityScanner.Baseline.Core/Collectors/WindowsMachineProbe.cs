using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using ADSecurityScanner.Baseline.Core.Models;
using ADSecurityScanner.Baseline.Core.Policy;
using Microsoft.Win32;

namespace ADSecurityScanner.Baseline.Core.Collectors;

/// <summary>
/// Reads the local Windows computer. Everything is read only: registry values, the output of <c>secedit /export</c> (written to a temporary
/// folder that only the current user and SYSTEM can open, and deleted afterwards) and the audit policy through the Windows API. Nothing
/// is changed. This class is only exercised on Windows; the tests of the other classes use the simulated probe.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsMachineProbe : IMachineProbe
{
    private static readonly TimeSpan ProcessTimeout = TimeSpan.FromSeconds(90);
    private readonly MachineRole? _roleOverride;
    private Probed<SecurityPolicyData>? _localSecurityPolicy;

    public WindowsMachineProbe(MachineRole? roleOverride = null) => _roleOverride = roleOverride;

    public OsInfo GetOsInfo()
    {
        var version = ReadVersionValues(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        int.TryParse(version("CurrentBuildNumber")?.Text, out var build);
        var productType = ReadRegistry(@"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType").Text ?? "WinNT";
        var edition = version("EditionID")?.Text ?? string.Empty;
        var release = OsReleases.Identify(build, productType);
        var joined = TryGetJoin(out var joinedDomain);
        return new OsInfo
        {
            Caption = release is null ? version("ProductName")?.Text ?? "Windows" : $"{OsReleases.Title(release)} {edition}".Trim(),
            Edition = edition,
            Build = build,
            Ubr = (int?)version("UBR")?.Number,
            ProductType = productType,
            Hostname = Environment.MachineName,
            Domain = joined ? joinedDomain : string.Empty,
            DomainJoined = joined,
            Architecture = RuntimeInformation.OSArchitecture.ToString(),
            RoleOverride = _roleOverride
        };
    }

    public bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public RegistryRead ReadRegistry(string key, string name)
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return Read(hive, key, name);
    }

    public IReadOnlyList<UserRegistryRead> ReadUserRegistry(string key, string name)
    {
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        var reads = new List<UserRegistryRead>();
        foreach (var sid in users.GetSubKeyNames())
        {
            // only profiles that are loaded, never one that would have to be loaded first (that would change the computer); no system accounts
            if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) || !(sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)))
            {
                continue;
            }

            reads.Add(new UserRegistryRead(sid, Read(users, sid + "\\" + key, name)));
        }

        return reads;
    }

    /// <summary>
    /// The preferences of Firefox: the installation folder comes from the registry (<see cref="FirefoxApplication.InstallDirectory"/>), the profiles from
    /// <c>%APPDATA%\Mozilla\Firefox\profiles.ini</c> of every user profile of Windows (<c>ProfileList</c>, accounts of the computer, the domain and
    /// Microsoft Entra), whether the user is signed in or not. Only files are read; a roaming folder that is redirected to a server is not followed.
    /// </summary>
    public Probed<FirefoxPreferences> ReadFirefoxPreferences()
    {
        var directory = FirefoxApplication.InstallDirectory(ReadRegistry);
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return Probed<FirefoxPreferences>.Fail("The installation folder of Firefox is not registered (Install Directory) or does not exist.");
        }

        var users = new List<FirefoxPreferenceReader.UserFolder>();
        using (var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (var list = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", false))
        {
            foreach (var sid in list?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                if (!(sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)))
                {
                    continue;
                }

                using var profile = list!.OpenSubKey(sid, false);
                if (profile?.GetValue("ProfileImagePath") is string path && path.Length > 0)
                {
                    users.Add(new FirefoxPreferenceReader.UserFolder(sid, Path.Combine(Environment.ExpandEnvironmentVariables(path), "AppData", "Roaming", "Mozilla", "Firefox")));
                }
            }
        }

        try
        {
            return Probed<FirefoxPreferences>.Ok(FirefoxPreferenceReader.Read(directory, users));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Probed<FirefoxPreferences>.Fail(ex.Message);
        }
    }

    public bool ServiceExists(string name)
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var service = hive.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name, false);
        return service is not null;
    }

    /// <summary>The instance id under which Microsoft Defender Antivirus registers with the Security Center.</summary>
    private const string DefenderInstance = "{D68DDC3A-831F-4FAE-9E44-DA132C1ACF46}";

    /// <summary>
    /// Asks the Security Center through WMI (<c>root\SecurityCenter2</c>, class <c>AntiVirusProduct</c>, the scripting interface of Windows). The state
    /// of a product is a bit field; 1 in the bits 12 to 15 means switched on. A failure means "nothing found": Windows Server has no such namespace.
    /// </summary>
    public IReadOnlyList<string> ActiveAntivirusProducts()
    {
        try
        {
            if (QueryWmi(@"root\SecurityCenter2", "SELECT displayName, instanceGuid, productState FROM AntiVirusProduct") is not { } products)
            {
                return Array.Empty<string>();
            }

            var active = new List<string>();
            int count = products.Count;
            for (var i = 0; i < count; i++)
            {
                dynamic properties = products.ItemIndex(i).Properties_;
                var id = Convert.ToString((object?)properties.Item("instanceGuid").Value, CultureInfo.InvariantCulture);
                var state = Convert.ToInt64((object?)properties.Item("productState").Value, CultureInfo.InvariantCulture);
                if ((state & 0xF000) == 0x1000 && !DefenderInstance.Equals(id, StringComparison.OrdinalIgnoreCase))
                {
                    var name = Convert.ToString((object?)properties.Item("displayName").Value, CultureInfo.InvariantCulture);
                    active.Add(string.IsNullOrWhiteSpace(name) ? "another product" : name);
                }
            }

            return active;
        }
        catch (Exception ex) when (IsWmiFailure(ex))
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>
    /// Asks Defender through WMI, as <c>Get-MpComputerStatus</c> does (<c>root\Microsoft\Windows\Defender</c>, <c>MSFT_MpComputerStatus.AntivirusEnabled</c>).
    /// It gives no answer when the service does not run.
    /// </summary>
    public bool? DefenderEnabled()
    {
        try
        {
            if (QueryWmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus") is not { } states || (int)states.Count == 0)
            {
                return null;
            }

            return (object?)states.ItemIndex(0).Properties_.Item("AntivirusEnabled").Value as bool?;
        }
        catch (Exception ex) when (IsWmiFailure(ex))
        {
            return null;
        }
    }

    public IReadOnlyDictionary<string, long>? DefenderPreferences()
    {
        try
        {
            if (QueryWmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpPreference") is not { } found || (int)found.Count == 0)
            {
                return null;
            }

            dynamic properties = found.ItemIndex(0).Properties_;
            var result = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in MdmDefender.Preferences)
            {
                if (Preference(properties, name) is IConvertible value)
                {
                    result[name] = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                }
            }

            if (Preference(properties, MdmDefender.RuleIds) is Array ids && Preference(properties, MdmDefender.RuleActions) is Array actions && ids.Length == actions.Length)
            {
                for (var i = 0; i < ids.Length; i++)
                {
                    result[Convert.ToString(ids.GetValue(i), CultureInfo.InvariantCulture)!] = Convert.ToInt64(actions.GetValue(i), CultureInfo.InvariantCulture);
                }
            }

            return result;
        }
        catch (Exception ex) when (IsWmiFailure(ex))
        {
            return null;
        }
    }

    /// <summary>One property of the preferences; an older version of Defender does not have all of them.</summary>
    private static object? Preference(dynamic properties, string name)
    {
        try
        {
            return (object?)properties.Item(name).Value;
        }
        catch (Exception ex) when (IsWmiFailure(ex))
        {
            return null;
        }
    }

    private static dynamic? QueryWmi(string wmiNamespace, string query)
    {
        if (Type.GetTypeFromProgID("WbemScripting.SWbemLocator") is not { } type || Activator.CreateInstance(type) is not { } instance)
        {
            return null;
        }

        dynamic locator = instance;
        return locator.ConnectServer(".", wmiNamespace).ExecQuery(query);
    }

    private static bool IsWmiFailure(Exception ex) =>
        ex is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or InvalidCastException or FormatException or UnauthorizedAccessException;

    /// <summary>The security policy in force: domain and local policy merged (<c>secedit /export /mergedpolicy</c>).</summary>
    public Probed<SecurityPolicyData> ReadSecurityPolicy()
    {
        var merged = ExportSecurityPolicy(mergedPolicy: true);
        if (merged.Value is not null)
        {
            return merged;
        }

        // without the merged export the local policy is better than nothing, but a value that a domain policy sets may be missing or wrong
        var local = ReadLocalSecurityPolicy();
        return local.Value is null
            ? merged
            : Probed<SecurityPolicyData>.Ok(local.Value, $"The merged security policy could not be read ({merged.Error}); the local security policy is used instead, so settings that a domain policy sets may be missing or wrong.");
    }

    /// <summary>The local security policy alone (<c>secedit /export</c> without <c>/mergedpolicy</c>); it is exported once.</summary>
    public Probed<SecurityPolicyData> ReadLocalSecurityPolicy() => _localSecurityPolicy ??= ExportSecurityPolicy(mergedPolicy: false);

    private static Probed<SecurityPolicyData> ExportSecurityPolicy(bool mergedPolicy)
    {
        var folder = Path.Combine(Path.GetTempPath(), "adscanner-" + Guid.NewGuid().ToString("N"));
        try
        {
            CreateProtectedFolder(folder);
            var file = Path.Combine(folder, "security.inf");
            var secedit = Path.Combine(Environment.SystemDirectory, "secedit.exe");
            var start = new ProcessStartInfo(secedit) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            var arguments = new List<string> { "/export" };
            if (mergedPolicy)
            {
                arguments.Add("/mergedpolicy");
            }

            arguments.AddRange(new[] { "/cfg", file, "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/quiet" });
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start) ?? throw new InvalidOperationException("secedit could not be started.");
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(ProcessTimeout))
            {
                try { process.Kill(true); } catch (InvalidOperationException) { }
                return Probed<SecurityPolicyData>.Fail($"secedit did not finish within {ProcessTimeout.TotalSeconds:0} seconds.");
            }

            if (process.ExitCode != 0 || !File.Exists(file))
            {
                var message = (output.Result + " " + errors.Result).Trim();
                return Probed<SecurityPolicyData>.Fail($"secedit failed with exit code {process.ExitCode}{(message.Length > 0 ? ": " + message : string.Empty)} (administrator rights are required).");
            }

            return Probed<SecurityPolicyData>.Ok(SecEditParser.Parse(File.ReadAllText(file, Encoding.Unicode), ResolveSid));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return Probed<SecurityPolicyData>.Fail(ex.Message);
        }
        finally
        {
            try
            {
                if (Directory.Exists(folder))
                {
                    Directory.Delete(folder, true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // the export names accounts: say so rather than leave it unnoticed
                Console.Error.WriteLine($"[WARNING] The temporary folder '{folder}' could not be deleted: {ex.Message}. It holds an export of the security policy; delete it.");
            }
        }
    }

    private const string GroupPolicyState = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State";

    /// <summary>
    /// The sources of the policy values: the applied Group Policy objects (list in the registry, copies of their files in the policy cache), the local
    /// Group Policy and the MDM enrollment. Only reads; the files are plain files of the computer.
    /// </summary>
    public Probed<PolicyLayerData> ReadPolicyLayers(IReadOnlyCollection<string> userSids)
    {
        try
        {
            var history = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Group Policy", "History");
            var localGpo = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "GroupPolicy");
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            var users = new Dictionary<string, IReadOnlyList<GpoListEntry>?>(StringComparer.OrdinalIgnoreCase);
            foreach (var sid in userSids)
            {
                users[sid] = ReadGpoList(hive, $@"{GroupPolicyState}\{sid}\GPO-List");
            }

            var environment = new PolicyEnvironment(history, localGpo, TryGetJoin(out _), ReadGpoList(hive, GroupPolicyState + @"\Machine\GPO-List"), users, ReadMdm(hive));
            return Probed<PolicyLayerData>.Ok(PolicyLayerBuilder.Build(environment, userSids));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Probed<PolicyLayerData>.Fail(ex.Message);
        }
    }

    /// <summary>The applied GPOs of one scope: <c>GPO-List\0</c>, <c>\1</c>, ... with the display name, the GUID and the link of each; <c>null</c> when the list does not exist.</summary>
    private static IReadOnlyList<GpoListEntry>? ReadGpoList(RegistryKey hive, string path)
    {
        using var list = hive.OpenSubKey(path, false);
        if (list is null)
        {
            return null;
        }

        var entries = new List<GpoListEntry>();
        foreach (var name in list.GetSubKeyNames())
        {
            if (!int.TryParse(name, NumberStyles.Integer, CultureInfo.InvariantCulture, out var index))
            {
                continue;
            }

            using var entry = list.OpenSubKey(name, false);
            if (entry is null)
            {
                continue;
            }

            var gpoName = entry.GetValue("GPOName") as string;
            var displayName = entry.GetValue("DisplayName") as string;
            var id = PolicyLayerBuilder.FindGuid(gpoName, entry.GetValue("DSPath") as string, entry.GetValue("FileSysPath") as string);
            entries.Add(new GpoListEntry(index, string.IsNullOrWhiteSpace(displayName) ? gpoName ?? name : displayName, id, entry.GetValue("Link") as string));
        }

        return entries;
    }

    public MdmInfo ReadMdm()
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return ReadMdm(hive);
    }

    /// <summary>Whether the computer is enrolled in a mobile device management (Intune and others): an enrollment with a provider and the state "enrolled".</summary>
    private static MdmInfo ReadMdm(RegistryKey hive)
    {
        try
        {
            using var enrollments = hive.OpenSubKey(@"SOFTWARE\Microsoft\Enrollments", false);
            foreach (var name in enrollments?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                if (!Guid.TryParse(name, out _))
                {
                    continue;
                }

                using var enrollment = enrollments!.OpenSubKey(name, false);
                var provider = enrollment?.GetValue("ProviderID") as string;
                if (!string.IsNullOrWhiteSpace(provider) && enrollment!.GetValue("EnrollmentState") is int state && state == 1)
                {
                    return new MdmInfo(true, provider);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // no enrollment can be seen; the attribution then does not name MDM
        }

        return MdmInfo.None;
    }

    public Probed<IReadOnlyDictionary<string, int>> ReadAuditPolicy(IReadOnlyCollection<string> subcategoryGuids)
    {
        if (subcategoryGuids.Count == 0)
        {
            return Probed<IReadOnlyDictionary<string, int>>.Ok(new Dictionary<string, int>());
        }

        var guids = new List<Guid>();
        foreach (var text in subcategoryGuids)
        {
            if (Guid.TryParse(text, out var guid))
            {
                guids.Add(guid);
            }
        }

        EnablePrivilege("SeSecurityPrivilege");
        var result = new Dictionary<string, int>();
        string? firstError = null;
        // one call for all; when it fails (a wrong GUID fails the whole call), ask one by one so that only the wrong one is lost
        if (!TryQuery(guids.ToArray(), result, out var error))
        {
            firstError = error;
            result.Clear();
            foreach (var guid in guids)
            {
                TryQuery(new[] { guid }, result, out _);
            }
        }

        return result.Count == 0 && guids.Count > 0
            ? Probed<IReadOnlyDictionary<string, int>>.Fail((firstError ?? "no answer") + " (administrator rights are required)")
            : Probed<IReadOnlyDictionary<string, int>>.Ok(result);
    }

    private static bool TryQuery(Guid[] guids, Dictionary<string, int> result, out string? error)
    {
        error = null;
        if (!Native.AuditQuerySystemPolicy(guids, (uint)guids.Length, out var buffer))
        {
            error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }

        try
        {
            var size = Marshal.SizeOf<Native.AuditPolicyInformation>();
            for (var i = 0; i < guids.Length; i++)
            {
                var info = Marshal.PtrToStructure<Native.AuditPolicyInformation>(buffer + (i * size));
                // POLICY_AUDIT_EVENT_SUCCESS = 1, FAILURE = 2, NONE = 4 (and 0 for "not configured", which is also no auditing)
                result[info.AuditSubCategoryGuid.ToString().ToLowerInvariant()] = (int)(info.AuditingInformation & 3);
            }

            return true;
        }
        finally
        {
            Native.AuditFree(buffer);
        }
    }

    // ---------------------------------------------------------------- helpers

    private static RegistryRead Read(RegistryKey hive, string key, string name)
    {
        try
        {
            using var subKey = hive.OpenSubKey(key, false);
            if (subKey is null)
            {
                return RegistryRead.NotFound;
            }

            var value = subKey.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value is null)
            {
                return RegistryRead.NotFound;
            }

            return subKey.GetValueKind(name) switch
            {
                RegistryValueKind.DWord => new RegistryRead(RegistryReadState.Found, Number: unchecked((uint)(int)value), Kind: "REG_DWORD"),
                RegistryValueKind.QWord => new RegistryRead(RegistryReadState.Found, Number: (long)value, Kind: "REG_QWORD"),
                RegistryValueKind.MultiString => new RegistryRead(RegistryReadState.Found, Text: string.Join("|", (string[])value), Kind: "REG_MULTI_SZ"),
                RegistryValueKind.ExpandString => new RegistryRead(RegistryReadState.Found, Text: (string)value, Kind: "REG_EXPAND_SZ"),
                RegistryValueKind.Binary => new RegistryRead(RegistryReadState.Found, Text: Convert.ToHexString((byte[])value), Kind: "REG_BINARY"),
                _ => new RegistryRead(RegistryReadState.Found, Text: value.ToString(), Kind: "REG_SZ")
            };
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException)
        {
            return RegistryRead.Failed($"{(hive.Name == "HKEY_USERS" ? "HKU" : "HKLM")}\\{key}: {ex.Message}");
        }
    }

    private Func<string, RegistryRead?> ReadVersionValues(string key)
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var values = new Dictionary<string, RegistryRead>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in new[] { "CurrentBuildNumber", "UBR", "EditionID", "ProductName" })
        {
            values[name] = Read(hive, key, name);
        }

        return name => values.TryGetValue(name, out var read) && read.State == RegistryReadState.Found ? read : null;
    }

    private static string? ResolveSid(string account)
    {
        try
        {
            return new NTAccount(account).Translate(typeof(SecurityIdentifier)).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException or ArgumentException)
        {
            return null;
        }
    }

    private static void CreateProtectedFolder(string path)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        if (WindowsIdentity.GetCurrent().User is { } user)
        {
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(security);
    }

    private static bool TryGetJoin(out string domain)
    {
        domain = string.Empty;
        var buffer = IntPtr.Zero;
        try
        {
            // NetSetupDomainName = 3: joined to a domain; the DNS name comes from the network settings (the NetBIOS name is what the API returns)
            if (Native.NetGetJoinInformation(null, out buffer, out var status) != 0 || status != 3)
            {
                return false;
            }

            var dns = IPGlobalProperties.GetIPGlobalProperties().DomainName;
            domain = string.IsNullOrWhiteSpace(dns) ? Marshal.PtrToStringUni(buffer) ?? string.Empty : dns;
            return true;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or NetworkInformationException)
        {
            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Native.NetApiBufferFree(buffer);
            }
        }
    }

    private static void EnablePrivilege(string name)
    {
        // not an error when it fails: the audit query then reports the missing right itself
        if (!Native.OpenProcessToken(Process.GetCurrentProcess().Handle, 0x20 | 0x08, out var token))
        {
            return;
        }

        try
        {
            if (Native.LookupPrivilegeValue(null, name, out var luid))
            {
                var privileges = new Native.TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
                Native.AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero);
            }
        }
        finally
        {
            Native.CloseHandle(token);
        }
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct AuditPolicyInformation
        {
            public Guid AuditSubCategoryGuid;
            public uint AuditingInformation;
            public Guid AuditCategoryGuid;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct Luid
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TokenPrivileges
        {
            public uint Count;
            public Luid Luid;
            public uint Attributes;
        }

        // returns BOOLEAN (one byte), not BOOL: read as four bytes, a failed call can look like a success
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        public static extern bool AuditQuerySystemPolicy([In] Guid[] subCategoryGuids, uint policyCount, out IntPtr auditPolicy);

        [DllImport("advapi32.dll")]
        public static extern void AuditFree(IntPtr buffer);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TokenPrivileges newState, uint bufferLength, IntPtr previous, IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int NetGetJoinInformation(string? server, out IntPtr name, out int status);

        [DllImport("netapi32.dll")]
        public static extern int NetApiBufferFree(IntPtr buffer);
    }
}
