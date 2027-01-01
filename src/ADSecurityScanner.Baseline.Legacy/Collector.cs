using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using ADSecurityScanner.Baseline.Legacy.Shared;
using Microsoft.Win32;

namespace ADSecurityScanner.Baseline.Legacy
{
    /// <summary>
    /// Reads the computer: the operating system, the registry values of the list (HKLM and every loaded user profile), the installed services, the
    /// security policy (<c>secedit /export</c>), the names of the local accounts in it and, from Windows Vista on, the Advanced Audit Policy. Read only:
    /// nothing on the computer is changed, no user profile is loaded. Every failure is written to the file instead of ending the run.
    /// </summary>
    internal sealed class Collector
    {
        private const string VersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

        private readonly RegistryView _view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;

        public int Read { get; private set; }

        public int NotFound { get; private set; }

        public int Failed { get; private set; }

        public ExportDocument Collect(IList<CollectEntry> list, string version)
        {
            var export = new ExportDocument { CollectorVersion = version, CollectedAtUtc = DateTime.UtcNow, Elevated = IsElevated() };
            ReadOs(export);
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, _view))
            using (var users = RegistryKey.OpenBaseKey(RegistryHive.Users, _view))
            {
                var profiles = LoadedProfiles(users);
                foreach (var entry in list)
                {
                    if (!entry.User)
                    {
                        Add(export.Registry, entry, ReadValue(machine, entry.Key, entry.Name));
                        continue;
                    }

                    foreach (var sid in profiles)
                    {
                        SortedDictionary<string, ReadValue> values;
                        if (!export.UserRegistry.TryGetValue(sid, out values))
                        {
                            values = new SortedDictionary<string, ReadValue>(StringComparer.OrdinalIgnoreCase);
                            export.UserRegistry[sid] = values;
                        }

                        Add(values, entry, ReadValue(users, sid + "\\" + entry.Key, entry.Name));
                    }
                }

                ReadServices(machine, export);
            }

            ReadSecurityPolicy(export);
            ReadAccounts(export);
            ReadAuditPolicy(export);
            return export;
        }

        private void Add(IDictionary<string, ReadValue> values, CollectEntry entry, ReadValue value)
        {
            if (value == null)
            {
                NotFound++;
                return;
            }

            if (value.Error != null)
            {
                Failed++;
            }
            else
            {
                Read++;
            }

            values[ExportDocument.KeyOf(entry.Key, entry.Name)] = value;
        }

        private static bool IsElevated()
        {
            var identity = WindowsIdentity.GetCurrent();
            return identity != null && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private void ReadOs(ExportDocument export)
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, _view))
            {
                int build;
                int.TryParse(Text(machine, VersionKey, "CurrentBuildNumber") ?? Text(machine, VersionKey, "CurrentBuild"), out build);
                export.Build = build;
                var ubr = ReadValue(machine, VersionKey, "UBR");
                export.Ubr = ubr != null && ubr.Kind == "REG_DWORD" ? (int)ubr.Number : ExportDocument.RevisionOf(Text(machine, VersionKey, "BuildLabEx"));
                export.Edition = Text(machine, VersionKey, "EditionID");
                if (string.IsNullOrEmpty(export.Edition))
                {
                    // Windows XP has no EditionID: the product name ("Microsoft Windows XP") and the service pack stand for it
                    export.Edition = string.Empty;
                    export.Caption = ((Text(machine, VersionKey, "ProductName") ?? "Windows") + " " + (Text(machine, VersionKey, "CSDVersion") ?? string.Empty)).Trim();
                }

                export.ProductType = Text(machine, @"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType") ?? "WinNT";
            }

            export.Hostname = Environment.MachineName;
            export.Architecture = Environment.Is64BitOperatingSystem ? "X64" : "X86";
            string domain;
            export.DomainJoined = TryGetJoin(out domain);
            export.Domain = export.DomainJoined ? domain : string.Empty;
        }

        private static List<string> LoadedProfiles(RegistryKey users)
        {
            var sids = new List<string>();
            foreach (var name in users.GetSubKeyNames())
            {
                // only profiles that are loaded, never one that would have to be loaded first; no system accounts
                if (name.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !name.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    sids.Add(name);
                }
            }

            return sids;
        }

        private static void ReadServices(RegistryKey machine, ExportDocument export)
        {
            try
            {
                using (var services = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false))
                {
                    if (services != null)
                    {
                        foreach (var name in services.GetSubKeyNames())
                        {
                            export.Services.Add(name);
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is SecurityException || ex is UnauthorizedAccessException || ex is IOException)
            {
                // the list of services only tells the server roles; a workstation has none
            }
        }

        /// <summary>secedit /export with /mergedpolicy (domain and local policy), without it when that fails; the file goes to a folder only the user can read.</summary>
        private static void ReadSecurityPolicy(ExportDocument export)
        {
            var folder = Path.Combine(Path.GetTempPath(), "legacy-collector-" + Guid.NewGuid().ToString("N"));
            try
            {
                CreateProtectedFolder(folder);
                var file = Path.Combine(folder, "secedit.inf");
                string error;
                if (RunSecEdit(file, folder, true, out error))
                {
                    export.SecEdit = File.ReadAllText(file);
                    return;
                }

                if (RunSecEdit(file, folder, false, out var localError))
                {
                    export.SecEdit = File.ReadAllText(file);
                    export.SecurityPolicyWarning = "The merged security policy could not be read (" + error + "); the local security policy is used instead, so settings that a domain policy sets may be missing or wrong.";
                    return;
                }

                export.SecurityPolicyError = "secedit /export failed: " + localError + " (administrator rights are required)";
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is Win32Exception || ex is InvalidOperationException)
            {
                export.SecurityPolicyError = "secedit /export failed: " + ex.Message;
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
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    // the export names accounts: say so rather than leave it unnoticed
                    Console.Error.WriteLine("[WARNING] The temporary folder '" + folder + "' could not be deleted: " + ex.Message + ". It holds an export of the security policy; delete it.");
                }
            }
        }

        private static bool RunSecEdit(string file, string folder, bool merged, out string error)
        {
            error = null;
            if (File.Exists(file))
            {
                File.Delete(file);
            }

            var arguments = "/export " + (merged ? "/mergedpolicy " : string.Empty) + "/cfg \"" + file + "\" /areas SECURITYPOLICY USER_RIGHTS /log \"" + Path.Combine(folder, "secedit.log") + "\"";
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "secedit.exe"), arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(start))
            {
                // read both streams in the background: ReadToEnd would wait for the end of the process and the time limit would never apply
                var text = new StringBuilder();
                process.OutputDataReceived += (sender, e) => { if (e.Data != null) { lock (text) { text.AppendLine(e.Data); } } };
                process.ErrorDataReceived += (sender, e) => { };
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                if (!process.WaitForExit(120000))
                {
                    try
                    {
                        process.Kill();
                    }
                    catch (InvalidOperationException)
                    {
                        // it ended in the meantime
                    }

                    error = "no answer within two minutes";
                    return false;
                }

                // waits until the output has been read completely
                process.WaitForExit();
                var output = text.ToString();

                if (process.ExitCode == 0 && File.Exists(file))
                {
                    return true;
                }

                error = "exit code " + process.ExitCode + (output.Trim().Length == 0 ? string.Empty : ": " + output.Trim());
                return false;
            }
        }

        /// <summary>The SIDs of the secedit text that belong to accounts of this computer, with their names: a catalog can name such an account only by its name.</summary>
        private static void ReadAccounts(ExportDocument export)
        {
            foreach (var sid in ExportDocument.LocalAccountCandidates(export.SecEdit))
            {
                try
                {
                    var account = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
                    var slash = account.IndexOf('\\');
                    if (slash > 0 && account.Substring(0, slash).Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase))
                    {
                        export.Accounts[sid] = account.Substring(slash + 1);
                    }
                }
                catch (Exception ex) when (ex is IdentityNotMappedException || ex is SystemException)
                {
                    // an account that cannot be looked up stays a SID
                }
            }
        }

        /// <summary>The Advanced Audit Policy of every subcategory (from Windows Vista on); Windows XP has only the nine categories in the secedit text.</summary>
        private static void ReadAuditPolicy(ExportDocument export)
        {
            if (Environment.OSVersion.Version.Major < 6)
            {
                return;
            }

            try
            {
                EnablePrivilege("SeSecurityPrivilege");
                IntPtr list;
                uint count;
                if (!Native.AuditEnumerateSubCategories(IntPtr.Zero, true, out list, out count))
                {
                    export.AuditPolicyError = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                    return;
                }

                var guids = new Guid[count];
                try
                {
                    var size = Marshal.SizeOf(typeof(Guid));
                    for (var i = 0; i < count; i++)
                    {
                        guids[i] = (Guid)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + (i * size)), typeof(Guid));
                    }
                }
                finally
                {
                    Native.AuditFree(list);
                }

                IntPtr policy;
                if (!Native.AuditQuerySystemPolicy(guids, count, out policy))
                {
                    export.AuditPolicyError = new Win32Exception(Marshal.GetLastWin32Error()).Message + " (administrator rights are required)";
                    return;
                }

                try
                {
                    var audit = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    var size = Marshal.SizeOf(typeof(Native.AuditPolicyInformation));
                    for (var i = 0; i < count; i++)
                    {
                        var info = (Native.AuditPolicyInformation)Marshal.PtrToStructure(new IntPtr(policy.ToInt64() + (i * size)), typeof(Native.AuditPolicyInformation));
                        // POLICY_AUDIT_EVENT_SUCCESS = 1, FAILURE = 2 (4 = none, 0 = not configured)
                        audit[info.AuditSubCategoryGuid.ToString().ToLowerInvariant()] = (int)(info.AuditingInformation & 3);
                    }

                    export.Audit = audit;
                }
                finally
                {
                    Native.AuditFree(policy);
                }
            }
            catch (Exception ex) when (ex is DllNotFoundException || ex is EntryPointNotFoundException || ex is Win32Exception)
            {
                export.AuditPolicyError = ex.Message;
            }
        }

        private static ReadValue ReadValue(RegistryKey hive, string key, string name)
        {
            try
            {
                using (var subKey = hive.OpenSubKey(key, false))
                {
                    var value = subKey == null ? null : subKey.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (value == null)
                    {
                        return null;
                    }

                    switch (subKey.GetValueKind(name))
                    {
                        case RegistryValueKind.DWord: return Shared.ReadValue.Dword(unchecked((uint)(int)value));
                        case RegistryValueKind.QWord: return Shared.ReadValue.Qword((long)value);
                        case RegistryValueKind.MultiString: return Shared.ReadValue.Multi((string[])value);
                        case RegistryValueKind.ExpandString: return Shared.ReadValue.String("REG_EXPAND_SZ", (string)value);
                        case RegistryValueKind.Binary: return Shared.ReadValue.String("REG_BINARY", BitConverter.ToString((byte[])value).Replace("-", string.Empty));
                        default: return Shared.ReadValue.String("REG_SZ", value.ToString());
                    }
                }
            }
            catch (Exception ex) when (ex is SecurityException || ex is UnauthorizedAccessException || ex is IOException || ex is ArgumentException)
            {
                return Shared.ReadValue.Failed(key + ": " + ex.Message);
            }
        }

        private static string Text(RegistryKey hive, string key, string name)
        {
            var value = ReadValue(hive, key, name);
            return value == null || value.Error != null ? null : value.Text;
        }

        private static void CreateProtectedFolder(string path)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var user = WindowsIdentity.GetCurrent().User;
            if (user != null)
            {
                security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            }

            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit,
                PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(path, security);
        }

        private static bool TryGetJoin(out string domain)
        {
            domain = string.Empty;
            var buffer = IntPtr.Zero;
            try
            {
                int status;
                // NetSetupDomainName = 3: joined to a domain; the DNS name comes from the network settings, the API returns the NetBIOS name
                if (Native.NetGetJoinInformation(null, out buffer, out status) != 0 || status != 3)
                {
                    return false;
                }

                var dns = IPGlobalProperties.GetIPGlobalProperties().DomainName;
                domain = string.IsNullOrEmpty(dns) ? Marshal.PtrToStringUni(buffer) ?? string.Empty : dns;
                return true;
            }
            catch (Exception ex) when (ex is DllNotFoundException || ex is EntryPointNotFoundException || ex is NetworkInformationException)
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
            IntPtr token;
            if (!Native.OpenProcessToken(Process.GetCurrentProcess().Handle, 0x20 | 0x08, out token))
            {
                return;
            }

            try
            {
                Native.Luid luid;
                if (Native.LookupPrivilegeValue(null, name, out luid))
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

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.U1)]
            public static extern bool AuditEnumerateSubCategories(IntPtr categoryGuid, [MarshalAs(UnmanagedType.U1)] bool retrieveAll, out IntPtr subCategories, out uint count);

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
            public static extern bool LookupPrivilegeValue(string system, string name, out Luid luid);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TokenPrivileges newState, uint bufferLength,
                IntPtr previous, IntPtr returnLength);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool CloseHandle(IntPtr handle);

            [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
            public static extern int NetGetJoinInformation(string server, out IntPtr name, out int status);

            [DllImport("netapi32.dll")]
            public static extern int NetApiBufferFree(IntPtr buffer);
        }
    }
}
