using System;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using ADSecurityScanner.Baseline.Legacy.Shared;

namespace ADSecurityScanner.Baseline.Legacy
{
    /// <summary>
    /// Legacy-Collector.exe: reads Windows XP, 7 or 8.1 and writes one export file, which the security-baseline-scanner assesses on another computer
    /// (<c>security-baseline-scanner --from-export &lt;file&gt; --benchmark cis-win7</c>). Exit codes: 0 done, 1 error, 2 invalid command line.
    /// </summary>
    internal static class Program
    {
        private static int Main(string[] args)
        {
            string output = null;
            for (var i = 0; i < args.Length; i++)
            {
                var arg = args[i].ToLowerInvariant();
                if (arg == "--help" || arg == "-h" || arg == "/?")
                {
                    Usage();
                    return 0;
                }

                if (arg == "--output" && i + 1 < args.Length)
                {
                    output = args[++i];
                    continue;
                }

                Console.Error.WriteLine("[ERROR] Unknown option or missing value: " + args[i]);
                Usage();
                return 2;
            }

            try
            {
                var version = VersionText();
                Console.WriteLine("Security Scanner - Legacy-Collector " + version);
                Console.WriteLine("Reads this computer for the security-baseline-scanner (Windows XP, 7, 8.1). Read only.");
                var list = CollectList.Parse(ReadList());
                var collector = new Collector();
                var export = collector.Collect(list, version);
                var path = Target(output, export.Hostname);
                File.WriteAllText(path, export.ToJson(), new UTF8Encoding(false));

                Console.WriteLine("Computer        : " + export.Hostname + (export.DomainJoined ? " (" + export.Domain + ")" : string.Empty));
                Console.WriteLine("Build           : " + export.Build + (export.Ubr.HasValue ? "." + export.Ubr.Value.ToString(CultureInfo.InvariantCulture) : string.Empty));
                Console.WriteLine("Registry        : " + collector.Read + " read, " + collector.NotFound + " not found, " + collector.Failed + " failed");
                Console.WriteLine("Security policy : " + (export.SecurityPolicyError ?? (export.SecurityPolicyWarning == null ? "read (merged)" : "read (local only)")));
                Console.WriteLine("Audit policy    : " + (export.AuditPolicyError ?? (export.Audit == null ? "categories of secedit (Windows XP)" : export.Audit.Count + " subcategories")));
                if (!export.Elevated)
                {
                    Console.Error.WriteLine("[WARNING] Not run as administrator: the security policy, the audit policy and some registry values cannot be read.");
                }

                Console.WriteLine();
                Console.WriteLine("Export written to " + path);
                Console.WriteLine("Assess it with: security-baseline-scanner --from-export \"" + Path.GetFileName(path) + "\"");
                Console.WriteLine("The file contains confidential information about this computer: store it encrypted and delete it after the assessment.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[ERROR] " + ex.Message);
                return 1;
            }
        }

        private static string VersionText()
        {
            var version = Assembly.GetExecutingAssembly().GetName().Version;
            return version.Major + "." + version.Minor + "." + Math.Max(0, version.Build);
        }

        private static string ReadList()
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("collect-list.txt"))
            {
                if (stream == null)
                {
                    throw new InvalidOperationException("The list of registry values is missing from the program.");
                }

                using (var reader = new StreamReader(stream, Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
        }

        /// <summary>The path of the export: the given file, or &lt;host&gt;-&lt;time&gt;-Export.json in the given folder or the current one.</summary>
        private static string Target(string output, string host)
        {
            var name = (string.IsNullOrEmpty(host) ? "computer" : host) + "-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-Export.json";
            if (string.IsNullOrEmpty(output))
            {
                return Path.Combine(Environment.CurrentDirectory, name);
            }

            if (Directory.Exists(output) || output.EndsWith("\\", StringComparison.Ordinal) || output.EndsWith("/", StringComparison.Ordinal))
            {
                Directory.CreateDirectory(output);
                return Path.Combine(output, name);
            }

            var folder = Path.GetDirectoryName(Path.GetFullPath(output));
            if (!string.IsNullOrEmpty(folder))
            {
                Directory.CreateDirectory(folder);
            }

            return output;
        }

        private static void Usage()
        {
            Console.WriteLine("Usage: Legacy-Collector.exe [--output <file or folder>]");
            Console.WriteLine("Reads the registry values of the archived CIS benchmarks (Windows XP, 7, 8.1), the security policy (secedit) and the audit policy,");
            Console.WriteLine("and writes them to <computer>-<time>-Export.json. Run it as administrator. It changes nothing on the computer.");
            Console.WriteLine("Assess the file on any computer: security-baseline-scanner --from-export <file> [--benchmark cis-winxp|cis-win7|cis-win81]");
        }
    }
}
