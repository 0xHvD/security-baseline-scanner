using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Baseline.Core.Cli;

/// <summary>
/// The logo that opens the interactive start of the security-baseline-scanner: the name of the tool in large letters. The ad-security-scanner has
/// its own (<c>StartBanner</c>); both frames are equally wide. <see cref="PrepareConsole"/> says whether the console can show it, otherwise a plain ASCII heading is written.
/// </summary>
public static class BaselineBanner
{
    private const int Width = 88;

    private static readonly string[] Art =
    {
        "  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗                        ",
        "  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝                        ",
        "  ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝                         ",
        "  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝                          ",
        "  ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║                           ",
        "  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝                           ",
        "  ██████╗  █████╗ ███████╗███████╗██╗     ██╗███╗   ██╗███████╗       ▄▄▄▄▄▄▄▄▄▄▄▄▄▄    ",
        "  ██╔══██╗██╔══██╗██╔════╝██╔════╝██║     ██║████╗  ██║██╔════╝       █         ▄▀ █    ",
        "  ██████╔╝███████║███████╗█████╗  ██║     ██║██╔██╗ ██║█████╗         █  ▀▄   ▄▀   █    ",
        "  ██╔══██╗██╔══██║╚════██║██╔══╝  ██║     ██║██║╚██╗██║██╔══╝         █    ▀▄▀     █    ",
        "  ██████╔╝██║  ██║███████║███████╗███████╗██║██║ ╚████║███████╗       ▀▀▀▀▀▀██▀▀▀▀▀▀    ",
        "  ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝╚═╝╚═╝  ╚═══╝╚══════╝           ▄▄██▄▄        ",
        "  ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗                           ",
        "  ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗                          ",
        "  ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝                          ",
        "  ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗                          ",
        "  ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║                          ",
        "  ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝                          ",
    };

    /// <summary>
    /// Switches the console to UTF-8. Call it <b>before</b> getting <see cref="Console.Out"/>: a writer taken earlier keeps the old code page and the frame
    /// shows as question marks. Returns <c>false</c> when the banner has to be plain ASCII: the output is redirected, the encoding cannot be set, or the
    /// variable <c>ADSECSCAN_ASCII</c> is set (for a console font without the block characters).
    /// </summary>
    public static bool PrepareConsole()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ADSECSCAN_ASCII")) || Console.IsOutputRedirected)
        {
            return false;
        }

        try
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            return true;
        }
        catch (Exception ex) when (ex is IOException or System.Security.SecurityException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Writes the name of the tool, the name and version of the project and the title of the check.</summary>
    public static void Write(TextWriter output, string title, bool unicode = true)
    {
        var project = ToolInfo.Product + " " + ToolInfo.Version();
        output.WriteLine();
        if (unicode)
        {
            var bar = new string('═', Width);
            output.WriteLine("╔" + bar + "╗");
            output.WriteLine(Row(string.Empty));
            foreach (var line in Art)
            {
                output.WriteLine(Row(line));
            }

            output.WriteLine(Row(string.Empty));
            output.WriteLine(Row((ToolInfo.BaselineName + "  ·  " + project + "  ").PadLeft(Width)));
            output.WriteLine("╠" + bar + "╣");
            output.WriteLine(Row(Center("«  Checking this computer against a security baseline  »")));
            output.WriteLine(Row(Center("░▒▓█ Registry · Policies · User rights · Auditing · Firewall █▓▒░")));
            output.WriteLine("╠" + bar + "╣");
            output.WriteLine(Row(Center(title)));
            output.WriteLine("╚" + bar + "╝");
        }
        else
        {
            var heading = "   " + ToolInfo.BaselineName + "  |  " + title + "  |  " + project;
            output.WriteLine(heading);
            output.WriteLine("   " + new string('=', heading.Length - 3));
        }

        output.WriteLine();
    }

    private static string Row(string text) => "║" + text.PadRight(Width) + "║";

    private static string Center(string text) => text.Length >= Width ? text : new string(' ', (Width - text.Length) / 2) + text;
}
