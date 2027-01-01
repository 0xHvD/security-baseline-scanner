using System.Reflection;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>The style sheets, scripts and fonts of the documents (<c>Rendering/Assets</c>, embedded). The documents need no network.</summary>
internal static class DocumentAssets
{
    private static readonly Assembly Own = typeof(DocumentAssets).Assembly;

    /// <summary>The asset as text; <paramref name="assembly"/> is the assembly of the scanner for the files of its module.</summary>
    public static string Text(string name, Assembly? assembly = null)
    {
        using var reader = new StreamReader(new MemoryStream(Bytes(name, assembly ?? Own)));
        return reader.ReadToEnd();
    }

    /// <summary>A style sheet with the fonts in it.</summary>
    public static string StyleSheet(string name) => Text(name)
        .Replace("{{FONT400}}", Convert.ToBase64String(Bytes("dm-mono-400.woff2", Own)))
        .Replace("{{FONT500}}", Convert.ToBase64String(Bytes("dm-mono-500.woff2", Own)));

    private static byte[] Bytes(string name, Assembly assembly)
    {
        using var stream = assembly.GetManifestResourceStream("assets/" + name) ?? throw new InvalidOperationException($"The report asset {name} is missing.");
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    }
}
