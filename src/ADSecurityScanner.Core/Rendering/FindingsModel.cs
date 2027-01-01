using System.Globalization;
using System.Text.Json;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>The order in which lists show the display statuses and the severities.</summary>
internal static class Ranks
{
    /// <summary>The most urgent display status first.</summary>
    private static readonly string[] Statuses =
        { DisplayStatus.Fail, DisplayStatus.Accepted, DisplayStatus.Manual, DisplayStatus.NotAssessable, DisplayStatus.NotApplicable, DisplayStatus.Pass };

    public static readonly IReadOnlyList<string> Severities = new[] { "critical", "high", "medium", "low", "info" };

    public static int OfStatus(string status) => Array.IndexOf(Statuses, status) is >= 0 and var index ? index : Statuses.Length;

    /// <summary>critical 4 ... info 0.</summary>
    public static int OfSeverity(string severity) => Severities.ToList().IndexOf(severity) is >= 0 and var index ? Severities.Count - 1 - index : 0;
}

/// <summary>Numbers inside an id are compared as numbers: 1.2 comes before 1.10.</summary>
internal sealed class NaturalOrder : IComparer<string>
{
    public static readonly NaturalOrder Instance = new();

    private static readonly System.Text.RegularExpressions.Regex Parts = new("([0-9]+)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public int Compare(string? x, string? y)
    {
        var a = Parts.Split(x ?? string.Empty);
        var b = Parts.Split(y ?? string.Empty);
        for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            // Split with a capturing group alternates text (even index) and digits (odd index)
            var c = i % 2 == 1
                ? System.Numerics.BigInteger.Parse(a[i], CultureInfo.InvariantCulture).CompareTo(System.Numerics.BigInteger.Parse(b[i], CultureInfo.InvariantCulture))
                : string.CompareOrdinal(a[i].ToUpperInvariant(), b[i].ToUpperInvariant());
            if (c != 0)
            {
                return c;
            }
        }

        return a.Length.CompareTo(b.Length);
    }
}

/// <summary>The number of entries by display status, with the names of the file (total, pass, fail, accepted ...).</summary>
internal sealed class Counts
{
    private readonly JsonElement _counts;

    public Counts(JsonElement counts) => _counts = counts;

    public int this[string name] => _counts.Int(name) ?? 0;

    public int Total => this["total"];

    /// <summary>Accepted, to review by hand, not assessable or not applicable.</summary>
    public int Other => this[DisplayStatus.Accepted] + this[DisplayStatus.Manual] + this[DisplayStatus.NotAssessable] + this[DisplayStatus.NotApplicable];
}

internal sealed record Rating(int? Score, string Grade, Counts Counts, IReadOnlyDictionary<string, int> FailBySeverity, JsonElement Json)
{
    /// <summary>The score as the documents show it: <c>null</c> when there is none or too little could be assessed for a grade.</summary>
    public int? ShownScore => Grade == "N/A" ? null : Score;

    /// <summary>The value of an entry of <c>rating.secondary</c>; undefined when the file has none.</summary>
    public JsonElement Secondary(string key) => Json.Objs("secondary").FirstOrDefault(s => s.Str("key") == key).Get("value");

    public static Rating Of(JsonElement json) => new(
        json.Int("score"),
        json.Str("grade") is { Length: > 0 } grade ? grade : "N/A",
        new Counts(json.Obj("counts")),
        Ranks.Severities.ToDictionary(s => s, s => json.Obj("failBySeverity").Int(s) ?? 0),
        json);
}

internal sealed record ReviewItem(string Id, string Title, string Text);

internal sealed record Area(string Id, string Title, string ShortTitle, string Summary, string Status, int? Score, string? Grade, Counts Counts,
    IReadOnlyList<string> ItemIds, IReadOnlyList<ReviewItem> ManualReview, JsonElement Json)
{
    /// <summary>The class of the status square: an area that was not assessed is shown like an entry that is not assessable.</summary>
    public string StatusCss => Status is DisplayStatus.Pass or DisplayStatus.Fail ? Status : DisplayStatus.NotAssessable;

    public static Area Of(JsonElement a) => new(
        a.Str("id"), a.Str("title"), a.Str("shortTitle") is { Length: > 0 } shortTitle ? shortTitle : a.Str("title"), a.Str("summary"), a.Str("status"),
        a.Int("score"), a.Str("grade") is { Length: > 0 } grade ? grade : null, new Counts(a.Obj("counts")), a.Strings("itemIds"),
        a.Objs("manualReview").Where(m => m.Str("title").Length > 0).Select(m => new ReviewItem(m.Str("id"), m.Str("title"), m.Str("text"))).ToList(), a);
}

/// <summary>A work package; <c>Gpo</c> is the Group Policy object of a package of the security-baseline-scanner.</summary>
internal sealed record WorkPackage(string Id, string Title, string Goal, string Owner, string Effort, int Fail, int Objects, int? ScoreBefore, int? ScoreAfter,
    IReadOnlyList<string> ItemIds, JsonElement Gpo);

internal sealed record PlanPhase(int Number, string Title, string When, int? ScoreAfter, IReadOnlyList<WorkPackage> Packages);

/// <summary>A note of the scanner on a group of entries.</summary>
internal sealed record GroupNote(string Key, string Text, IReadOnlyList<string> Ids, int? Count);

/// <summary>One entry: a check (ad-security-scanner) or a setting (security-baseline-scanner).</summary>
internal sealed record Item(string Id, string Title, string Area, IReadOnlyList<string> Areas, string Severity, string Status, string DisplayStatus,
    string Summary, string Recommendation, IReadOnlyList<string> Controls, JsonElement Data)
{
    public int SeverityRank => Ranks.OfSeverity(Severity);

    public static Item Of(JsonElement i)
    {
        var kind = i.Str("kind") is { Length: > 0 } k ? k : i.Obj("setting").IsObject() ? "setting" : "check";
        // the status becomes a CSS class of the documents: only the values of the format are taken
        var display = i.Str("displayStatus");
        return new Item(i.Str("id"), i.Str("title"), i.Str("area"), i.Strings("areas"),
            (i.Str("severity") is { Length: > 0 } severity ? severity : "low").ToLowerInvariant(), i.Str("status"),
            Reporting.DisplayStatus.All.Contains(display) ? display : Reporting.DisplayStatus.NotAssessable,
            i.Str("summary"), i.Str("recommendation"), i.Strings("controls"), i.Obj(kind));
    }
}

/// <summary>An application checked next to the baseline of the operating system (<c>applicationBaselines</c>); its entries are not part of the items of the document.</summary>
internal sealed record CheckedApplication(string Id, string Title, string Text, JsonElement Installation, bool Assessed, JsonElement Baseline, Rating? Rating,
    IReadOnlyList<Area> Areas, IReadOnlyList<Item> Items)
{
    /// <summary>The areas of the Office benchmark are its products (Microsoft Excel ...); those of other benchmarks are sections.</summary>
    public bool AreasAreProducts => Id == "microsoft-office";
}

/// <summary>The texts of the scanner in the language of the file (<c>reportContent</c>). The documents show them; the renderer adds only the labels of its own layout.</summary>
internal sealed class ContentTexts
{
    private readonly JsonElement _json;

    public ContentTexts(JsonElement json)
    {
        _json = json;
        var method = json.Obj("method");
        MethodTitle = method.Text("title");
        Steps = method.Objs("steps").Select(s => (s.Text("title"), s.Text("text"))).ToList();
        Scale = method.Objs("scale").Where(s => s.Text("status").Length > 0).Select(s => (s.Text("status"), s.Text("label"), s.Text("text"))).ToList();
        Notes = Trimmed(method, "notes");
        Identifiers = method.Objs("identifiers").Select(r => (r.Text("id"), r.Text("meaning"))).ToList();
        IdentifierNotes = Trimmed(method, "identifierNotes");
    }

    /// <summary>A text of the top level, for example <c>claim</c>; empty when the file has none.</summary>
    public string this[string name] => _json.Text(name);

    public string UnratedLabel => _json.Obj("unrated").Text("label");

    public string UnratedTip => _json.Obj("unrated").Text("tip");

    /// <summary>The note on a check that could be assessed only in parts.</summary>
    public string PartialNote => _json.Obj("assessmentNotes").Text("partial");

    public string MethodTitle { get; }

    public IReadOnlyList<(string Title, string Text)> Steps { get; }

    public IReadOnlyList<(string Status, string Label, string Text)> Scale { get; }

    public IReadOnlyList<string> Notes { get; }

    public IReadOnlyList<(string Id, string Meaning)> Identifiers { get; }

    public IReadOnlyList<string> IdentifierNotes { get; }

    /// <summary>A text of a group of texts, for example <c>attackPaths.lead</c> or <c>roles.memberServer</c>.</summary>
    public string Of(string group, string name) => _json.Obj(group).Text(name);

    /// <summary>The label and the meaning of a kind of implementation (security-baseline-scanner).</summary>
    public (string Label, string Text) ImplementationKind(string kind)
    {
        var entry = _json.Obj("implementationKinds").Obj(kind);
        return (entry.Text("label") is { Length: > 0 } label ? label : kind, entry.Text("text"));
    }

    public string ScaleLabel(string status) => Scale.FirstOrDefault(s => s.Status == status).Label ?? string.Empty;

    private static IReadOnlyList<string> Trimmed(JsonElement e, string name) => e.Strings(name).Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
}

/// <summary>One findings file of format 4.0, read completely. The report, the appendix and the dashboard are drawn from this model only.</summary>
internal sealed class FindingsModel
{
    private readonly Dictionary<string, Item> _byId = new(StringComparer.OrdinalIgnoreCase);

    /// <exception cref="InvalidDataException">The file is not a findings file of format 4.0.</exception>
    public FindingsModel(string json)
    {
        Source = json;
        JsonElement root;
        try
        {
            using var document = JsonDocument.Parse(json);
            root = document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The findings file is not valid JSON: {ex.Message}", ex);
        }

        var meta = root.Obj("metadata");
        if (!meta.Str("schemaVersion").StartsWith("4.", StringComparison.Ordinal) || !root.Get("items").IsArray())
        {
            throw new InvalidDataException("The file is not a findings file of format 4.0.");
        }

        var tool = meta.Obj("tool");
        var target = meta.Obj("target");
        Kind = meta.Str("documentKind");
        Product = tool.Str("product");
        ToolName = tool.Str("name");
        ToolVersion = tool.Str("version") is { Length: > 0 } version ? version : "unknown";
        ProfileTitle = meta.Str("profileTitle") is { Length: > 0 } profileTitle ? profileTitle : meta.Str("reportTitle");
        Title = meta.Str("reportTitle") is { Length: > 0 } title ? title : ProfileTitle;
        Profile = meta.Str("profile");
        German = meta.Str("language").Equals("de", StringComparison.OrdinalIgnoreCase);
        CompletedAt = DateTimeOffset.TryParse(meta.Str("completedAt"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var completed)
            ? completed
            : throw new InvalidDataException($"'metadata.completedAt' is not a valid date: '{meta.Str("completedAt")}'.");
        Simulation = meta.IsTrue("simulation");
        Anonymized = meta.IsTrue("anonymized");
        TargetName = target.Str("name");
        TargetDomain = target.Str("domain");
        ManagementSummary = root.Obj("managementSummary").Str("text");
        Rating = Rating.Of(root.Obj("rating"));
        CollectionWarnings = root.Obj("collection").Strings("warnings");
        Limitations = root.Obj("collection").Objs("limitations").Where(x => x.Str("text").Length > 0).Select(x => (x.Str("key"), x.Str("text"), x.Str("banner"))).ToList();
        Content = new ContentTexts(root.Obj("reportContent"));
        Areas = root.Objs("areas").Select(Area.Of).ToList();
        var plan = root.Obj("actionPlan");
        ScoreNow = plan.Int("scoreNow");
        PlanNote = plan.Str("note");
        Phases = plan.Objs("phases").Select(p => new PlanPhase(p.Int("number") ?? 0, p.Str("title"), p.Str("when"), p.Int("scoreAfter"),
            p.Objs("packages").Select(k => new WorkPackage(k.Str("id"), k.Str("title"), k.Str("goal"), k.Str("owner"), k.Str("effort"), k.Int("fail") ?? 0,
                k.Int("objects") ?? 0, k.Int("scoreBefore"), k.Int("scoreAfter"), k.Strings("itemIds"), k.Obj("gpo"))).ToList())).ToList();
        Notes = root.Objs("notes").Where(n => n.Str("text").Length > 0).Select(n => new GroupNote(n.Str("key"), n.Str("text"), n.Strings("ids"), n.Int("count"))).ToList();
        Items = root.Objs("items").Select(Item.Of).ToList();
        ScannerData = root.Obj("scannerData");
        Applications = root.Objs("applicationBaselines").Where(a => a.Str("id").Length > 0).Select(a => new CheckedApplication(
            a.Str("id"), a.Str("title") is { Length: > 0 } name ? name : a.Str("id"), a.Str("text"), a.Obj("installation"), a.IsTrue("assessed"), a.Obj("baseline"),
            a.Obj("rating").IsObject() ? Rating.Of(a.Obj("rating")) : null, a.Objs("areas").Select(Area.Of).ToList(), a.Objs("items").Select(Item.Of).ToList())).ToList();
        foreach (var item in Items)
        {
            _byId.TryAdd(item.Id, item);
        }
    }

    /// <summary>The findings file as read.</summary>
    public string Source { get; }

    public string Kind { get; }

    public string Product { get; }

    public string ToolName { get; }

    public string ToolVersion { get; }

    public string Title { get; }

    public string ProfileTitle { get; }

    public string Profile { get; }

    public bool German { get; }

    public DateTimeOffset CompletedAt { get; }

    public bool Simulation { get; }

    public bool Anonymized { get; }

    public string TargetName { get; }

    public string TargetDomain { get; }

    public string ManagementSummary { get; }

    public Rating Rating { get; }

    public IReadOnlyList<string> CollectionWarnings { get; }

    /// <summary>The limits of the run as a whole: the text and the short form of the dashboard banner.</summary>
    public IReadOnlyList<(string Key, string Text, string Banner)> Limitations { get; }

    public ContentTexts Content { get; }

    public IReadOnlyList<Area> Areas { get; }

    public int? ScoreNow { get; }

    public string PlanNote { get; }

    public IReadOnlyList<PlanPhase> Phases { get; }

    public IReadOnlyList<GroupNote> Notes { get; }

    public IReadOnlyList<Item> Items { get; }

    /// <summary>The part of the file that only one scanner writes; only the module of that scanner reads it.</summary>
    public JsonElement ScannerData { get; }

    public IReadOnlyList<CheckedApplication> Applications { get; }

    /// <summary>The tool and its version, for example "ad-security-scanner v1.0.0".</summary>
    public string ToolLabel => $"{ToolName} {ToolVersion}".Trim();

    public Item? Find(string id) => _byId.GetValueOrDefault(id);

    public string LimitationText(string key) => Limitations.FirstOrDefault(x => x.Key == key).Text ?? string.Empty;

    /// <summary>The label of the scanner for its own status, else the label of the display status in the scale.</summary>
    public string StatusLabel(Item item) =>
        Content.Of("statusLabels", item.Status) is { Length: > 0 } own ? own
        : Content.ScaleLabel(item.DisplayStatus) is { Length: > 0 } label ? label : item.DisplayStatus;
}
