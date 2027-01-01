using System.Text.Json;
using ADSecurityScanner.Core.Reporting;
using static ADSecurityScanner.Core.Rendering.HtmlText;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>
/// The interactive dashboard: one self-contained HTML file. The results are embedded as JSON (already translated); <c>Assets/dashboard.js</c> draws the
/// common views in the browser and the script of the module (<c>dashboard-ad.js</c> or <c>dashboard-baseline.js</c>) the views of its scanner. This class
/// builds the common part of the model; the derived class of the scanner adds its own. The names of the fields are those the scripts read.
/// </summary>
internal abstract class DashboardRenderer
{
    private readonly Dictionary<string, string> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<object> _groupNotes = new();
    private readonly HashSet<string> _knownAreas;

    protected DashboardRenderer(FindingsModel document, DocumentOptions options)
    {
        Doc = document;
        Options = options;
        _knownAreas = document.Areas.Select(a => a.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var note in document.Notes.Where(n => n.Ids.Count > 0))
        {
            var key = $"g{_groupNotes.Count + 1}";
            _groupNotes.Add(new { key, ids = note.Ids, text = note.Text });
            foreach (var id in note.Ids)
            {
                _groups.TryAdd(id, key);
            }
        }
    }

    protected FindingsModel Doc { get; }

    protected DocumentOptions Options { get; }

    protected ContentTexts Content => Doc.Content;

    // ---------------------------------------------------------------- what the scanner decides

    /// <summary>The style sheet of the module, empty when it has none.</summary>
    protected virtual string ModuleCss => string.Empty;

    protected abstract string ModuleScript { get; }

    /// <summary>The route of the list of all entries.</summary>
    protected abstract string ItemsRoute { get; }

    /// <summary>The chart of the scores per area: "radar" (index 0-100) or "bars" (percent).</summary>
    protected abstract string AreaChart { get; }

    /// <summary>The statuses the status split always shows, also when no entry has them.</summary>
    protected abstract IReadOnlyList<string> AlwaysShown { get; }

    /// <summary>The action plan says how the score would change with every package.</summary>
    protected virtual bool ShowForecast => true;

    /// <summary>Lists show the code of an area before its short title.</summary>
    protected virtual bool ListAreaCodes => false;

    protected abstract IReadOnlyList<string> Severities { get; }

    protected abstract string Domain();

    protected abstract string Context();

    protected abstract string ContextLine();

    protected virtual void AddMeta(Dictionary<string, object?> meta)
    {
    }

    protected abstract void AddPosture(Dictionary<string, object?> posture);

    protected abstract string AreaCode(Area area);

    protected abstract void AddArea(Dictionary<string, object?> model, Area area);

    protected virtual string ItemTitle(Item item) => item.Title;

    protected abstract void AddItem(Dictionary<string, object?> model, Item item);

    protected virtual void AddPackage(Dictionary<string, object?> model, WorkPackage package)
    {
    }

    protected abstract IEnumerable<object> Kpis();

    protected abstract IEnumerable<(string Key, string? Value)> RunInfo();

    protected abstract void AddModel(Dictionary<string, object?> model, IReadOnlyList<Item> items);

    // ---------------------------------------------------------------- helpers

    protected string L(string german, string english) => Doc.German ? german : english;

    protected static string Or(string text, string fallback) => text.Length > 0 ? text : fallback;

    protected string Customer => Blank(Options.Customer) ? Doc.TargetName : Options.Customer!;

    protected string? Author => Blank(Options.Author) ? null : Options.Author;

    protected string StatusLabel(string status) => Or(Content.ScaleLabel(status), status);

    protected static IEnumerable<Item> Sorted(IEnumerable<Item> items) => items
        .OrderBy(i => Ranks.OfStatus(i.DisplayStatus))
        .ThenByDescending(i => i.SeverityRank)
        .ThenBy(i => i.Id, NaturalOrder.Instance);

    protected static object Kpi(string label, int value, string href, bool crit = false) => new { label, value, href, crit };

    protected string ItemsHref(string query = "") => $"#/{ItemsRoute}{(query.Length > 0 ? "?" + query : string.Empty)}";

    protected static void AddCounts(Dictionary<string, object?> model, Counts counts)
    {
        foreach (var status in DisplayStatus.All)
        {
            model[status] = counts[status];
        }
    }

    protected static int Assessed(Counts c) => c[DisplayStatus.Pass] + c[DisplayStatus.Fail] + c[DisplayStatus.Accepted];

    protected static string ShownGrade(Rating rating) => rating.Grade == "N/A" ? "–" : rating.Grade;

    /// <summary>Every entry once, the most urgent first; the members of a note on a group stand together.</summary>
    private List<Item> OrderedItems()
    {
        var sorted = Sorted(Doc.Items.DistinctBy(i => i.Id.ToUpperInvariant())).ToList();
        var result = new List<Item>();
        var placed = new HashSet<string>();
        foreach (var item in sorted)
        {
            if (!_groups.TryGetValue(item.Id, out var key))
            {
                result.Add(item);
            }
            else if (placed.Add(key))
            {
                result.AddRange(sorted.Where(x => _groups.GetValueOrDefault(x.Id) == key).OrderBy(x => x.Id, NaturalOrder.Instance));
            }
        }

        return result;
    }

    // ---------------------------------------------------------------- document

    /// <summary>The dashboard as an HTML document.</summary>
    public string Render()
    {
        var data = ScriptJson(Model());
        var noscript = L("Das Dashboard benötigt JavaScript. Die Markdown-Datei (.md) enthält dieselben Ergebnisse.",
            "The dashboard needs JavaScript. The Markdown file (.md) contains the same results.");
        return string.Concat(
            $"""<!doctype html><html lang="{(Doc.German ? "de" : "en")}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light">""",
            $"<title>{Esc($"{Doc.Title} · Dashboard · {Customer}")}</title><style>",
            DocumentAssets.StyleSheet("dashboard.css"), ModuleCss.Length > 0 ? "\n" + ModuleCss : string.Empty,
            $"""</style></head><body><noscript><p class="noscript">{noscript}</p></noscript><div id="app"></div><script type="application/json" id="dashboard-data">""",
            data, "</script><script>",
            // the export library, the module of the scanner (it registers its hooks), then the common script that draws the views
            DocumentAssets.Text("dashboard-export.js"), "\n", ModuleScript, "\n", DocumentAssets.Text("dashboard.js"),
            "</script></body></html>");
    }

    /// <summary>The content of the dashboard as Markdown for other programs.</summary>
    public string RenderMarkdown() => DashboardMarkdown.Render(JsonSerializer.SerializeToElement(Model()));

    private Dictionary<string, object?> Model()
    {
        var items = OrderedItems();
        var counts = Doc.Rating.Counts;
        var model = new Dictionary<string, object?>
        {
            ["kind"] = Doc.Kind,
            ["itemsRoute"] = ItemsRoute,
            ["areaChart"] = AreaChart,
            ["listAreaCodes"] = ListAreaCodes,
            ["meta"] = Meta(),
            ["posture"] = Posture(),
            ["summary"] = Doc.ManagementSummary,
            ["labels"] = Labels(),
            ["statusLabels"] = DisplayStatus.All.ToDictionary(s => s, StatusLabel),
            ["statusShown"] = new[] { "fail", "manual", "pass", "accepted", "notAssessable", "notApplicable" }.Where(s => AlwaysShown.Contains(s) || counts[s] > 0),
            ["severities"] = Severities,
            ["unrated"] = new { label = Content.UnratedLabel, tip = Content.UnratedTip },
            ["kpis"] = Kpis(),
            ["areas"] = Doc.Areas.Select(AreaModel),
            ["items"] = items.Select(ItemModel),
            ["groups"] = _groupNotes,
            ["manualReview"] = Doc.Areas.SelectMany(a => a.ManualReview.Select((m, index) => new { id = m.Id, area = a.Id, index, title = m.Title, text = m.Text })),
            ["plan"] = Plan(),
            ["banners"] = Doc.Limitations.Select(x => x.Banner).Where(x => x.Length > 0),
            ["notes"] = Doc.Limitations.Select(x => x.Text).Concat(Doc.CollectionWarnings.Take(50)),
            ["method"] = new
            {
                title = Content.MethodTitle,
                steps = Content.Steps.Select(s => new[] { s.Title, s.Text }),
                notes = Content.Notes.Append(L("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.",
                    "The results reflect the state at the time of collection and are confidential.")),
                identifiers = Content.Identifiers.Select(r => new[] { r.Id, r.Meaning }),
                identifierNotes = Content.IdentifierNotes
            },
            ["scale"] = Content.Scale.Select(e => new[] { e.Status, Or(e.Label, StatusLabel(e.Status)), e.Text }),
            ["runInfo"] = RunInfo().Where(x => !string.IsNullOrEmpty(x.Value)).Select(x => new[] { x.Key, x.Value })
        };
        AddModel(model, items);
        return model;
    }

    private Dictionary<string, object?> Meta()
    {
        var profile = Doc.Profile;
        var meta = new Dictionary<string, object?>
        {
            ["product"] = Doc.Product,
            ["tool"] = Doc.ToolName,
            ["toolVersion"] = Doc.ToolVersion,
            ["title"] = Doc.Title,
            ["subject"] = Content["subject"],
            // the key of the profile (exports, storage of the manual review); the names shown come from the scanner
            ["profile"] = profile.Length > 0 ? profile[..1].ToUpperInvariant() + profile[1..].ToLowerInvariant() : Content["profile"],
            ["badge"] = Content["badge"],
            ["filePrefix"] = Content["filePrefix"],
            ["profileTitle"] = Doc.ProfileTitle,
            ["customer"] = Customer,
            ["domain"] = Domain(),
            ["context"] = Context(),
            ["contextLine"] = ContextLine(),
            ["date"] = DateLong(Doc.CompletedAt, Doc.German),
            ["author"] = Author,
            ["mode"] = Content["mode"],
            ["version"] = Doc.ToolLabel,
            ["language"] = Doc.German ? "de" : "en",
            ["simulated"] = Doc.Simulation,
            ["anonymized"] = Doc.Anonymized
        };
        AddMeta(meta);
        return meta;
    }

    private Dictionary<string, object?> Posture()
    {
        var rating = Doc.Rating;
        var posture = new Dictionary<string, object?>
        {
            ["index"] = rating.ShownScore,
            ["grade"] = ShownGrade(rating),
            ["total"] = rating.Counts.Total,
            ["assessed"] = Assessed(rating.Counts)
        };
        AddCounts(posture, rating.Counts);
        posture["other"] = rating.Counts.Other;
        posture["failBySeverity"] = rating.FailBySeverity;
        AddPosture(posture);
        return posture;
    }

    private Dictionary<string, object?> AreaModel(Area area)
    {
        var model = new Dictionary<string, object?>
        {
            ["id"] = area.Id,
            ["code"] = AreaCode(area),
            ["title"] = area.Title,
            ["short"] = area.ShortTitle,
            ["summary"] = area.Summary,
            ["status"] = area.StatusCss,
            ["index"] = area.Score,
            ["grade"] = area.Grade ?? "–",
            ["total"] = area.Counts.Total,
            ["assessed"] = Assessed(area.Counts)
        };
        AddCounts(model, area.Counts);
        model["other"] = area.Counts.Other;
        model["itemIds"] = area.ItemIds;
        model["review"] = area.ManualReview.Select(m => m.Id);
        AddArea(model, area);
        return model;
    }

    protected Dictionary<string, object?> ItemModel(Item item)
    {
        var area = _knownAreas.Contains(item.Area) ? item.Area : string.Empty;
        var areas = (item.Areas.Count > 0 ? item.Areas : new[] { item.Area }).Where(_knownAreas.Contains).ToList();
        var model = new Dictionary<string, object?>
        {
            ["id"] = item.Id,
            ["title"] = ItemTitle(item),
            ["area"] = area,
            ["areas"] = areas.Count > 0 || area.Length == 0 ? areas : new List<string> { area },
            ["status"] = item.DisplayStatus,
            // the status of the scanner (Warning, Deviates, NotConfigured ...): a filter of its own, never a class
            ["raw"] = item.Status,
            ["label"] = Doc.StatusLabel(item),
            ["severity"] = item.Severity,
            ["severityRank"] = item.SeverityRank,
            ["summary"] = item.Summary
        };
        if (_groups.TryGetValue(item.Id, out var key))
        {
            model["group"] = key;
        }

        AddItem(model, item);
        return model;
    }

    private object Plan()
    {
        var phases = Doc.Phases.Where(p => p.Packages.Count > 0).ToList();
        var scores = phases.SelectMany(p => p.Packages).SelectMany(k => new[] { k.ScoreBefore, k.ScoreAfter }).Prepend(Doc.ScoreNow);
        return new
        {
            scoreNow = Doc.ScoreNow,
            forecast = ShowForecast,
            scoreAfter = !ShowForecast ? null : phases.Count > 0 ? phases[^1].ScoreAfter : Doc.ScoreNow,
            // the course of the score: only when every package has a score before and after
            course = ShowForecast && phases.Count > 0 && scores.All(s => s is not null),
            note = ShowForecast ? Doc.PlanNote : string.Empty,
            phases = phases.Select(p => new
            {
                number = p.Number,
                title = p.Title,
                when = p.When,
                scoreAfter = ShowForecast ? p.ScoreAfter : null,
                packages = p.Packages.Select((k, n) => PackageModel(p, n + 1, k))
            })
        };
    }

    private Dictionary<string, object?> PackageModel(PlanPhase phase, int number, WorkPackage k)
    {
        var model = new Dictionary<string, object?>
        {
            ["id"] = k.Id,
            ["no"] = $"{phase.Number}.{number}",
            ["title"] = k.Title,
            ["goal"] = k.Goal,
            ["owner"] = k.Owner,
            ["effort"] = k.Effort switch
            {
                "quick" => L("Kurzfristig (Stunden–Tage)", "Quick (hours–days)"),
                "medium" => L("Mittel (Tage–Wochen)", "Medium (days–weeks)"),
                "project" => L("Projekt (Wochen–Monate)", "Project (weeks–months)"),
                _ => string.Empty
            },
            ["fail"] = k.Fail,
            ["objects"] = k.Objects,
            ["scoreBefore"] = ShowForecast ? k.ScoreBefore : null,
            ["scoreAfter"] = ShowForecast ? k.ScoreAfter : null,
            ["items"] = k.ItemIds,
            // the Group Policy object of a package (security-baseline-scanner)
            ["gpo"] = k.Gpo.IsObject() ? new { name = k.Gpo.Str("name"), id = k.Gpo.Str("id"), link = k.Gpo.Str("link") } : null
        };
        AddPackage(model, k);
        return model;
    }

    /// <summary>The texts of the user interface in the language of the document; the scanner adds and replaces its own words.</summary>
    protected virtual Dictionary<string, string> Labels()
    {
        var labels = new Dictionary<string, string>();
        labels["navOverview"] = L("Übersicht", "Overview");
        labels["navPlan"] = L("Maßnahmenplan", "Action plan");
        labels["navManual"] = L("Manuelle Prüfpunkte", "Manual review");
        labels["navMethod"] = L("Methodik & Info", "Method & info");
        labels["menu"] = L("Menü", "Menu");
        labels["confidential"] = L("Vertraulich", "Confidential");
        labels["managementSummary"] = "Management Summary";
        labels["grade"] = L("Note", "Grade");
        labels["index"] = "Index";
        labels["assessed"] = L("Bewertet", "Assessed");
        labels["showAll"] = L("Alle anzeigen", "Show all");
        labels["sevCritical"] = L("Kritisch", "Critical");
        labels["sevHigh"] = L("Hoch", "High");
        labels["sevMedium"] = L("Mittel", "Medium");
        labels["sevLow"] = L("Niedrig", "Low");
        labels["sevInfo"] = "Info";
        labels["severity"] = L("Schwere", "Severity");
        labels["status"] = "Status";
        labels["title"] = L("Titel", "Title");
        labels["allSeverities"] = L("Alle Schweregrade", "All severities");
        labels["resetFilters"] = L("Filter zurücksetzen", "Reset filters");
        labels["ofTotal"] = L("von", "of");
        labels["entries"] = L("Einträge", "Entries");
        labels["export"] = L("Export", "Export");
        labels["close"] = L("Schließen", "Close");
        labels["copy"] = L("Kopieren", "Copy");
        labels["copied"] = L("Kopiert", "Copied");
        labels["alsoIn"] = L("Auch relevant für", "Also relevant for");
        labels["recommendation"] = L("Empfehlung", "Recommendation");
        labels["statusSplit"] = L("Status aller Checks", "Status of all checks");
        labels["tableView"] = L("Als Tabelle", "As table");
        labels["chartView"] = L("Als Grafik", "As chart");
        labels["planTitle"] = Or(Content["planTitle"], L("Maßnahmenplan", "Action plan"));
        labels["planLead"] = Content["planLead"];
        labels["packages"] = L("Arbeitspakete", "Work packages");
        labels["package"] = L("Arbeitspaket", "Work package");
        labels["phase"] = "Phase";
        labels["owner"] = L("Verantwortlich", "Owner");
        labels["effort"] = L("Aufwand", "Effort");
        labels["now"] = L("Heute", "Today");
        labels["manualLead"] = Content["manualReviewLead"];
        labels["manualHowTo"] = L("Der Prüfer bewertet diese Punkte im Gespräch oder anhand von Unterlagen: Bewertung, Schwere und Kommentar. Nicht und teilweise erfüllte Punkte erscheinen unter „{0}“ und im Maßnahmenplan. Die Bewertungen werden in diesem Browser gespeichert; über „Bewertungen sichern“ und „Importieren“ lassen sie sich sichern und auf einem anderen Rechner fortsetzen.", "The auditor rates these items in interviews or from documents: rating, severity and comment. Items not met or partly met appear under \"{0}\" and in the action plan. The ratings are stored in this browser; use \"Save ratings\" and \"Import\" to back them up and continue on another computer.");
        labels["manualReview"] = L("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor");
        labels["rvOpen"] = L("Offen", "Open");
        labels["rvPass"] = L("Erfüllt", "Met");
        labels["rvPartial"] = L("Teilweise erfüllt", "Partly met");
        labels["rvFail"] = L("Nicht erfüllt", "Not met");
        labels["rvNa"] = L("Nicht zutreffend", "Not applicable");
        labels["reviewNa"] = L("Nicht zutreffend", "Not applicable");
        labels["reviewed"] = L("bewertet", "rated");
        labels["rating"] = L("Bewertung", "Rating");
        labels["reviewItem"] = L("Prüfpunkt", "Review item");
        labels["rateNow"] = L("Bewerten", "Rate");
        labels["editReview"] = L("Bewertung bearbeiten", "Edit rating");
        labels["comment"] = L("Kommentar des Prüfers", "Auditor comment");
        labels["commentPlaceholder"] = L("Kommentar, Nachweis oder vereinbarte Maßnahme …", "Comment, evidence or agreed action …");
        labels["lastChanged"] = L("zuletzt geändert", "last changed");
        labels["manualTag"] = L("MANUELL", "MANUAL");
        labels["manualSource"] = L("Manuelle Prüfung", "Manual review");
        labels["automatedSource"] = L("Automatisiert", "Automated");
        labels["source"] = L("Quelle", "Source");
        labels["allSources"] = L("Alle Quellen", "All sources");
        labels["manualActions"] = L("Maßnahmen aus der manuellen Prüfung", "Actions from the manual review");
        labels["manualActionsLead"] = L("Prüfpunkte, die der Prüfer als nicht oder teilweise erfüllt bewertet hat, mit Schwere und Kommentar.", "Review items the auditor rated as not met or partly met, with severity and comment.");
        labels["noManualActions"] = L("Noch kein manueller Prüfpunkt ist als nicht oder teilweise erfüllt bewertet.", "No manual review item is rated as not met or partly met yet.");
        labels["manualEntries"] = L("Von Hand zu prüfende Einträge", "Entries to check by hand");
        labels["reviewsBackup"] = L("Bewertungen", "Ratings");
        labels["saveReviews"] = L("Bewertungen sichern (JSON)", "Save ratings (JSON)");
        labels["importReviews"] = L("Importieren …", "Import …");
        labels["importDone"] = L("{0} Bewertungen übernommen.", "{0} ratings imported.");
        labels["importDoneOne"] = L("1 Bewertung übernommen.", "1 rating imported.");
        labels["importFailed"] = L("Die Datei enthält keine Bewertungen.", "The file contains no ratings.");
        labels["storageWarning"] = L("Dieser Browser speichert keine Daten (z. B. privates Fenster). Bewertungen gehen beim Schließen verloren – vorher sichern oder exportieren.", "This browser does not store data (for example a private window). Ratings are lost when the page is closed – save or export them first.");
        labels["reviewsFile"] = L("Bewertungen", "Ratings");
        labels["methodSteps"] = L("Durchführung", "Procedure");
        labels["ratingScale"] = L("Bewertungsskala", "Rating scale");
        labels["interpretation"] = L("Hinweise zur Interpretation", "Notes on interpretation");
        labels["idColumn"] = L("Kennung", "Identifier");
        labels["idMeaning"] = L("Bedeutung", "Meaning");
        labels["runInfo"] = L("Angaben zum Lauf", "About this run");
        labels["notes"] = L("Hinweise der Datenerhebung", "Collection notes");
        labels["customer"] = L("Kunde", "Customer");
        labels["domain"] = L("Domäne", "Domain");
        labels["date"] = L("Datum", "Date");
        labels["author"] = L("Autor", "Author");
        labels["mode"] = L("Modus", "Mode");
        labels["product"] = L("Produkt", "Product");
        labels["version"] = "Version";
        labels["description"] = L("Befund", "Finding");
        labels["details"] = L("Details", "Details");
        labels["overview"] = L("Übersicht", "Overview");
        labels["exportedAt"] = L("Exportiert am", "Exported on");
        labels["exportScope"] = L("Nur aktuelle Auswahl", "Current selection only");
        return labels;
    }
}
