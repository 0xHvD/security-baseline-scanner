using System.Text.Json;
using ADSecurityScanner.Core.Rendering;
using ADSecurityScanner.Core.Reporting;
using static ADSecurityScanner.Core.Rendering.HtmlText;

namespace ADSecurityScanner.Baseline.Core.Rendering;

/// <summary>
/// The part of the dashboard that only the security-baseline-scanner has: how the settings are implemented, the details of a setting and one page per
/// application checked next to the system.
/// </summary>
internal sealed class BaselineDashboard : DashboardRenderer
{
    private readonly JsonElement _baseline;
    private readonly JsonElement _host;
    private readonly JsonElement _os;
    /// <summary>The kinds of implementation in the order of the documents, with the key of <c>byImplementation</c> and the CSS class of the badge.</summary>
    private static readonly IReadOnlyList<(string Kind, string Key, string Css)> Kinds = new[]
    {
        ("GroupPolicy", "groupPolicy", "gp"),
        ("LocalPolicy", "localPolicy", "lp"),
        ("Mdm", "mdm", "mdm"),
        ("LocalSetting", "localSetting", "ls"),
        ("Default", "default", "df"),
        ("Unknown", "unknown", "uk")
    };

    private readonly bool _hasImplementation;

    public BaselineDashboard(FindingsModel document, DocumentOptions options) : base(document, options)
    {
        _baseline = document.ScannerData.Obj("baseline");
        _host = document.ScannerData.Obj("host");
        _os = document.ScannerData.Obj("os");
        _hasImplementation = HasImplementation(document);
    }

    protected override string ModuleCss => DocumentAssets.Text("dashboard-baseline.css", typeof(BaselineDashboard).Assembly);

    protected override string ModuleScript => DocumentAssets.Text("dashboard-baseline.js", typeof(BaselineDashboard).Assembly);

    protected override string ItemsRoute => "settings";

    protected override string AreaChart => "bars";

    protected override IReadOnlyList<string> AlwaysShown { get; } = new[] { DisplayStatus.Fail, DisplayStatus.Pass };

    protected override IReadOnlyList<string> Severities { get; } = new[] { "high", "medium", "low" };

    private string BaselineName => Or(_baseline.Text("name"), Content["baselineLabel"]);

    private string BaselineLabel => Or(Content["baselineLabel"], BaselineName);

    private string HostName => Or(_host.Text("name"), Doc.TargetName);

    private string OsText => _os.Text("caption") is { Length: > 0 } caption ? $"{caption} ({_os.Text("build")})" : _os.Text("family");

    /// <summary>The system that was checked without its edition, for example Windows 10 1809 (the side bar).</summary>
    private string SystemName => $"{_os.Text("family")} {Or(_os.Text("featureRelease"), _os.Text("windows11Release"))}".Trim();

    private string Role => Or(Content.Of("roles", _host.Text("role")), _host.Text("role"));

    protected override string Domain()
    {
        var joined = _host.IsTrue("joined") || (!_host.IsObject() && Doc.TargetDomain.Length > 0);
        return joined ? Or(Or(_host.Text("domain"), Doc.TargetDomain), L("Arbeitsgruppe", "Workgroup")) : L("Arbeitsgruppe", "Workgroup");
    }

    protected override string Context() => BaselineName;

    protected override string ContextLine() => BaselineName;

    protected override void AddMeta(Dictionary<string, object?> meta)
    {
        meta["host"] = HostName;
        meta["os"] = OsText;
        meta["role"] = Role;
        meta["baseline"] = BaselineName;
        meta["baselineLabel"] = BaselineLabel;
        meta["baselineId"] = _baseline.Text("id");
        meta["level"] = _baseline.Int("level") ?? 1;
    }

    protected override void AddPosture(Dictionary<string, object?> posture) => posture["percent"] = Percent(Doc.Rating);

    /// <summary>The share met without weights.</summary>
    private static decimal? Percent(Rating rating) => rating.Secondary("compliancePercent") is { ValueKind: JsonValueKind.Number } value ? value.GetDecimal() : null;

    protected override string AreaCode(Area area) => $"A{Doc.Areas.ToList().FindIndex(a => a.Id == area.Id) + 1:00}";

    protected override void AddArea(Dictionary<string, object?> model, Area area) =>
        model["impl"] = area.Json.Obj("byImplementation") is { ValueKind: JsonValueKind.Object } by ? Kinds.ToDictionary(k => k.Kind, k => by.Int(k.Key)) : null;

    private static bool HasImplementation(FindingsModel document) => document.Items.Any(i => i.Data.Obj("implementation").IsObject());

    private static string TitleOf(Item item) => item.Data.Obj("explanation").Text("title") is { Length: > 0 } title ? title : item.Title;

    private static string CssOf(string kind) => Kinds.FirstOrDefault(k => k.Kind == kind).Css ?? "uk";

    /// <summary>The policies a value overrides; an entry without a policy says nothing and is left out.</summary>
    private static IEnumerable<JsonElement> Overridden(JsonElement implementation) => implementation.Objs("overridden").Where(o => o.Obj("layer").IsObject());

    /// <summary>What is known of the installation of an application, only the facts with a value.</summary>
    private static IEnumerable<(string Key, string Value)> Facts(CheckedApplication app, Func<string, string, string> l)
    {
        var installation = app.Installation;
        var type = installation.Text("installType");
        return new[]
        {
            (l("Produkt", "Product"), installation.Text("product")),
            ("Version", installation.Text("version")),
            (l("Installation", "Installation"), type == "ClickToRun" ? "Click-to-Run" : type),
            (l("Plattform", "Platform"), installation.Text("platform")),
            (l("Updatekanal", "Update channel"), installation.Text("channel")),
            ("Baseline", app.Baseline.Text("name"))
        }.Where(f => f.Item2.Length > 0);
    }

    protected override string ItemTitle(Item item) => TitleOf(item);

    protected override IEnumerable<object> Kpis()
    {
        var counts = Doc.Rating.Counts;
        var deviates = Doc.Items.Where(i => i.Status == "Deviates").ToList();
        var high = deviates.Count(i => i.Severity == "high");
        yield return Kpi(L("Einstellungen", "Settings"), counts.Total, ItemsHref());
        yield return Kpi(L("Bewertet", "Assessed"), Assessed(counts), ItemsHref("status=fail,accepted,pass"));
        yield return Kpi(L("Erfüllt", "Met"), counts[DisplayStatus.Pass], ItemsHref("status=pass"));
        yield return Kpi(L("Abweichungen", "Deviations"), deviates.Count, ItemsHref("st=Deviates"), high > 0);
        yield return Kpi(L("Davon hoch", "of them high"), high, ItemsHref("st=Deviates&sev=high"), high > 0);
        yield return Kpi(L("Nicht konfiguriert", "Not configured"), Doc.Items.Count(i => i.Status == "NotConfigured"), ItemsHref("st=NotConfigured"));
    }

    protected override IEnumerable<(string Key, string? Value)> RunInfo()
    {
        var excluded = new[] { "byLevel", "byRole", "byVersion" }.Select(k => (Reason: Content.Of("excludedReasons", k), N: _baseline.Obj("excluded").Int(k) ?? 0)).ToList();
        yield return (L("Kunde", "Customer"), Customer);
        yield return (L("Rechner", "Computer"), HostName);
        yield return (L("Domäne", "Domain"), Domain());
        yield return ("System", OsText);
        yield return (L("Rolle", "Role"), Role);
        yield return ("Baseline", BaselineLabel);
        yield return (L("Datum", "Date"), DateLong(Doc.CompletedAt, Doc.German));
        yield return (L("Autor", "Author"), Author);
        yield return (L("Modus", "Mode"), Content["mode"]);
        yield return (L("Produkt", "Product"), Doc.Product);
        yield return ("Version", Doc.ToolLabel);
        yield return (L("Nicht aufgeführt", "Not listed"), excluded.Sum(x => x.N) > 0 ? string.Join(", ", excluded.Select(x => $"{x.N} {x.Reason}")) : null);
    }

    protected override void AddItem(Dictionary<string, object?> model, Item item)
    {
        var s = item.Data;
        model["cisId"] = s.Text("cisId");
        model["profile"] = s.Text("profile");
        model["expected"] = s.Str("expected");
        model["actual"] = s.Str("actual");
        model["recommendation"] = item.Recommendation;
        model["rec"] = item.Recommendation;
        model["source"] = s.Obj("source") is { ValueKind: JsonValueKind.Object } source
            ? new { collector = source.Str("collector"), path = source.Str("path"), name = source.Str("name"), type = source.Str("type"), note = source.Str("note") }
            : null;
        model["controls"] = item.Controls;
        model["explanation"] = s.Obj("explanation") is { ValueKind: JsonValueKind.Object } text
            ? new { description = text.Text("description"), why = text.Text("why"), impact = text.Text("impact") }
            : null;
        model["impl"] = Implementation(s.Obj("implementation"));
        model["settingNote"] = s.Text("note");
        model["section"] = s.Text("section");
    }

    private static object? Layer(JsonElement layer) => layer.IsObject()
        ? new { kind = layer.Text("kind"), name = layer.Text("name"), id = layer.Text("id"), link = layer.Text("link"), precedence = layer.Int("precedence") }
        : null;

    private object? Implementation(JsonElement implementation)
    {
        if (!implementation.IsObject())
        {
            return null;
        }

        var kind = Or(implementation.Text("kind"), "Unknown");
        var confidence = implementation.Text("confidence");
        var basis = implementation.Text("basis");
        return new
        {
            kind,
            label = Content.ImplementationKind(kind).Label,
            css = CssOf(kind),
            confidence,
            confLabel = confidence == "confirmed" ? L("bestätigt", "confirmed") : L("abgeleitet", "inferred"),
            basis,
            basisText = Or(Content.Of("basis", basis), basis),
            layer = Layer(implementation.Obj("layer")),
            overridden = Overridden(implementation).Select(o => new { layer = Layer(o.Obj("layer")), value = o.Text("value") }),
            note = implementation.Text("note")
        };
    }

    protected override void AddPackage(Dictionary<string, object?> model, WorkPackage package)
    {
        // the group of a package: a wrong value of a GPO, a GPO overridden by a local value, or a kind of implementation (the id of the package)
        var group = package.Id.StartsWith("gpo:", StringComparison.Ordinal) ? "gpo"
            : package.Id.StartsWith("override:", StringComparison.Ordinal) ? "override"
            : Kinds.Any(k => k.Kind == package.Id) ? package.Id : string.Empty;
        var kind = group switch { "gpo" => "GroupPolicy", "override" => "LocalSetting", _ => group };
        var items = package.ItemIds.Select(Doc.Find).OfType<Item>().ToList();
        model["group"] = group;
        model["css"] = _hasImplementation && kind.Length > 0 ? CssOf(kind) : string.Empty;
        model["kindLabel"] = group == "gpo" ? L("Gruppenrichtlinie", "Group Policy") : kind.Length > 0 ? Content.ImplementationKind(kind).Label : string.Empty;
        foreach (var severity in Severities)
        {
            model[severity] = items.Count(i => i.Severity == severity);
        }
    }

    /// <summary>
    /// An application checked next to the baseline of the system. Its entries keep their own areas and are not part of the list of all settings. Each
    /// application has its own page: Microsoft Office at #/office, the others at #/app-&lt;id&gt;.
    /// </summary>
    private Dictionary<string, object?> Application(CheckedApplication app)
    {
        var products = app.AreasAreProducts;
        return new Dictionary<string, object?>
        {
            ["id"] = app.Id,
            ["route"] = products ? "office" : $"app-{app.Id}",
            ["icon"] = products ? "office" : "app",
            ["title"] = app.Title,
            ["areaLabel"] = products ? L("Anwendung", "Application") : L("Bereich", "Area"),
            ["areasTitle"] = products ? L("Ergebnis je Anwendung", "Result per application") : L("Ergebnis je Bereich", "Result per area"),
            ["allAreas"] = products ? L("Alle Anwendungen", "All applications") : L("Alle Bereiche", "All areas"),
            ["text"] = app.Text,
            ["assessed"] = app.Assessed,
            ["facts"] = Facts(app, L).Select(f => new[] { f.Key, f.Value }),
            ["posture"] = app.Rating is { } rating ? ApplicationPosture(rating) : null,
            ["areas"] = app.Areas.Select(a =>
            {
                var area = new Dictionary<string, object?> { ["id"] = a.Id, ["title"] = a.Title, ["index"] = a.Score, ["status"] = a.StatusCss, ["total"] = a.Counts.Total };
                AddCounts(area, a.Counts);
                return area;
            }),
            ["items"] = Sorted(app.Items).Select(i =>
            {
                var item = ItemModel(i);
                item["area"] = i.Area;
                item["areas"] = new[] { i.Area };
                return item;
            })
        };
    }

    private static Dictionary<string, object?> ApplicationPosture(Rating rating)
    {
        var posture = new Dictionary<string, object?>
        {
            ["index"] = rating.ShownScore,
            ["grade"] = ShownGrade(rating),
            ["percent"] = Percent(rating),
            ["total"] = rating.Counts.Total
        };
        AddCounts(posture, rating.Counts);
        posture["failBySeverity"] = rating.FailBySeverity;
        return posture;
    }

    protected override void AddModel(Dictionary<string, object?> model, IReadOnlyList<Item> items)
    {
        var by = Doc.ScannerData.Obj("summary").Obj("byImplementation");
        // every Group Policy object that sets or would set a value: the filter of the list
        var gpos = Doc.Items.Concat(Doc.Applications.SelectMany(a => a.Items))
            .Select(i => i.Data.Obj("implementation"))
            .SelectMany(i => i.Objs("overridden").Select(o => o.Obj("layer")).Prepend(i.Obj("layer")))
            .Where(layer => layer.Str("kind") == "domain-gpo" && layer.Text("name").Length > 0)
            .Select(layer => layer.Text("name")).Distinct().Order(StringComparer.Ordinal);
        model["baseline"] = new
        {
            applications = Doc.Applications.Select(Application),
            impl = new
            {
                enabled = _hasImplementation,
                items = Kinds.Select(k =>
                {
                    var (label, text) = Content.ImplementationKind(k.Kind);
                    return new { kind = k.Kind, label, css = k.Css, text, n = by.Int(k.Key) ?? 0 };
                }),
                policy = Policy(Doc.ScannerData.Obj("policy")),
                gpos,
                hints = Doc.Notes.Where(n => n.Ids.Count == 0).Select(n => new { key = n.Key, count = n.Count, text = n.Text })
            },
            collectors = Doc.ScannerData.Objs("collectors").Select(c => new
            {
                collector = c.Text("collector"),
                read = c.Int("read") ?? 0,
                notFound = c.Int("notFound") ?? 0,
                failed = c.Int("failed") ?? 0
            })
        };
    }

    private object? Policy(JsonElement policy)
    {
        if (!policy.IsObject())
        {
            return null;
        }

        var mdm = policy.Obj("mdm");
        var local = policy.Obj("localGpo");
        var mode = policy.Text("securityPolicy");
        return new
        {
            readable = !policy.IsFalse("readable"),
            problem = policy.Text("problem"),
            domainJoined = policy.IsTrue("domainJoined"),
            securityPolicy = Or(Or(Content.Of("securityPolicy", mode), Content.Of("securityPolicy", "unavailable")), mode),
            complete = !policy.IsFalse("complete"),
            mdm = mdm.IsTrue("enrolled"),
            mdmProvider = mdm.Text("provider"),
            localGpo = local.IsTrue("present"),
            localGpoSettings = local.Int("settings") ?? 0,
            gpos = policy.Objs("appliedGpos").Where(g => g.Obj("layer").IsObject()).Select(g => new
            {
                name = g.Obj("layer").Text("name"),
                id = g.Obj("layer").Text("id"),
                link = g.Obj("layer").Text("link"),
                precedence = g.Obj("layer").Int("precedence") ?? 0,
                settings = g.Int("settings") ?? 0
            }),
            incompleteNote = Doc.LimitationText("policySourcesIncomplete")
        };
    }

    protected override Dictionary<string, string> Labels()
    {
        var labels = base.Labels();
        labels["navAreas"] = L("Bereiche", "Areas");
        labels["allBaselines"] = L("Alle Baselines", "All baselines");
        labels["navSystem"] = Or(SystemName, L("Bereiche", "Areas"));
        labels["navItems"] = L("Alle Einstellungen", "All settings");
        labels["navImpl"] = L("Umsetzung", "Implementation");
        labels["overallIndex"] = L("Konformität (gewichtet)", "Conformity (weighted)");
        labels["areas"] = L("Bereiche", "Areas");
        labels["area"] = L("Bereich", "Area");
        labels["allAreas"] = L("Alle Bereiche", "All areas");
        labels["checks"] = L("Einstellungen", "Settings");
        labels["findings"] = L("Einstellungen", "Settings");
        labels["indexPerArea"] = L("Erfüllungsgrad je Bereich", "Conformity per area");
        labels["indexPerAreaSub"] = L("Anteil erfüllter, bewertbarer Einstellungen · Klick öffnet den Bereich", "Share of met, assessable settings · click opens the area");
        labels["areasLead"] = L("Anteil erfüllter, bewertbarer Einstellungen · Klick öffnet den Bereich", "Share of met, assessable settings · click opens the area");
        labels["areaScore"] = L("Erfüllt", "Met");
        labels["met"] = L("Erfüllt", "Met");
        labels["resultsPerArea"] = L("Ergebnisse je Bereich", "Results per area");
        labels["resultsPerAreaSub"] = L("Anzahl Einstellungen nach Status", "Number of settings by status");
        labels["statusSplit"] = L("Verteilung nach Status", "Split by status");
        labels["openBySeverity"] = L("Offene Einstellungen nach Schwere", "Open settings by severity");
        labels["openBySeveritySub"] = L("Abweichung oder nicht konfiguriert", "Deviation or not configured");
        labels["topItems"] = L("Wichtigste Abweichungen", "Main deviations");
        labels["topItemsSub"] = L("Nach Schwere", "By severity");
        labels["search"] = L("Suchen (ID, Titel, Wert, Gruppenrichtlinie)", "Search (ID, title, value, Group Policy)");
        labels["noMatch"] = L("Keine Einstellung passt zu den Filtern.", "No setting matches the filters.");
        labels["exportScope"] = L("Nur die gefilterten Einstellungen", "Only the filtered settings");
        labels["scope"] = L("Bereich", "Area");
        labels["openItems"] = L("Offene Einstellungen", "Open settings");
        labels["requirementsMet"] = L("Erfüllte Anforderungen", "Requirements met");
        labels["secAccepted"] = StatusLabel(DisplayStatus.Accepted);
        labels["secManual"] = StatusLabel(DisplayStatus.Manual);
        labels["secNotAssessable"] = StatusLabel(DisplayStatus.NotAssessable);
        labels["secNotApplicable"] = StatusLabel(DisplayStatus.NotApplicable);
        labels["assessedOfTotal"] = L("Einstellungen", "settings");
        labels["assessedOfTotalOne"] = L("Einstellung", "setting");
        labels["noOpen"] = L("Keine offene Einstellung.", "No open setting.");
        labels["nItems"] = L("Einstellungen", "settings");
        labels["nItemsOne"] = L("Einstellung", "setting");
        labels["nFindings"] = L("Einstellungen", "settings");
        labels["nFindingsOne"] = L("Einstellung", "setting");
        labels["prev"] = L("Vorherige Einstellung", "Previous setting");
        labels["next"] = L("Nächste Einstellung", "Next setting");
        labels["scoreToday"] = L("Konformität heute", "Conformity today");
        labels["scoreAfterPlan"] = L("Konformität nach Umsetzung", "Conformity after the plan");
        labels["scoreCourse"] = L("Entwicklung der Konformität", "Course of the conformity");
        labels["scoreCourseSub"] = L("Gewichtete Konformität nach jedem umgesetzten Arbeitspaket", "Weighted conformity after each work package");
        labels["scoreAfter"] = L("Konformität danach", "Conformity after");
        labels["noPlan"] = Or(Content["noOpenItems"], L("Es gibt keine offenen Einstellungen.", "There are no open settings."));
        labels["openInList"] = L("In der Liste öffnen", "Open in the list");
        labels["affectedObjects"] = L("Einstellungen", "Settings");
        labels["rowsOmitted"] = L("{0} Zeilen stehen nur in der Befund-JSON.", "{0} rows are in the findings JSON only.");
        labels["rowsOmittedOne"] = L("1 Zeile steht nur in der Befund-JSON.", "1 row is in the findings JSON only.");
        labels["itemsFile"] = L("Einstellungen", "settings");
        labels["idCol"] = "ID";
        labels["cisCol"] = "CIS";
        labels["gpoCol"] = L("Gruppenrichtlinie", "Group Policy");
        labels["recCol"] = L("Empfehlung", "Recommendation");
        labels["expected"] = L("Soll", "Expected");
        labels["actual"] = L("Ist", "Actual");
        labels["implementation"] = L("Umsetzung", "Implementation");
        labels["gpo"] = L("Gruppenrichtlinie", "Group Policy");
        labels["allGpos"] = L("Alle Gruppenrichtlinien", "All Group Policy objects");
        labels["valueSource"] = L("Quelle des Werts", "Source of the value");
        labels["note"] = L("Hinweis", "Note");
        labels["confidence"] = L("Zuordnung", "Attribution");
        labels["description"] = L("Beschreibung", "Description");
        labels["why"] = L("Warum", "Why");
        labels["impact"] = L("Auswirkung", "Impact");
        labels["controls"] = Or(Content["controlsLabel"], L("Kontrollen", "Controls"));
        labels["implDetails"] = L("Wie der Wert gesetzt ist", "How the value is set");
        labels["precedence"] = L("Rang", "Precedence");
        labels["linkedTo"] = L("Verknüpft mit", "Linked to");
        labels["overridden"] = L("Weitere Quelle mit anderem Wert", "Another source with a different value");
        labels["implTitle"] = L("Umsetzung der Einstellungen", "Implementation of the settings");
        labels["implLead"] = Content["implementationLead"];
        labels["implSplit"] = L("Wie die Einstellungen umgesetzt sind", "How the settings are implemented");
        labels["implSplitSub"] = L("Klick zeigt die Einstellungen · unabhängig von der Bewertung", "Click shows the settings · independent of the rating");
        labels["kind"] = L("Umsetzung", "Implementation");
        labels["count"] = L("Einstellungen", "Settings");
        labels["share"] = L("Anteil", "Share");
        labels["meaning"] = L("Bedeutung", "Meaning");
        labels["sources"] = L("Quellen auf dem Rechner", "Sources on the computer");
        labels["appliedGpos"] = L("Angewendete Gruppenrichtlinien (stärkste zuerst)", "Applied Group Policy objects (strongest first)");
        labels["appliedGposShort"] = L("Angewendete Gruppenrichtlinien", "Applied Group Policy objects");
        labels["noGpos"] = L("Keine Gruppenrichtlinie der Domäne angewendet.", "No Group Policy object of the domain is applied.");
        labels["domainMember"] = L("Domänenmitglied", "Domain member");
        labels["localGpo"] = L("Lokale Gruppenrichtlinie", "Local Group Policy");
        labels["securityPolicy"] = L("Sicherheitsrichtlinie", "Security policy");
        labels["mdm"] = "MDM";
        labels["complete"] = L("Quellen vollständig gelesen", "Sources read completely");
        labels["yes"] = L("ja", "yes");
        labels["no"] = L("nein", "no");
        labels["none"] = L("keine", "none");
        labels["present"] = L("vorhanden", "present");
        labels["enrolled"] = L("eingeschrieben", "enrolled");
        labels["notEnrolled"] = L("nicht eingeschrieben", "not enrolled");
        labels["hints"] = L("Hinweise (nicht gewertet)", "Hints (not rated)");
        labels["matrix"] = L("Umsetzung je Bereich", "Implementation per area");
        labels["name"] = L("Name", "Name");
        labels["idTable"] = L("Kennungen der Einstellungen", "Setting identifiers");
        labels["notes"] = L("Hinweise der Datenerhebung", "Collection warnings");
        labels["collectors"] = L("Gelesene Werte je Datensammler", "Values read per collector");
        labels["collector"] = L("Datensammler", "Collector");
        labels["read"] = L("gelesen", "read");
        labels["notFound"] = L("nicht gefunden", "not found");
        labels["failed"] = L("fehlgeschlagen", "failed");
        labels["officeInstallation"] = L("Gefundene Installation", "Installation found");
        labels["officeRating"] = L("Ergebnis der Baseline der Anwendung", "Result of the baseline of the application");
        labels["officeRatingSub"] = L("Gewertet getrennt von der Baseline des Betriebssystems", "Rated apart from the baseline of the operating system");
        labels["officeProductsSub"] = L("Anteil erfüllter, bewertbarer Einstellungen · Klick filtert die Liste", "Share of met, assessable settings · click filters the list");
        labels["officeSettings"] = L("Einstellungen der Baseline der Anwendung", "Settings of the baseline of the application");
        labels["officeAllStatus"] = L("Jeder Status", "Every status");
        labels["officeOpenOnly"] = L("Nur offene", "Open only");
        labels["officeSection"] = L("Abschnitt", "Section");
        return labels;
    }
}
