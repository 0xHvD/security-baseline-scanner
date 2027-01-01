using System.Text.Json;
using ADSecurityScanner.Baseline.Core.Cli;
using ADSecurityScanner.Baseline.Core.Reporting;
using ADSecurityScanner.Core.Localization;
using Xunit;

namespace ADSecurityScanner.Baseline.Core.Tests;

/// <summary>
/// The texts of the report that are specific to the security-baseline-scanner (cover, closing line, method chapter, label of the CIS Controls, the
/// recommendation of each setting) are written by the scanner into the findings file (format 4.0); the report renderer only shows them.
/// </summary>
public class ReportContentTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "baseline-content-tests-" + Guid.NewGuid().ToString("N"));

    public ReportContentTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private static readonly WrittenLayer Gpo = new("domain-gpo", "CIS Hardening", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "OU=Servers,DC=corp,DC=example,DC=com", 1);

    private static string Recommendation(string language, string status, string? kind, WrittenLayer? layer = null, IReadOnlyList<WrittenOverride>? overridden = null, string actual = "0")
    {
        using var scope = Loc.Use(language);
        return BaselineReportContent.Recommendation(status, "1", actual, kind, layer, overridden ?? Array.Empty<WrittenOverride>());
    }

    private static ReportContent Content(string language, int total = 343, int byLevel = 0, int byRole = 0, int byVersion = 0, bool anonymized = false, int warnings = 0,
        params string[] ids)
    {
        using var scope = Loc.Use(language);
        return BaselineReportContent.Build(new BaselineMethodInput(total, byLevel, byRole, byVersion, anonymized, warnings, ids.Length == 0 ? new[] { "CIS-1.1.1" } : ids));
    }

    // ---------------------------------------------------------------- recommendation

    [Fact]
    public void A_group_policy_names_the_object_and_its_link()
    {
        Assert.Equal("In der Gruppenrichtlinie „CIS Hardening“ (verknüpft mit OU=Servers,DC=corp,DC=example,DC=com) ändern. Sollwert: 1.",
            Recommendation("de", "Deviates", "GroupPolicy", Gpo));
        // the report renderer named the link with the German words in both languages up to layout 1.3
        Assert.Equal("Change it in the Group Policy “CIS Hardening” (linked to OU=Servers,DC=corp,DC=example,DC=com). Expected: 1.",
            Recommendation("en", "Deviates", "GroupPolicy", Gpo));
    }

    [Fact]
    public void A_group_policy_without_a_link_names_only_the_object()
    {
        var layer = Gpo with { Link = null };
        Assert.Equal("In der Gruppenrichtlinie „CIS Hardening“ ändern. Sollwert: 1.", Recommendation("de", "Deviates", "GroupPolicy", layer));
        Assert.Equal("Change it in the Group Policy “CIS Hardening”. Expected: 1.", Recommendation("en", "Deviates", "GroupPolicy", layer with { Link = "" }));
    }

    [Fact]
    public void A_group_policy_without_a_layer_is_treated_as_an_unknown_source()
    {
        Assert.Equal("Find out the source first (see the note), then set the value. Expected: 1.", Recommendation("en", "Deviates", "GroupPolicy"));
    }

    [Fact]
    public void A_local_value_that_overrides_a_policy_names_the_policy_and_its_value()
    {
        var overridden = new[] { new WrittenOverride(null, "7"), new WrittenOverride(Gpo, "5"), new WrittenOverride(Gpo with { Name = "Second" }, "3") };
        Assert.Equal("Ein lokaler Wert übersteuert die Gruppenrichtlinie „CIS Hardening“ (sie sagt 5). Lokalen Wert entfernen oder die Richtlinie erzwingen. Sollwert: 1.",
            Recommendation("de", "Deviates", "LocalSetting", overridden: overridden));
        Assert.Equal("A local value overrides the Group Policy “CIS Hardening” (it says 5). Remove the local value or enforce the policy. Expected: 1.",
            Recommendation("en", "Deviates", "LocalSetting", overridden: overridden));
    }

    [Theory]
    [InlineData("LocalSetting", "Den Wert zentral per Gruppenrichtlinie vorgeben; die lokale Einstellung wird dann abgelöst. Sollwert: 1.",
        "Set the value centrally by Group Policy; it then replaces the local setting. Expected: 1.")]
    [InlineData("LocalPolicy", "In der lokalen Richtlinie ändern, besser in eine Domänen-GPO übernehmen. Sollwert: 1.", "Change it in the local policy, better move it to a domain GPO. Expected: 1.")]
    [InlineData("Mdm", "Im MDM-Konfigurationsprofil anpassen. Sollwert: 1.", "Adjust it in the MDM configuration profile. Expected: 1.")]
    [InlineData("Default", "Nichts ist konfiguriert: per Richtlinie setzen. Sollwert: 1.", "Nothing is configured: set it by policy. Expected: 1.")]
    [InlineData("Unknown", "Zuerst die Quelle klären (siehe Hinweis), dann den Wert setzen. Sollwert: 1.", "Find out the source first (see the note), then set the value. Expected: 1.")]
    public void The_recommendation_follows_the_implementation(string kind, string german, string english)
    {
        Assert.Equal(german, Recommendation("de", "Deviates", kind));
        Assert.Equal(english, Recommendation("en", "NotConfigured", kind));
    }

    [Fact]
    public void Without_an_implementation_the_recommendation_names_both_values()
    {
        Assert.Equal("Sollwert: 1; Istwert: 0.", Recommendation("de", "Deviates", null));
        Assert.Equal("Expected: 1; actual: (not set).", Recommendation("en", "NotConfigured", null, actual: "(not set)"));
    }

    [Theory]
    [InlineData("Compliant")]
    [InlineData("DefaultCompliant")]
    [InlineData("Accepted")]
    [InlineData("Manual")]
    [InlineData("NotAssessable")]
    [InlineData("NotApplicable")]
    public void A_setting_that_is_not_open_has_no_recommendation(string status)
    {
        Assert.Equal(string.Empty, Recommendation("de", status, "GroupPolicy", Gpo));
        Assert.Equal(string.Empty, Recommendation("en", status, null));
    }

    // ---------------------------------------------------------------- the block reportContent

    [Theory]
    [InlineData("de", "Wissen, wo Ihr Rechner steht", "Ihre Rechner.", "Durchführung des Baseline-Checks", "Vorbereitung", "Bericht")]
    [InlineData("en", "Know where your computer stands", "Your computers.", "How the baseline check is performed", "Preparation", "Report")]
    public void The_cover_the_closing_line_and_the_method_follow_the_language(string language, string claim, string closing, string title, string first, string last)
    {
        var content = Content(language);
        Assert.Equal("Windows Security Baseline", content.Subject);
        Assert.Equal(claim, content.Claim);
        Assert.Equal(closing, content.Closing);
        Assert.Equal("CIS Controls v8.1", content.ControlsLabel);
        Assert.Equal(title, content.Method.Title);
        Assert.Equal(5, content.Method.Steps.Count);
        Assert.Equal(first, content.Method.Steps[0].Title);
        Assert.Equal(last, content.Method.Steps[4].Title);
        // the scale of format 4.0 is by display status: Deviates and NotConfigured are both not met (fail)
        Assert.Equal(new[] { "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable" }, content.Method.Scale.Select(s => s.Status));
        Assert.All(content.Method.Scale, s => Assert.False(string.IsNullOrWhiteSpace(s.Label)));
        Assert.All(content.Method.Scale, s => Assert.False(string.IsNullOrWhiteSpace(s.Text)));
        Assert.Empty(content.Method.IdentifierNotes);
        Assert.Equal(5, content.Method.Notes.Count);
    }

    [Theory]
    [InlineData("de", 343, "343 Einstellungen der Baseline")]
    [InlineData("de", 1, "1 Einstellung der Baseline")]
    [InlineData("de", 0, "0 Einstellungen der Baseline")]
    [InlineData("en", 419, "419 settings of the baseline")]
    [InlineData("en", 1, "1 setting of the baseline")]
    public void The_analysis_step_counts_the_settings(string language, int total, string text)
    {
        Assert.Equal(text, Content(language, total).Method.Steps[2].Text);
    }

    [Fact]
    public void The_notes_name_what_was_not_listed_the_anonymization_and_the_collection_warnings()
    {
        var german = Content("de", byLevel: 90, byRole: 27, anonymized: true, warnings: 2).Method.Notes;
        Assert.Equal(8, german.Count);
        Assert.Equal("Nicht aufgeführt: 90 wegen des CIS-Levels, 27 wegen der Rolle, 0 wegen der Windows-Version.", german[5]);
        Assert.Equal("Rechnername, Domäne und die Namen der Gruppenrichtlinien sind durch feste Bezeichnungen ersetzt (--anonymize).", german[6]);
        Assert.Equal("2 Hinweise der Datenerhebung stehen in der Befund-JSON und unten in diesem Dokument.", german[7]);

        var english = Content("en", byVersion: 3, warnings: 1).Method.Notes;
        Assert.Equal(7, english.Count);
        Assert.Equal("Not listed: 0 because of the CIS level, 0 because of the role, 3 because of the Windows version.", english[5]);
        Assert.Equal("1 collection warning is in the findings JSON and listed in this document.", english[6]);

        Assert.Equal("The computer name, the domain and the names of the Group Policy objects are replaced by fixed labels (--anonymize).",
            Content("en", anonymized: true).Method.Notes[5]);
        // the note on confidentiality is added by the report renderer
        Assert.DoesNotContain(Content("de", byLevel: 1, anonymized: true, warnings: 1).Method.Notes, n => n.Contains("vertraulich"));
    }

    [Fact]
    public void The_identifier_table_lists_only_the_families_of_the_run()
    {
        Assert.Equal(new[] { "CIS-x.y.z" }, Content("en", ids: new[] { "CIS-1.1.1", "CIS-2.3.1.2" }).Method.Identifiers.Select(i => i.Id));
        Assert.Equal(new[] { "CISW11-x.y.z" }, Content("de", ids: new[] { "CISW11-1.1.6" }).Method.Identifiers.Select(i => i.Id));
        var all = Content("de", ids: new[] { "gpb-R001", "CISW11-1.1.6", "cis-2.3.1.2" }).Method.Identifiers;
        Assert.Equal(new[] { "CIS-x.y.z", "CISW11-x.y.z", "GPB-…" }, all.Select(i => i.Id));
        Assert.Equal("Empfehlung des CIS Benchmarks (Nummer des Benchmarks)", all[0].Meaning);
        Assert.Equal("Setting of the Microsoft Security Baseline", Content("en", ids: new[] { "GPB-S010" }).Method.Identifiers.Single().Meaning);
        // ids of a catalog of its own (--catalog) fit no row
        Assert.Empty(Content("en", ids: new[] { "MS-1", "CUSTOM-1", "CISX-1" }).Method.Identifiers);
    }

    // ---------------------------------------------------------------- the names of the run, the leads and the labels

    private static ReportContent Identity(string language, string id = "cis-server2022", string name = "CIS Microsoft Windows Server 2022 Benchmark v3.0.0", int level = 1,
        int areas = 14, int total = 343, bool simulation = false, bool elevated = true, IEnumerable<WrittenResult>? results = null)
    {
        using var scope = Loc.Use(language);
        return BaselineReportContent.Build(new BaselineMethodInput(total, 0, 0, 0, false, 0, new[] { "CIS-1.1.1" }, name, id, level, areas, simulation, elevated, results));
    }

    [Theory]
    [InlineData("de", "Baseline-Check · CIS Benchmark")]
    [InlineData("en", "Baseline check · CIS Benchmark")]
    public void The_profile_title_names_the_baseline(string language, string title)
    {
        using var scope = Loc.Use(language);
        Assert.Equal(title, BaselineReportContent.ProfileTitle("CIS Benchmark"));
    }

    [Theory]
    [InlineData("de", "Baseline")]
    [InlineData("en", "Baseline")]
    public void Profile_badge_and_file_prefix_are_the_same_in_both_languages(string language, string profile)
    {
        var content = Identity(language);
        Assert.Equal(profile, content.Profile);
        Assert.Equal("Baseline Check", content.Badge);
        Assert.Equal("security-baseline-scanner", content.FilePrefix);
    }

    [Theory]
    [InlineData("de", false, true, "Live · Administrator")]
    [InlineData("de", false, false, "Live · ohne Administratorrechte")]
    [InlineData("de", true, true, "Simulation · Administrator")]
    [InlineData("en", false, true, "Live · administrator")]
    [InlineData("en", false, false, "Live · not elevated")]
    [InlineData("en", true, false, "Simulation · not elevated")]
    public void The_mode_says_simulation_or_live_and_whether_the_run_was_elevated(string language, bool simulation, bool elevated, string mode)
    {
        Assert.Equal(mode, Identity(language, simulation: simulation, elevated: elevated).Mode);
    }

    [Theory]
    [InlineData("de", "cis-server2022", 2, "CIS Benchmark · Stufe 2")]
    [InlineData("en", "CIS-win11", 1, "CIS Benchmark · Level 1")]
    [InlineData("de", "microsoft-server2022-dc", 1, "CIS Benchmark")]
    [InlineData("en", "custom", 2, "CIS Benchmark")]
    [InlineData("de", "bsi-win10", 1, "CIS Benchmark · Schutzbedarf normal")]
    [InlineData("de", "bsi-win10", 2, "CIS Benchmark · Schutzbedarf hoch")]
    [InlineData("en", "bsi-win10", 2, "CIS Benchmark · high protection need")]
    public void The_baseline_label_names_the_level_only_for_a_cis_baseline(string language, string id, int level, string label)
    {
        Assert.Equal(label, Identity(language, id, "CIS Benchmark", level).BaselineLabel);
    }

    [Theory]
    [InlineData("de", "bsi-win10", "wegen des Schutzbedarfs")]
    [InlineData("en", "bsi-win10", "because of the protection need")]
    [InlineData("de", "cis-win10", "wegen des CIS-Levels")]
    [InlineData("en", "microsoft-win10-22h2", "because of the CIS level")]
    public void Settings_of_another_level_are_left_out_because_of_the_protection_need_for_the_bsi_baseline(string language, string id, string reason)
    {
        Assert.Equal(reason, Identity(language, id).ExcludedReasons.ByLevel);
        using var scope = Loc.Use(language);
        var content = BaselineReportContent.Build(new BaselineMethodInput(10, 4, 0, 0, false, 0, new[] { "BSIW10-1" }, "B", id));
        Assert.Contains(content.Method.Notes, n => n.Contains("4 " + reason));
        Assert.Contains(content.Method.Identifiers, i => i.Id == "BSIW10-…");
    }

    [Theory]
    [InlineData("de", 14, 343, "Die Baseline „B“ prüft 343 Einstellungen in 14 Bereichen.")]
    [InlineData("de", 1, 1, "Die Baseline „B“ prüft 1 Einstellung in 1 Bereich.")]
    [InlineData("en", 14, 419, "The baseline “B” checks 419 settings in 14 areas.")]
    [InlineData("en", 1, 5, "The baseline “B” checks 5 settings in 1 area.")]
    public void The_lead_of_the_areas_counts_settings_and_areas(string language, int areas, int total, string start)
    {
        var lead = Identity(language, name: "B", areas: areas, total: total).AreasLead;
        Assert.StartsWith(start, lead);
        Assert.EndsWith(language == "de" ? "Der Erfüllungsgrad je Bereich ist der Anteil erfüllter, bewertbarer Einstellungen."
                                         : "The conformity per area is the share of met, assessable settings.", lead);
    }

    [Theory]
    [InlineData("de", "Maßnahmenplan nach Gruppenrichtlinie", "Arbeitspakete nach Gruppenrichtlinie", "Erfüllt (Windows-Standard)", "Zu jeder Einstellung zeigt", "Nicht alle Richtlinienquellen", "Die offenen Einstellungen")]
    [InlineData("en", "Action plan by Group Policy object", "Work packages by Group Policy object", "Met (Windows default)", "For every setting the scanner", "Not all policy sources", "The open settings")]
    public void Titles_leads_and_labels_follow_the_language(string language, string planTitle, string teaser, string defaultLabel, string implementation, string incomplete, string plan)
    {
        var content = Identity(language);
        Assert.Equal(planTitle, content.PlanTitle);
        Assert.Equal(teaser, content.PlanTeaser);
        Assert.Equal(defaultLabel, content.StatusLabels["DefaultCompliant"]);
        Assert.StartsWith(implementation, content.ImplementationLead);
        Assert.StartsWith(incomplete, content.IncompleteSourcesNote);
        Assert.StartsWith(plan, content.PlanLead);
    }

    [Theory]
    [InlineData("de", "Gruppenrichtlinie", "Nicht ermittelbar", "Mitgliedsserver", "nicht lesbar", "wegen der Rolle", "Lokale Richtlinie")]
    [InlineData("en", "Group Policy", "Not determinable", "member server", "not readable", "because of the role", "Local policy")]
    public void The_labels_of_implementation_roles_and_policy_are_keyed_like_the_file(string language, string groupPolicy, string unknown, string memberServer, string unavailable,
        string byRole, string localPolicyPackage)
    {
        var content = Identity(language);
        Assert.Equal(new[] { "GroupPolicy", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown" }, content.ImplementationKinds.Keys);
        Assert.Equal(groupPolicy, content.ImplementationKinds["GroupPolicy"].Label);
        Assert.Equal(unknown, content.ImplementationKinds["Unknown"].Label);
        Assert.All(content.ImplementationKinds.Values, k => Assert.False(string.IsNullOrWhiteSpace(k.Text)));
        Assert.Equal(17, content.Basis.Count);
        Assert.Contains("policy-cache", content.Basis.Keys);
        Assert.Contains("no-profile-loaded", content.Basis.Keys);
        Assert.Equal(new[] { "workstation", "member-server", "domain-controller" }, content.Roles.Keys);
        Assert.Equal(memberServer, content.Roles["member-server"]);
        Assert.Equal(new[] { "merged", "localOnly", "unavailable" }, content.SecurityPolicy.Keys);
        Assert.Equal(unavailable, content.SecurityPolicy["unavailable"]);
        Assert.Equal(byRole, content.ExcludedReasons.ByRole);
        Assert.Equal(new[] { "gpo", "override", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown", "area" }, content.Packages.Keys);
        Assert.Equal(string.Empty, content.Packages["gpo"].Title);
        Assert.Equal(string.Empty, content.Packages["area"].Title);
        Assert.Equal(localPolicyPackage, content.Packages["LocalPolicy"].Title);
        Assert.All(content.Packages.Values, p => Assert.False(string.IsNullOrWhiteSpace(p.Goal)));
    }

    private static readonly WrittenResult[] Mixed =
    {
        new("Compliant", "Default", false), new("DefaultCompliant", "Default", false), new("Deviates", "Default", false),
        new("Compliant", "LocalSetting", false), new("Deviates", "LocalSetting", true), new("Compliant", "LocalSetting", true),
        new("Deviates", "Mdm", false), new("Compliant", "Mdm", false), new("NotAssessable", "Unknown", false),
        new("Compliant", "GroupPolicy", false), new("Manual", null, false)
    };

    [Fact]
    public void The_hints_follow_the_order_and_the_rules_of_the_report()
    {
        var german = Identity("de", results: Mixed).Hints;
        Assert.Equal(new[] { "default-only", "local-only", "mdm-inferred", "overridden", "unknown" }, german.Select(h => h.Key));
        Assert.Equal(new[] { 2, 2, 2, 2, 1 }, german.Select(h => h.Count));
        Assert.Equal("2 Einstellungen erfüllen die Baseline nur durch den Windows-Standard. Das gilt, bis ein Windows-Update oder eine andere Version den Standard ändert; eine Richtlinie macht es verbindlich.", german[0].Text);
        Assert.Equal("Bei 1 Einstellung ließ sich die Quelle nicht sicher bestimmen (siehe Hinweis der Einstellung).", german[4].Text);

        var english = Identity("en", results: Mixed).Hints;
        Assert.Equal("2 settings probably come from MDM. The scanner does not read the MDM store; the attribution is inferred.", english[2].Text);
        Assert.Equal("2 settings differ from what a policy says: a local value overrides it or the policy has not been applied.", english[3].Text);
    }

    [Fact]
    public void Only_hints_with_a_count_are_written()
    {
        var hints = Identity("en", results: new WrittenResult[] { new("Compliant", "GroupPolicy", false), new("Deviates", "Unknown", false), new("Manual", null, false) }).Hints;
        Assert.Equal("For 1 setting the source could not be determined with certainty (see the note of the setting).", Assert.Single(hints).Text);
        Assert.Empty(Identity("de").Hints);
    }

    // ---------------------------------------------------------------- the findings file

    private async Task<JsonElement> RunAsync(string seed, string language, params string[] extra)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "data", "baseline", seed);
        var folder = Path.Combine(_folder, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var args = new[] { "--simulate", "--data-seed", path, "--language", language, "--output", Path.Combine(folder, language) }.Concat(extra).ToArray();
        var exit = await new BaselineRunner(new StringWriter(), new StringWriter(), new StringReader(string.Empty), interactive: false).RunAsync(args);
        Assert.True(exit is 0 or 3);
        using var document = JsonDocument.Parse(File.ReadAllText(Directory.GetFiles(folder, $"{language}*.json").Single()));
        return document.RootElement.Clone();
    }

    [Theory]
    [InlineData("de", "Durchführung des Baseline-Checks", "Sollwert: ")]
    [InlineData("en", "How the baseline check is performed", "Expected: ")]
    public async Task The_findings_file_carries_the_report_content_and_a_recommendation_for_each_open_setting(string language, string title, string target)
    {
        var root = await RunAsync("seed-server2022-member.json", language, "--benchmark", "cis-server2022");
        var content = root.GetProperty("reportContent");
        Assert.Equal("Windows Security Baseline", content.GetProperty("subject").GetString());
        Assert.Equal("CIS Controls v8.1", content.GetProperty("controlsLabel").GetString());
        Assert.False(content.TryGetProperty("collectiveNotes", out _));
        var method = content.GetProperty("method");
        Assert.Equal(title, method.GetProperty("title").GetString());
        var baseline = root.GetProperty("scannerData").GetProperty("baseline");
        Assert.Contains(root.GetProperty("scannerData").GetProperty("summary").GetProperty("total").GetInt32().ToString(), method.GetProperty("steps")[2].GetProperty("text").GetString());
        Assert.Equal(new[] { "CIS-x.y.z" }, method.GetProperty("identifiers").EnumerateArray().Select(i => i.GetProperty("id").GetString()));
        Assert.Equal(0, method.GetProperty("identifierNotes").GetArrayLength());
        Assert.Equal(language == "de" ? "Simulation · Administrator" : "Simulation · administrator", content.GetProperty("mode").GetString());
        Assert.Equal(baseline.GetProperty("name").GetString() + (language == "de" ? " · Stufe 1" : " · Level 1"), content.GetProperty("baselineLabel").GetString());
        Assert.Equal((language == "de" ? "Baseline-Check · " : "Baseline check · ") + baseline.GetProperty("name").GetString(),
            root.GetProperty("metadata").GetProperty("profileTitle").GetString());
        Assert.Contains($"{root.GetProperty("areas").GetArrayLength()} ", content.GetProperty("areasLead").GetString());
        // the hints are the notes of format 4.0, the titles of the work packages are in the action plan
        Assert.False(content.TryGetProperty("hints", out _));
        Assert.False(content.TryGetProperty("packages", out _));
        Assert.NotEqual(0, root.GetProperty("notes").GetArrayLength());
        Assert.All(root.GetProperty("notes").EnumerateArray(), n => Assert.False(string.IsNullOrWhiteSpace(n.GetProperty("text").GetString())));
        Assert.Equal(language == "de" ? "Erfüllt (Windows-Standard)" : "Met (Windows default)", content.GetProperty("statusLabels").GetProperty("DefaultCompliant").GetString());
        Assert.True(content.GetProperty("implementationKinds").TryGetProperty("GroupPolicy", out _));
        Assert.True(content.GetProperty("excludedReasons").TryGetProperty("byLevel", out _));

        var openIds = new List<string>();
        foreach (var item in root.GetProperty("items").EnumerateArray())
        {
            var recommendation = item.GetProperty("recommendation").GetString()!;
            var open = item.GetProperty("status").GetString() is "Deviates" or "NotConfigured";
            Assert.Equal(open, item.GetProperty("displayStatus").GetString() == "fail");
            Assert.Equal(open, recommendation.Length > 0);
            if (open)
            {
                Assert.Contains(target + item.GetProperty("setting").GetProperty("expected").GetString(), recommendation);
                openIds.Add(item.GetProperty("id").GetString()!);
            }
        }

        // every open setting is in exactly one work package of the action plan, and every package has a title and a goal in the language of the file
        var packages = root.GetProperty("actionPlan").GetProperty("phases").EnumerateArray().SelectMany(p => p.GetProperty("packages").EnumerateArray()).ToList();
        Assert.NotEmpty(packages);
        Assert.Equal(openIds.Order(StringComparer.Ordinal), packages.SelectMany(p => p.GetProperty("itemIds").EnumerateArray().Select(i => i.GetString()!)).Order(StringComparer.Ordinal));
        Assert.All(packages, p => Assert.False(string.IsNullOrWhiteSpace(p.GetProperty("title").GetString())));
        Assert.All(packages, p => Assert.False(string.IsNullOrWhiteSpace(p.GetProperty("goal").GetString())));
    }

    [Theory]
    [InlineData("seed-server2022-member.json", "cis-server2022")]
    [InlineData("seed-windows11.json", "cis-win11")]
    [InlineData("seed-server2022-dc.json", "microsoft-server2022-dc")]
    public async Task A_package_of_a_group_policy_object_names_that_object_with_its_id_and_link(string seed, string benchmark)
    {
        var root = await RunAsync(seed, "en", "--benchmark", benchmark);
        var (byGpo, others) = PackagesByGpo(root);
        Assert.NotEmpty(byGpo);
        foreach (var (package, layer) in byGpo)
        {
            var gpo = package.GetProperty("gpo");
            Assert.Equal(layer.GetProperty("name").GetString(), gpo.GetProperty("name").GetString());
            Assert.Equal(layer.GetProperty("id").GetString(), gpo.GetProperty("id").GetString());
            Assert.Equal(layer.GetProperty("link").GetString(), gpo.GetProperty("link").GetString());
            Assert.Matches("^\\{[0-9A-Fa-f-]{36}\\}$", gpo.GetProperty("id").GetString());
            Assert.False(string.IsNullOrEmpty(gpo.GetProperty("link").GetString()));
        }

        Assert.All(others, p => Assert.False(p.TryGetProperty("gpo", out _)));
    }

    [Fact]
    public async Task An_anonymized_package_names_its_group_policy_object_without_id_and_link()
    {
        var root = await RunAsync("seed-server2022-dc.json", "en", "--benchmark", "microsoft-server2022-dc", "--anonymize");
        var (byGpo, others) = PackagesByGpo(root);
        Assert.NotEmpty(byGpo);
        foreach (var (package, layer) in byGpo)
        {
            var gpo = package.GetProperty("gpo");
            Assert.Matches("^GPO-[0-9]+$", gpo.GetProperty("name").GetString());
            Assert.Equal(layer.GetProperty("name").GetString(), gpo.GetProperty("name").GetString());
            Assert.Equal(JsonValueKind.Null, gpo.GetProperty("id").ValueKind);
            Assert.Equal(JsonValueKind.Null, gpo.GetProperty("link").ValueKind);
        }

        Assert.All(others, p => Assert.False(p.TryGetProperty("gpo", out _)));
    }

    /// <summary>
    /// The packages of the plan split into those of a Group Policy object (a wrong value: id <c>gpo:</c>; an overridden value: id <c>override:</c>), each
    /// with the layer of its settings that it names (the layer of the implementation, or the first overridden layer), and all others.
    /// </summary>
    private static (List<(JsonElement Package, JsonElement Layer)> ByGpo, List<JsonElement> Others) PackagesByGpo(JsonElement root)
    {
        var items = root.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("id").GetString()!);
        var byGpo = new List<(JsonElement, JsonElement)>();
        var others = new List<JsonElement>();
        foreach (var package in root.GetProperty("actionPlan").GetProperty("phases").EnumerateArray().SelectMany(p => p.GetProperty("packages").EnumerateArray()))
        {
            var id = package.GetProperty("id").GetString()!;
            if (!id.StartsWith("gpo:", StringComparison.Ordinal) && !id.StartsWith("override:", StringComparison.Ordinal))
            {
                others.Add(package);
                continue;
            }

            var layers = package.GetProperty("itemIds").EnumerateArray().Select(i =>
            {
                var implementation = items[i.GetString()!].GetProperty("setting").GetProperty("implementation");
                return id.StartsWith("gpo:", StringComparison.Ordinal)
                    ? implementation.GetProperty("layer")
                    : implementation.GetProperty("overridden").EnumerateArray().First(o => o.GetProperty("layer").ValueKind == JsonValueKind.Object).GetProperty("layer");
            }).ToList();
            // a package is one object (by id, or by name without one); its user part may carry another name, the package names the first layer it met
            Assert.Single(layers.Select(l => l.GetProperty("id").GetString() ?? l.GetProperty("name").GetString()).Distinct());
            if (layers[0].GetProperty("kind").GetString() != "domain-gpo")
            {
                // a value the local Group Policy overrides: there is no Group Policy object of the domain to name
                Assert.False(package.TryGetProperty("gpo", out var none) && none.ValueKind != JsonValueKind.Null);
                continue;
            }

            var named = package.GetProperty("gpo").GetProperty("name").GetString();
            byGpo.Add((package, layers.First(l => l.GetProperty("name").GetString() == named)));
        }

        return (byGpo, others);
    }

    [Fact]
    public async Task An_anonymized_file_names_no_group_policy_object_and_no_link_in_the_recommendations()
    {
        var root = await RunAsync("seed-server2025-dc.json", "en", "--benchmark", "microsoft-server2025-dc", "--anonymize");
        var notes = root.GetProperty("reportContent").GetProperty("method").GetProperty("notes").EnumerateArray().Select(n => n.GetString()).ToList();
        Assert.Contains("The computer name, the domain and the names of the Group Policy objects are replaced by fixed labels (--anonymize).", notes);

        var open = root.GetProperty("items").EnumerateArray()
            .Where(r => r.GetProperty("status").GetString() is "Deviates" or "NotConfigured").ToList();
        static JsonElement Implementation(JsonElement item) => item.GetProperty("setting").GetProperty("implementation");
        var byGroupPolicy = open.Where(r => Implementation(r).ValueKind == JsonValueKind.Object
                                            && Implementation(r).GetProperty("kind").GetString() == "GroupPolicy").ToList();
        Assert.NotEmpty(byGroupPolicy);
        foreach (var result in byGroupPolicy)
        {
            var name = Implementation(result).GetProperty("layer").GetProperty("name").GetString();
            Assert.Matches(@"^GPO-[0-9]+( \(user\))?$", name);
            Assert.StartsWith($"Change it in the Group Policy “{name}”. Expected: ", result.GetProperty("recommendation").GetString());
        }

        var overridden = open.First(r => Implementation(r).ValueKind == JsonValueKind.Object
                                         && Implementation(r).GetProperty("kind").GetString() == "LocalSetting"
                                         && Implementation(r).GetProperty("overridden").GetArrayLength() > 0);
        var first = Implementation(overridden).GetProperty("overridden")[0];
        Assert.StartsWith($"A local value overrides the Group Policy “{first.GetProperty("layer").GetProperty("name").GetString()}” (it says {first.GetProperty("value").GetString()}).",
            overridden.GetProperty("recommendation").GetString());
        Assert.DoesNotContain(open, r => r.GetProperty("recommendation").GetString()!.Contains("verknüpft"));
    }
}
