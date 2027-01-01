#!/usr/bin/env python3
"""Checks of tools/extract_baseline_cis_pdf.py on a made-up text in the layout of the Google Chrome benchmarks (no trailing spaces, the sentence
"registry location which should be set to ...", the watermark of an archived benchmark). Run: python3 tools/test_extract_baseline_cis_pdf.py"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extract_baseline_cis_pdf as extractor  # noqa: E402

AUDIT = "Navigate to the UI Path articulated in the Remediation section and confirm it is set as\nprescribed. This group policy setting is backed by the following registry location which\n"


def recommendation(number, title, audit):
    return (f"{number} (L1) {title} (Automated)\nProfile Applicability:\nLevel 1 (L1) - Corporate/Enterprise Environment (general use)\n"
            f"Description:\nSome text.\nAudit:\n{audit}\nRemediation:\nSome text.\n")


TEXT = "".join([
    recommendation("1.1", "Ensure 'Allow queries to a time service' is\nset to 'Enabled'",
                   AUDIT + "should be set to 1:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:NetworkTimeQueriesEnable\nARCHIVED\nd"),
    recommendation("1.2", "Ensure 'Protection level' is set to 'Enabled: Standard'", AUDIT + "should be set to 1 or 2:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:ProtectionLevel"),
    recommendation("1.3", "Ensure 'Mode' is set to 'Enabled: Secure'", AUDIT + "should be set to secure:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:Mode"),
    recommendation("1.4", "Ensure 'Proxy' does not contain 'auto_detect'", AUDIT + "should NOT be set to auto_detect:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:ProxyMode"),
    recommendation("1.5", "Ensure 'Check period' is set to any value except '0'", AUDIT + "should be set to any value except 0.\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Update:CheckPeriod"),
    recommendation("1.6", "Ensure 'Cache size' is set to 'Enabled: 250609664'",
                   AUDIT + "should be set to ef00000 (250609664 in hexadecimal format):\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:CacheSize"),
    recommendation("1.7", "Ensure 'List of allowed domains' is set to 'Disabled'",
                   "Navigate to the UI Path. This registry path will not exist if it is set to Disabled:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser\\AllowedDom\nains\\"),
    recommendation("1.8", "Ensure 'Allowed sites' Is Configured",
                   AUDIT + "should be set individually to your organization's allowed URLs:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser\\AllowedSites\\<number> = <url>\n"
                   "Example:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser\\AllowedSites\\1 = https://www.example.com"),
    recommendation("1.9", "Ensure 'Blocklist' is set to 'Enabled: *'", AUDIT + "should be set to *:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser\\Blocklist:1"),
    # the wording of the Edge benchmark
    recommendation("1.10", "Ensure 'Auto-update check period override' is set to any value except '0'",
                   AUDIT + "should be set to any REG_DWORD value except 0.\nHKLM\\SOFTWARE\\Policies\\Test\\Update:AutoUpdateCheckPeriodMinutes"),
    # the wording of the Defender benchmark
    recommendation("1.11", "Ensure 'Time for a daily scan' is set to 'Enabled: 1' or higher",
                   "Navigate to the UI Path. This group policy setting is backed by the following registry location with a\nREG_DWORD value of 1 or higher.\n"
                   "HKLM\\SOFTWARE\\Policies\\Test\\Scan:ScheduleTime"),
])


class ChromeSentenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            source, output = Path(folder) / "browser.txt", Path(folder) / "catalog.json"
            source.write_text(TEXT, encoding="utf-8")
            subprocess.run([sys.executable, str(HERE / "extract_baseline_cis_pdf.py"), str(source), str(output), "--catalog-id", "test-browser",
                            "--id-prefix", "TB-", "--benchmark", "Test Browser Benchmark"], check=True, capture_output=True)
            cls.settings = {s["cisId"]: s for s in json.loads(output.read_text(encoding="utf-8"))["settings"]}

    def check(self, cis_id, operator, expected, key=None, name=None):
        s = self.settings[cis_id]
        self.assertEqual((operator, expected), (s["operator"], s["expected"]), cis_id)
        self.assertNotEqual(False, s.get("automated"), cis_id)
        if key:
            self.assertEqual(key, s["key"], cis_id)
        if name:
            self.assertEqual(name, s["name"], cis_id)

    def test_numbers_text_and_lists(self):
        # a path cut by the wrap is joined without a space, the watermark is dropped, the title keeps its spaces
        self.check("1.1", "eq", 1, r"software\policies\test\browser", "NetworkTimeQueriesEnabled")
        self.assertEqual("Ensure 'Allow queries to a time service' is set to 'Enabled'", self.settings["1.1"]["title"])
        self.check("1.2", "oneOf", [1, 2])
        self.check("1.3", "eq", "secure")
        self.check("1.4", "ne", "auto_detect")
        self.check("1.5", "ne", 0)
        self.check("1.6", "eq", 250609664)
        self.check("1.9", "eq", "*", r"software\policies\test\browser\blocklist", "1")
        self.check("1.10", "ne", 0, r"software\policies\test\update", "AutoUpdateCheckPeriodMinutes")
        self.check("1.11", "ge", 1, r"software\policies\test\scan", "ScheduleTime")

    def test_an_empty_list_policy_and_one_set_by_the_organization(self):
        self.check("1.7", "notConfigured", 0, r"software\policies\test\browser\alloweddomains", "1")
        self.assertTrue(self.settings["1.7"]["absentMeets"])
        manual = self.settings["1.8"]
        self.assertEqual(False, manual["automated"])
        self.assertEqual((r"software\policies\test\browser\allowedsites", "1"), (manual["key"], manual["name"]))
        self.assertEqual(11, len(self.settings))


# the table of contents of an application benchmark (both layouts of the dot leaders) and three recommendations below its headings
OUTLINE = ("1 Enforced Defaults. . . . . . . . . . . . 18\n1.1 HTTP authentication. . . . . . . . . . 18\n"
           "1.1.1 (L1) Ensure 'Cross-origin prompts' is set to 'Disabled' (Automated). . . . . 19\n"
           "2 Privacy .................................................. 80\n")
APPLICATION_TEXT = OUTLINE + "".join([
    recommendation("1.1.1", "Ensure 'Cross-origin HTTP Authentication prompts' is set to 'Disabled'",
                   AUDIT + "should be set to 0:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:AllowCrossOriginAuthPrompt"),
    recommendation("1.26", "Ensure 'Insecure origins' is set to 'Disabled'",
                   "Navigate to the UI Path. This registry path will not exist if it is set to Disabled:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Chrome\\Insecure\\"),
    recommendation("2.1", "Ensure 'Enable search suggestions' is set to 'Disabled'",
                   AUDIT + "should be set to 0:\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Test\\Browser:SearchSuggestEnabled"),
])


class ApplicationBenchmarkTests(unittest.TestCase):
    """--application: the catalog fields of an application, areas and sections from the table of contents, the weight from the title."""

    def run_extractor(self, *options):
        with tempfile.TemporaryDirectory() as folder:
            source, output = Path(folder) / "browser.txt", Path(folder) / "catalog.json"
            source.write_text(APPLICATION_TEXT, encoding="utf-8")
            subprocess.run([sys.executable, str(HERE / "extract_baseline_cis_pdf.py"), str(source), str(output), "--catalog-id", "cis-chrome",
                            "--id-prefix", "TB-", "--benchmark", "Test Browser Benchmark", "--application", "google-chrome", *options],
                           check=True, capture_output=True)
            return json.loads(output.read_text(encoding="utf-8"))

    def test_catalog_fields_areas_sections_and_weights(self):
        catalog = self.run_extractor("--area-level", "1", "--minimum-version", "120", "--archived")
        self.assertEqual(("application", "google-chrome", "120", True),
                         (catalog["scope"], catalog["application"], catalog["minimumVersion"], catalog["archived"]))
        settings = {s["cisId"]: s for s in catalog["settings"]}
        self.assertEqual(("Enforced Defaults", "HTTP authentication", "High"),
                         (settings["1.1.1"]["area"], settings["1.1.1"]["section"], settings["1.1.1"]["severity"]))
        self.assertEqual(("Enforced Defaults", None), (settings["1.26"]["area"], settings["1.26"].get("section")))
        self.assertEqual(("Privacy", "Low"), (settings["2.1"]["area"], settings["2.1"]["severity"]))

    def test_a_fixed_area_and_the_corrections_of_a_benchmark(self):
        settings = {s["cisId"]: s for s in self.run_extractor("--area", "Test Browser", "--area-level", "0")["settings"]}
        self.assertEqual(("Test Browser", "Enforced Defaults > HTTP authentication"), (settings["1.1.1"]["area"], settings["1.1.1"]["section"]))
        # CORRECTIONS: the audit of cis-chrome 1.26 leaves "Google" out of the path
        self.assertEqual(r"software\policies\google\chrome\overridesecurityrestrictionsoninsecureorigin", settings["1.26"]["key"])


# a list policy of the Edge benchmark: the audit names a value of the Edge key that must not exist
EDGE_TEXT = recommendation("1.78", "Ensure 'Configure the list of names that will bypass the HSTS policy check' is set to 'Disabled'",
                           "Navigate to the UI Path articulated in the Remediation section and confirm it is set as\nprescribed. This group policy setting "
                           "is in effect when the following registry value does\nnot exist.\nHKLM\\SOFTWARE\\Policies\\Microsoft\\Edge:HSTSPolicyBypassList")


class EdgeCorrectionTests(unittest.TestCase):
    def test_a_list_policy_is_checked_by_its_first_entry(self):
        with tempfile.TemporaryDirectory() as folder:
            source, output = Path(folder) / "edge.txt", Path(folder) / "catalog.json"
            source.write_text(EDGE_TEXT, encoding="utf-8")
            subprocess.run([sys.executable, str(HERE / "extract_baseline_cis_pdf.py"), str(source), str(output), "--catalog-id", "cis-edge",
                            "--id-prefix", "CISEDGE-", "--benchmark", "Test Edge Benchmark", "--application", "microsoft-edge"],
                           check=True, capture_output=True)
            setting = json.loads(output.read_text(encoding="utf-8"))["settings"][0]
        self.assertEqual((r"software\policies\microsoft\edge\hstspolicybypasslist", "1", "notConfigured", True),
                         (setting["key"], setting["name"], setting["operator"], setting["absentMeets"]))
        self.assertEqual("High", setting["severity"])


# a recommendation directly below chapter 1 between the subchapters, as in the Defender benchmark
DEFENDER_TEXT = "".join([
    "1 Microsoft Defender Antivirus ........ 16\n1.10 Real-time Protection ........ 91\n",
    recommendation("1.10.5", "Ensure 'Turn off real-time protection' is set to 'Disabled'",
                   AUDIT + "should be set to 0:\nHKLM\\SOFTWARE\\Policies\\Test:DisableRealtimeMonitoring"),
    recommendation("1.17", "Ensure 'Control whether exclusions are visible to local users' is set to 'Enabled'",
                   AUDIT + "should be set to 1:\nHKLM\\SOFTWARE\\Policies\\Test:HideExclusionsFromLocalUsers"),
])


class DefenderTests(unittest.TestCase):
    def test_areas_are_the_subchapters_and_the_weight_has_its_own_words(self):
        with tempfile.TemporaryDirectory() as folder:
            source, output = Path(folder) / "defender.txt", Path(folder) / "catalog.json"
            source.write_text(DEFENDER_TEXT, encoding="utf-8")
            subprocess.run([sys.executable, str(HERE / "extract_baseline_cis_pdf.py"), str(source), str(output), "--catalog-id", "test-defender",
                            "--id-prefix", "TD-", "--benchmark", "Test Defender Benchmark", "--application", "microsoft-defender-antivirus",
                            "--area-level", "2"], check=True, capture_output=True)
            settings = json.loads(output.read_text(encoding="utf-8"))["settings"]
        self.assertEqual([("Real-time Protection", "High"), ("Microsoft Defender Antivirus", "Medium")], [(s["area"], s["severity"]) for s in settings])


class IntuneTests(unittest.TestCase):
    def test_a_rule_is_read_by_its_guid(self):
        guid = "56a863a9-875e-4185-98a7-b882c64b5ce5"
        audit = f"2. Navigate to the following registry location and confirm the\nvalue contains {guid}=1 (Block) or {guid}=2 (Audit).\nHKLM\\SOFTWARE\\X:Y"
        self.assertEqual((guid, [1, 2]), extractor.asr_rule(audit))
        self.assertIsNone(extractor.asr_rule("a REG_DWORD value of 1. HKLM\\SOFTWARE\\X:Y"))

    def test_at_least_one_but_not_zero(self):
        self.assertEqual(("ge", 1, False), extractor.parse_value("1 or higher, but not 0"))

    def test_a_missing_value_or_a_number(self):
        audit = ["This policy setting is in effect when the following registry value does not exist, or when it ", "exists with a value of 1: ", "HKLM\\SOFTWARE\\Policies\\X:Allow"]
        entry = extractor.build("2.3", "Ensure 'Allow' is set to 'Allowed' (Automated)", {"Audit": audit}, {})[0]
        self.assertEqual(("eq", 1, True), (entry["operator"], entry["expected"], entry["absentMeets"]))


class RoleVariantTests(unittest.TestCase):
    PATHS = ["System\\Print", "System\\Services\\CertSvc", "System\\Services\\WINS"]
    REMEDIATION = ("When a server holds the Active Directory Certificate Services Role with Certification Authority Role\nService, the above list should also "
                   "include: x When a server has the WINS Server Feature installed, the above list should also include: y")

    def test_paths_of_a_role_are_only_expected_with_the_role(self):
        entry = {"operator": "sameSet", "expected": self.PATHS, "appliesTo": "Both", "hive": "Machine"}
        variants = extractor.role_variants(entry, {"Remediation": self.REMEDIATION})
        self.assertEqual([self.PATHS[:1], self.PATHS[:2], [self.PATHS[0], self.PATHS[2]]], [v["expected"] for v in variants])
        self.assertEqual([True, False, False], [extractor.applies_in_group_policy(v, "domaincontroller") for v in variants])
        self.assertEqual([entry], extractor.role_variants(entry, {"Remediation": "no role is named"}))

    def test_ad_scope_leaves_out_what_group_policy_of_the_computers_does_not_show(self):
        entry = {"appliesTo": "MS", "hive": "Machine"}
        self.assertFalse(extractor.applies_in_group_policy(entry, "domaincontroller"))
        self.assertTrue(extractor.applies_in_group_policy(entry, "workstation"))
        self.assertFalse(extractor.applies_in_group_policy(dict(entry, appliesTo="Both", hive="User"), "domaincontroller"))
        self.assertFalse(extractor.applies_in_group_policy(dict(entry, appliesTo="Both", automated=False), "domaincontroller"))


if __name__ == "__main__":
    unittest.main()
