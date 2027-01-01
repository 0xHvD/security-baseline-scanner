#!/usr/bin/env python3
"""Builds the BSI baseline of Windows 10 (catalog bsi-win10) from the SiSyPHuS Win10 documents of the BSI.

Usage: tools/extract_baseline_bsi.py <folder> <output json> --titles <finding list csv> [--titles ...]
                                     [--spreadsheet "Windows 10 Version 1809 and Windows Server 2019 Security Baseline.zip"]

  tools/extract_baseline_bsi.py baselines-benchmarks/bsi-sysiphus src/ADSecurityScanner.Baseline.Core/Resources/baseline-bsi-win10.json \\
      --spreadsheet "Windows 10 Version 1809 and Windows Server 2019 Security Baseline.zip" \\
      --titles <finding lists>/finding_list_bsi_sisyphus_windows_10_nd_machine.csv  (and _ne_machine, _hd_machine, _nd_user, _hd_user)

The folder holds the documents of the BSI project SiSyPHuS Win10 (written for Windows 10 LTSC 2019, version 1809):
  Workpackage12_GPOs_V1_1/                       six GPO backups: ND, NE and HD computer, ND/NE and HD user, logging (ND, NE, HD)
  Workpackage11_Einstellungen_Haertungsempfehlung_V1_1.xlsx   the hardening recommendations, numbered (Lfd. Nr.), with the scenario
  Konfigurationsempfehlungen_zur_Haertung_von_Windows_10.pdf   chapter 5: recommendations outside the Group Policy (taken over below)
  Empfehlung_zur_Konfiguration_der_Protokollierung_Win_10.pdf  the logging recommendations, numbered by chapter (4.x, 5.x)

The BSI writes three scenarios: ND (normal protection, domain member), NE (normal protection, computer without a domain) and HD (high protection,
domain member; it needs the settings of ND as well). In the catalog a setting of ND and NE with the same value is one setting (profile "ND, NE"), a
setting of ND only has the condition "Domain-joined" (profile "ND"), one of NE only "Not domain-joined" (profile "NE"); the logging GPO applies to
all three scenarios ("ND, NE"). HD is the profile "HD", checked at level 2 (--level 2) together with the normal ones. Where HD asks for a stricter
value than ND (the PowerShell execution policy), the ND setting accepts the HD value as well.

The values come from the GPO backups (registry.pol, GptTmpl.inf, audit.csv, Preferences/Registry/Registry.xml and the startup script
Set-Eventlog.ps1 of the logging GPO, which sets the event logs through wevtutil, that is in the registry key of the channel). The user rights are
not in the GPO backups: they come from the spreadsheet (German account names, translated to SIDs below). The ids carry the number of the
recommendation: BSIW10-<Lfd. Nr.> for the spreadsheet, BSIW10-L<chapter> for the logging document, BSIW10-H<chapter> for chapter 5 of the
hardening document; a second value of the same recommendation gets -2, -3, the variants by domain membership or role A and B. The number is
found through the finding lists of the BSI scenarios (csv; see NOTICE.md), whose ids are the Lfd. Nr. of the spreadsheet; they and the
documentation spreadsheet of the Microsoft Security Baseline 1809 give the English names of the settings.

Not taken over, with a line on stderr: deletions of the Group Policy engine (**del., **delvals.) and the version of the firewall policy. The SACLs of the
logging GPO (registry keys to audit) and the recommendations of chapter 5 that no value shows (WDAC, PowerShell 2.0, language mode, remoting, JEA,
firmware) are manual checks. Standard library only.
"""
import argparse
import collections
import csv
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def load_module(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sct = load_module("extract_baseline_sct", "extract_baseline_sct.py")
base = sct.base

SOURCE = "BSI SiSyPHuS Win10"
BENCHMARK = "BSI SiSyPHuS Win10: hardening and logging recommendations for Windows 10 V1.1"
PREFIX = "BSIW10-"
NORMAL, DOMAIN_ONLY, STANDALONE_ONLY, HIGH = "ND, NE", "ND", "NE", "HD"

# the GPO backups by folder name
GPO_SCENARIOS = [(r"\(HD\) - Computer", HIGH), (r"\(HD\) - Benutzer", HIGH), (r"\(ND, NE\) - Benutzer", NORMAL), (r"\(ND\) - Computer", DOMAIN_ONLY),
                 (r"\(NE\) - Computer", STANDALONE_ONLY), (r"Protokollierung", "log")]
GPO_LABELS = {HIGH: "HD", NORMAL: "ND, NE", DOMAIN_ONLY: "ND", STANDALONE_ONLY: "NE", "log": "Protokollierung (ND, NE, HD)"}

# German account names of the spreadsheet. "Gast" stands for the group Guests, as in the CIS Benchmark and the Microsoft Security Baseline the
# recommendations are taken from (the account Guest has a SID of its own on every computer).
ACCOUNTS = {"administratoren": "S-1-5-32-544", "benutzer": "S-1-5-32-545", "gast": "S-1-5-32-546", "gäste": "S-1-5-32-546", "lokaler dienst": "S-1-5-19",
            "netzwerkdienst": "S-1-5-20", "dienst": "S-1-5-6", "anonymous-anmeldung": "S-1-5-7", "lokales konto": "S-1-5-113",
            "remotedesktopbenutzer": "S-1-5-32-555", "window manager\\window manager group": "S-1-5-90-0",
            "nt service\\wdiservicehost": "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420",
            "nt virtual machine\\virtuelle computer": "S-1-5-83-0", "iis_iusrs": "S-1-5-32-568"}
HYPER_V_ACCOUNT, IIS_ACCOUNT, LOCAL_ACCOUNT = "S-1-5-83-0", "S-1-5-32-568", "S-1-5-113"
HYPER_V, NO_HYPER_V = "Hyper-V Role installed", "Hyper-V Role NOT installed"
IIS, NO_IIS = "IIS Role installed", "IIS Role NOT installed"

# names of the account policies in the finding lists (Method accountpolicy) by the name in the security template
ACCOUNT_POLICY_NAMES = {"length of password history maintained": "passwordhistorysize", "maximum password age": "maximumpasswordage",
                        "minimum password length": "minimumpasswordlength", "minimum password age": "minimumpasswordage",
                        "account lockout threshold": "lockoutbadcount", "account lockout duration": "lockoutduration",
                        "reset account lockout counter": "resetlockoutcount"}

# The logging document: the number of each recommendation by the value it sets (identity as in identity_of)
LOGGING_REGISTRY = {
    (r"system\currentcontrolset\control\lsa", "crashonauditfail"): "4.1.1",
    (r"system\currentcontrolset\control\lsa", "scenoapplylegacyauditpolicy"): "4.1.2",
    (r"system\currentcontrolset\services\eventlog\security", "warninglevel"): "4.3.1.1",
    (r"software\policies\microsoft\windows\eventlog\application", "maxsize"): "4.3.2.1.1",
    (r"software\policies\microsoft\windows\eventlog\application", "retention"): "4.3.2.1.2",
    (r"software\policies\microsoft\windows\eventlog\setup", "maxsize"): "4.3.2.2.1",
    (r"software\policies\microsoft\windows\eventlog\setup", "retention"): "4.3.2.2.2",
    (r"software\policies\microsoft\windows\eventlog\security", "maxsize"): "4.3.2.3.1",
    (r"software\policies\microsoft\windows\eventlog\security", "retention"): "4.3.2.3.2",
    (r"software\policies\microsoft\windows\eventlog\system", "maxsize"): "4.3.2.4.1",
    (r"software\policies\microsoft\windows\eventlog\system", "retention"): "4.3.2.4.2",
    (r"software\microsoft\windows\currentversion\policies\system\audit", "processcreationincludecmdline_enabled"): "4.3.3.1",
    (r"software\policies\microsoft\windows\powershell\modulelogging", "enablemodulelogging"): "4.3.4.1",
    (r"software\policies\microsoft\windows\powershell\modulelogging\modulenames", "*"): "4.3.4.1",
    (r"software\policies\microsoft\windows\powershell\scriptblocklogging", "enablescriptblocklogging"): "4.3.4.2",
    (r"software\policies\microsoft\windows\powershell\transcription", "enabletranscripting"): "4.3.4.3",
    (r"software\policies\microsoft\windows\powershell\transcription", "enableinvocationheader"): "4.3.4.3",
    (r"software\policies\microsoft\windows\powershell\transcription", "outputdirectory"): "4.3.4.3",
    (r"system\currentcontrolset\control\wmi\autologger\eventlog-system\{1b6b0772-251b-4d42-917d-faca166bc059}", "enabled"): "5.3.1.7",
    (r"system\currentcontrolset\control\wmi\autologger\eventlog-system\{7d5387b0-cbe0-11da-a94d-0800200c9a66}", "enabled"): "5.3.1.8",
}
# policies that the spreadsheet wants "Deaktiviert" and whose GPO only deletes the value (**del.)
DISABLED_POLICIES = {("software\\microsoft\\windows\\currentversion\\policies\\system", "disablebkgndgrouppolicy"),
                     ("software\\policies\\microsoft\\windows defender\\spynet", "spynetreporting")}

# rows of the spreadsheet that no GPO sets because the value depends on the organization or the computer: (row, setting)
POLICY_SYSTEM = "software\\microsoft\\windows\\currentversion\\policies\\system"
SPREADSHEET_ONLY = {
    "209": dict(group="Registry", area="Security options", title="Interactive logon: Message title for users attempting to log on", hive="Machine",
                key=POLICY_SYSTEM, name="LegalNoticeCaption", operator="matches", expected=".+", severity="Low"),
    "231": dict(group="Registry", area="Security options", title="Interactive logon: Message text for users attempting to log on", hive="Machine",
                key=POLICY_SYSTEM, name="LegalNoticeText", operator="matches", expected=".+", severity="Low"),
    "235": dict(group="SecurityOption", area="Security options", title="Accounts: Rename administrator account", hive="Machine", key="systemaccess",
                name="NewAdministratorName", operator="ne", expected="Administrator", severity="Medium"),
    # the guest account is "Guest", on a German Windows "Gast"
    "238": dict(group="SecurityOption", area="Security options", title="Accounts: Rename guest account", hive="Machine", key="systemaccess",
                name="NewGuestName", operator="matches", expected="^(?!(Guest|Gast)$).+$", severity="Low"),
}

# numbers of the spreadsheet that the finding lists do not give or give wrongly (they list 365, the public profile, under the private profile)
NUMBERS = {
    ("software\\policies\\microsoft\\windowsfirewall\\publicprofile", "defaultoutboundaction"): "365",
    ("software\\policies\\microsoft\\windowsfirewall\\privateprofile", "defaultoutboundaction"): "371",
    # the finding lists swap 63 and 64 (registry policy processing); security policy processing has one row (65) for both values
    ("software\\policies\\microsoft\\windows\\group policy\\{35378eac-683f-11d2-a89a-00c04fbbcfa2}", "nogpolistchanges"): "63",
    ("software\\policies\\microsoft\\windows\\group policy\\{35378eac-683f-11d2-a89a-00c04fbbcfa2}", "nobackgroundpolicy"): "64",
    ("software\\policies\\microsoft\\windows\\group policy\\{827d319e-6eac-11d2-a4ea-00c04f79f83a}", "nobackgroundpolicy"): "65",
    ("systemaccess", "enableadminaccount"): "236",
    ("systemaccess", "enableguestaccount"): "237",
    ("software\\microsoft\\windows nt\\currentversion\\winlogon", "passwordexpirywarning"): "227",
    ("software\\policies\\microsoft\\windows\\group policy\\{827d319e-6eac-11d2-a4ea-00c04f79f83a}", "nogpolistchanges"): "65",
    ("software\\policies\\microsoft\\windows\\cloudcontent", "includeenterprisespotlight"): "114",
    ("software\\policies\\microsoft\\windows\\system", "shellsmartscreenlevel"): "173",
    # the NE GPO sets it, the spreadsheet has it for HD only
    ("software\\policies\\microsoft\\windowsinkworkspace", "allowsuggestedappsinwindowsinkworkspace"): "176",
}
FIREWALL_PROFILES = {"domainprofile": "4.2.1", "privateprofile": "4.2.2", "publicprofile": "4.2.3"}
FIREWALL_LOGGING = {"logfilepath": 1, "logfilesize": 2, "logdroppedpackets": 3, "logsuccessfulconnections": 4}
# the logging document asks for at least ("oder größer") or at most ("oder weniger") the value the GPO sets
LOGGING_OPERATORS = {"logfilesize": "ge", "maxsize": "ge", "warninglevel": "le"}
LOGGING_AUDIT = {
    "0cce923f": "5.1.1.1", "0cce9235": "5.1.1.2", "0cce9217": "5.1.1.3", "0cce9249": "5.1.1.4", "0cce9216": "5.1.1.5", "0cce9215": "5.1.1.6",
    "0cce921c": "5.1.1.7", "0cce921b": "5.1.1.8", "0cce9214": "5.2.1.1", "0cce9210": "5.2.1.2", "0cce9211": "5.2.1.3", "0cce9212": "5.2.1.4",
    "0cce9224": "5.2.1.5", "0cce9244": "5.2.1.6", "0cce9227": "5.2.1.7", "0cce9245": "5.2.1.8", "0cce9248": "5.2.1.9", "0cce9237": "5.3.1.1",
    "0cce922f": "5.3.1.2", "0cce9230": "5.3.1.3", "0cce9231": "5.3.1.4", "0cce9232": "5.3.1.5", "0cce9234": "5.3.1.6", "0cce922b": "5.5.1.1",
    "0cce9228": "5.5.1.2", "0cce921e": "5.6.1.1"}
# the event logs of Set-Eventlog.ps1 and their recommendation; the DNS client log is "Microsoft-Windows-DNS Client Events/Operational" in the
# document, its channel is Microsoft-Windows-DNS-Client/Operational
LOGGING_CHANNELS = {
    "microsoft-windows-lsa/operational": "5.1.2.1", "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "5.1.2.2",
    "microsoft-windows-terminalservices-localsessionmanager/operational": "5.1.2.3", "microsoft-windows-capi2/operational": "5.2.2.1",
    "microsoft-windows-codeintegrity/operational": "5.2.2.2", "microsoft-windows-grouppolicy/operational": "5.2.2.3",
    "microsoft-windows-kernel-pnp/configuration": "5.2.2.4", "microsoft-windows-taskscheduler/operational": "5.2.2.5",
    "microsoft-windows-wmi-activity/operational": "5.2.2.6", "microsoft-windows-winrm/operational": "5.2.2.7",
    "microsoft-windows-windows firewall with advanced security/firewall": "5.3.2.1",
    "microsoft-windows-windows firewall with advanced security/firewallverbose": "5.3.2.2", "microsoft-windows-dns-client/operational": "5.4.1.1",
    "microsoft-windows-smbclient/connectivity": "5.4.1.2", "microsoft-windows-smbclient/security": "5.4.1.3",
    "microsoft-windows-smbclient/operational": "5.4.1.3", "microsoft-windows-smbserver/operational": "5.4.1.4",
    "microsoft-windows-smbserver/security": "5.4.1.5", "microsoft-windows-powershell/operational": "5.5.2.1"}
CHANNELS_KEY = "software\\microsoft\\windows\\currentversion\\winevt\\channels\\"
TPM_PROVIDERS = {"{1b6b0772-251b-4d42-917d-faca166bc059}": "TPM", "{7d5387b0-cbe0-11da-a94d-0800200c9a66}": "Microsoft-Windows-TPM-WMI"}

# values that neither the spreadsheet of the Microsoft Security Baseline nor the finding lists name
EXTRA_TITLES = {
    ("software\\policies\\microsoft\\windows\\powershell\\modulelogging\\modulenames", "*"): "Turn on Module Logging: Module Names (*)",
    ("system\\currentcontrolset\\control\\wmi\\autologger\\eventlog-system\\{1b6b0772-251b-4d42-917d-faca166bc059}", "enabled"):
        "ETW provider TPM in the System event log session: enabled",
    ("system\\currentcontrolset\\control\\wmi\\autologger\\eventlog-system\\{7d5387b0-cbe0-11da-a94d-0800200c9a66}", "enabled"):
        "ETW provider Microsoft-Windows-TPM-WMI in the System event log session: enabled",
}

DEVICE_GUARD = "software\\policies\\microsoft\\windows\\deviceguard"
WSH = "software\\microsoft\\windows script host\\settings"
VBS_POLICY = "Turn On Virtualization Based Security"
VBS_PATH = r"System\Device Guard"

# chapter 5 of the hardening document: (number, profile, title, value or None for a manual check)
CHAPTER5 = [
    ("5.1.1", HIGH, "Windows Defender Application Control: every WDAC policy is digitally signed", None),
    ("5.1.2", HIGH, "Windows Defender Application Control: the requirements for a secure use of WDAC are met (UEFI, Secure Boot, signed policies)", None),
    ("5.2.1.1", NORMAL, f"{VBS_POLICY}", ("Registry", DEVICE_GUARD, "EnableVirtualizationBasedSecurity", "eq", 1, VBS_PATH)),
    ("5.2.1.1", NORMAL, f"{VBS_POLICY}: Select Platform Security Level (Secure Boot and DMA Protection)",
     ("Registry", DEVICE_GUARD, "RequirePlatformSecurityFeatures", "eq", 3, VBS_PATH)),
    ("5.2.1.2", NORMAL, f"{VBS_POLICY}: Secure Launch Configuration (Enabled)", ("Registry", DEVICE_GUARD, "ConfigureSystemGuardLaunch", "eq", 1, VBS_PATH)),
    ("5.2.2.1", NORMAL, f"{VBS_POLICY}: Credential Guard Configuration (Enabled with UEFI lock)", ("Registry", DEVICE_GUARD, "LsaCfgFlags", "eq", 1, VBS_PATH)),
    ("5.2.2.2", NORMAL, f"{VBS_POLICY}: Virtualization Based Protection of Code Integrity (Enabled with UEFI lock)",
     ("Registry", DEVICE_GUARD, "HypervisorEnforcedCodeIntegrity", "eq", 1, VBS_PATH)),
    ("5.2.3", NORMAL, "Virtualization-based security: the UEFI firmware is enabled and a TPM is present and enabled", None),
    ("5.3.3", NORMAL, "Trusted Platform Module: the TPM is present, enabled and its firmware is up to date", None),
    ("5.4.1.2", NORMAL, "Disable the AutoLogger-DiagTrack-Listener event trace session",
     ("Registry", "system\\currentcontrolset\\control\\wmi\\autologger\\autologger-diagtrack-listener", "Start", "eq", 0, None)),
    ("5.5.1.1", NORMAL, "Disable Windows PowerShell 2.0 (optional feature MicrosoftWindowsPowerShellV2Root)", None),
    ("5.5.1.3", HIGH, "Restrict the PowerShell language mode (ConstrainedLanguage) on the local computer", None),
    ("5.5.1.4", NORMAL, "PowerShell remoting is enabled only where it is needed, and restricted (Just Enough Administration) where it is", None),
    ("5.5.2.1", NORMAL, "Windows Script Host: run trusted (signed) scripts only (TrustPolicy)", ("Registry", WSH, "TrustPolicy", "eq", 2, None)),
    ("5.5.2.2", HIGH, "Disable Windows Script Host", ("Registry", WSH, "Enabled", "eq", 0, None)),
    ("5.5.2.3", HIGH, "Disable Windows Script Host remoting", ("Registry", WSH, "Remote", "eq", 0, None)),
    ("5.6.1", NORMAL, "Firmware: a UEFI administrator password is set", None),
    ("5.6.2", NORMAL, "Firmware: the boot order is restricted to the devices that are needed", None),
    ("5.6.3", NORMAL, "Firmware: legacy firmware functions (legacy boot mode, CSM) are disabled", None),
    ("5.6.4", NORMAL, "Firmware: only firmware updates signed by the manufacturer can be installed, and firmware updates through Windows are enabled", None),
]


def warn(text):
    print(text, file=sys.stderr)


# ------------------------------------------------------------------ sources

class Gpo:
    """A GPO backup of the folder Workpackage12_GPOs_V1_1: <name>/{guid}/DomainSysvol/GPO."""

    def __init__(self, folder):
        self.name = folder.name
        guid = [d for d in folder.iterdir() if d.is_dir() and d.name.startswith("{")]
        if len(guid) != 1:
            raise SystemExit(f"[ERROR] {folder} holds no single GPO backup")
        self.root = guid[0] / "DomainSysvol" / "GPO"
        self.scenario = next((s for pattern, s in GPO_SCENARIOS if re.search(pattern, self.name)), None)
        if self.scenario is None:
            raise SystemExit(f"[ERROR] unknown GPO {self.name}")
        self.label = GPO_LABELS[self.scenario]

    def file(self, *parts):
        path = self.root.joinpath(*parts)
        found = [p for p in path.parent.glob("*") if p.name.lower() == path.name.lower()] if path.parent.exists() else []
        return found[0] if found else None

    def registry(self, hive):
        pol = self.file(hive, "registry.pol")
        return sct.read_pol(pol.read_bytes()) if pol else []

    def template(self):
        inf = self.file("Machine", "microsoft", "windows nt", "SecEdit", "GptTmpl.inf")
        return sct.read_inf(inf.read_bytes()) if inf else {}

    def audit(self):
        """audit.csv with the German column names of this backup."""
        audit = self.file("Machine", "microsoft", "windows nt", "Audit", "audit.csv")
        if not audit:
            return []
        rows = list(csv.DictReader(audit.read_bytes().decode("utf-8-sig").splitlines()))
        return [{"guid": (r.get("Unterkategorie-GUID") or r.get("Subcategory GUID") or "").strip("{}").lower(),
                 "flags": int(r.get("Einstellungswert") or r.get("Setting Value") or 0)} for r in rows]

    def preferences(self):
        """The registry items of Group Policy Preferences: (key, name, type, value)."""
        xml = self.file("Machine", "Preferences", "Registry", "Registry.xml")
        if not xml:
            return []
        text = xml.read_bytes().decode("utf-8-sig")
        out = []
        for props in re.findall(r"<Properties ([^>]*)/>", text):
            a = dict(re.findall(r'(\w+)="([^"]*)"', props))
            if a.get("hive") != "HKEY_LOCAL_MACHINE" or a.get("action") not in ("U", "C", "R"):
                raise SystemExit(f"[ERROR] unexpected preference item {props}")
            kind = {"REG_DWORD": 4, "REG_SZ": 1}[a["type"]]
            value = int(a["value"], 16) if kind == 4 else a["value"]
            out.append((a["key"].rstrip("\\"), a["name"], kind, value))
        return out

    def event_logs(self):
        """The event logs that the startup script Set-Eventlog.ps1 sets with wevtutil: {channel: (enabled, retention, max size in bytes)}."""
        script = self.file("Machine", "Scripts", "Startup", "Set-Eventlog.ps1")
        if not script:
            return {}
        text = script.read_bytes().decode("utf-8-sig")
        names = re.findall(r'"([^"]+)"', re.search(r"\$LogNames = @\((.*?)\)", text, re.S).group(1))
        sizes = dict((n.lower(), int(s)) for n, s in re.findall(r'\$_ -eq "([^"]+)"\)\s*\{\s*\S+wevtutil\.exe set-log \$_ /maxsize:(\d+)', text))
        default = int(re.search(r"else \{\s*\S+wevtutil\.exe set-log \$_ /maxsize:(\d+)", text).group(1))
        if "/enabled:true" not in text or "/retention:false" not in text:
            raise SystemExit("[ERROR] Set-Eventlog.ps1 no longer sets /enabled:true and /retention:false")
        return {n: sizes.get(n.lower(), default) for n in names}

    def registry_keys(self):
        """[Registry Keys] of the security template: (key, security descriptor). The logging GPO sets SACLs this way."""
        out = []
        for line, _ in self.template().get("registry keys", []):
            m = re.match(r'"([^"]+)",\d+,"([^"]*)"', line)
            if m:
                out.append((re.sub(r"^MACHINE\\", "", m.group(1), flags=re.I), m.group(2)))
        return out


class Recommendations:
    """The spreadsheet Workpackage11: {Lfd. Nr.: row} and the scenarios of each row."""

    def __init__(self, path):
        sheets = sct.read_xlsx(Path(path).read_bytes())
        rows = sheets["Konfigurationsempfehlungen"]
        if rows[0].get("A") != "Lfd. Nr." or rows[0].get("F") != "Richtlinienname":
            raise SystemExit("[ERROR] the layout of the spreadsheet changed")
        self.rows = {r["A"]: r for r in rows[1:] if r.get("A")}

    def scenarios(self, number):
        return {s.strip() for s in self.rows[number].get("B", "").split(",")}


class FindingLists:
    """The finding lists of the BSI scenarios: the number (Lfd. Nr.) and the English name of each value."""

    def __init__(self, paths):
        self.registry, self.keys, self.services, self.secedit, self.rights = (collections.defaultdict(set) for _ in range(5))
        self.names, self.service_rows = {}, {}
        for path in paths:
            with open(path, encoding="utf-8-sig", newline="") as stream:
                for row in csv.DictReader(stream):
                    number, method = row["ID"], row["Method"]
                    self.names.setdefault(number, row["Name"])
                    path_ = row.get("RegistryPath") or ""
                    hive = "User" if path_.upper().startswith("HKCU") else "Machine"
                    key = path_.split(":\\", 1)[-1].lower()
                    if method == "Registry":
                        self.registry[(hive, key, row["RegistryItem"].lower())].add(number)
                    elif method == "RegistryList":
                        self.keys[(hive, key)].add(number)
                    elif method == "service":
                        self.services[row["MethodArgument"].lower()].add(number)
                        self.service_rows[number] = row["MethodArgument"]
                    elif method == "secedit":
                        self.secedit[row["MethodArgument"].split("\\")[-1].lower()].add(number)
                    elif method == "accountpolicy":
                        name = ACCOUNT_POLICY_NAMES.get(row["Name"].lower())
                        if name:
                            self.secedit[name].add(number)
                    elif method == "accesschk":
                        self.rights[row["MethodArgument"].lower()].add(number)


# ------------------------------------------------------------------ settings

def titles_of(args):
    sheets = {}
    if args.spreadsheet:
        package = sct.Package(args.spreadsheet)
        found = package.find(r"Documentation/MS Security Baseline [^/]*\.xlsx$")
        if len(found) != 1:
            raise SystemExit("[ERROR] the documentation spreadsheet (Documentation/MS Security Baseline *.xlsx) is missing in --spreadsheet")
        sheets = sct.read_xlsx(package.read(found[0]))
    titles = sct.Titles(sheets, args.titles) if sheets else EmptyTitles(args.titles)
    # the built-in catalogs name further values; a CIS title "Ensure 'X' is set to 'Y'" gives the name X
    for catalog in sorted((ROOT / "src" / "ADSecurityScanner.Baseline.Core" / "Resources").glob("baseline-*.json")):
        for s in json.loads(catalog.read_text(encoding="utf-8"))["settings"]:
            if s["group"] != "Registry" or s.get("key") == "manual":
                continue
            m = re.match(r"\(L\d\) Ensure '(.*?)' is set to|Ensure '(.*?)' is set to", s["title"])
            name = (m.group(1) or m.group(2)) if m else s["title"]
            titles.listed.setdefault((s["hive"], s["key"].lower(), s["name"].lower()), name)
    for (key, name), title in EXTRA_TITLES.items():
        titles.listed.setdefault(("Machine", key, name), title)
    return titles


class EmptyTitles(sct.Titles):
    """Titles without the spreadsheet of the Microsoft Security Baseline: only the finding lists and the built-in catalogs."""

    def __init__(self, finding_lists):
        self.registry, self.keys = {}, {}
        sct.Titles.__init__(self, {"Security Template": [{"A": "", "B": "", "C": "Registry Information"}]}, finding_lists)


def audit_names():
    """English names of the audit subcategories by GUID, from the built-in catalogs (Microsoft first, then the CIS titles "Ensure 'Audit X' is set to")."""
    names = {}
    resources = ROOT / "src" / "ADSecurityScanner.Baseline.Core" / "Resources"
    for catalog in sorted(resources.glob("baseline-microsoft-*.json")) + sorted(resources.glob("baseline-cis-*.json")):
        for s in json.loads(catalog.read_text(encoding="utf-8"))["settings"]:
            if s["group"] == "AuditPolicy" and s.get("subcategoryGuid"):
                m = re.match(r"Ensure '(.*?)' is set to", s["title"])
                names.setdefault(s["subcategoryGuid"].lower(), m.group(1) if m else s["title"])
    # no built-in catalog audits the registry (the logging document does, for the keys with a SACL)
    names.setdefault("0cce921e-69ae-11d9-bed3-505054503030", "Audit Registry")
    return names


def gpo_settings(gpo, titles, audits):
    """The settings of a GPO backup in the layout of extract_baseline_sct, with the scenario of the GPO."""
    settings, skipped = [], 0
    for hive in ("Machine", "User"):
        for key, name, kind, value in gpo.registry(hive):
            if not name:
                continue
            if name.startswith("**"):
                disabled = name[len("**del."):] if name.lower().startswith("**del.") else None
                if disabled and (key.lower(), disabled.lower()) in DISABLED_POLICIES:
                    # a policy set to "Disabled" removes its value; 0 means the same
                    entry = sct.registry_setting(hive, key, disabled, 4, 0, gpo.label, titles)
                    settings.append(dict(entry, absentMeets=True))
                else:
                    skipped += 1
                continue
            if key.lower().endswith("\\windowsfirewall") and name.lower() == "policyversion":
                continue
            settings.append(sct.registry_setting(hive, key, name, kind, value, gpo.label, titles))
    for key, name, kind, value in gpo.preferences():
        entry = sct.registry_setting("Machine", key, name, kind, value, gpo.label, titles)
        same = [s for s in settings if identity(s) == identity(entry)]
        if same and (same[0]["operator"], same[0]["expected"]) == (entry["operator"], entry["expected"]):
            continue  # ND and NE set AllowGameDVR by the policy and again by a preference item
        settings.append(entry)
    sections = gpo.template()
    for name, value in sections.get("system access", []):
        settings.append(sct.system_access_setting(name, value, gpo.label))
    for name, value in sections.get("registry values", []):
        path, _, item = name.rpartition("\\")
        kind, _, data = value.partition(",")
        key = re.sub(r"^MACHINE\\", "", path, flags=re.IGNORECASE)
        data = data.strip()
        parsed = [d.strip() for d in data.split(",") if d.strip()] if kind == "7" else int(data) if kind == "4" else data.strip('"')
        settings.append(sct.registry_setting("Machine", key, item, {"4": 4, "7": 7}.get(kind, 1), parsed, gpo.label, titles))
    for right, value in sections.get("privilege rights", []):
        settings.append(sct.user_right_setting(right, value, gpo.label))
    for line, _ in sections.get("service general setting", []):
        service, start = [part.strip().strip('"') for part in line.split(",")][:2]
        settings.append(sct.service_setting(service, start, gpo.label, titles))
    for row in gpo.audit():
        if row["flags"] == 0:
            continue
        title = audits.get(row["guid"])
        if title is None:
            raise SystemExit(f"[ERROR] no English name of the audit subcategory {row['guid']}")
        settings.append(sct.audit_setting({"Subcategory": title, "Subcategory GUID": row["guid"], "Setting Value": row["flags"]}, gpo.label))
    for channel, size in gpo.event_logs().items():
        key = CHANNELS_KEY + channel.lower()
        for name, operator, expected, what in (("Enabled", "eq", 1, "enabled"), ("Retention", "eq", 0, "overwrite events as needed"),
                                               ("MaxSize", "ge", size, f"maximum size at least {size // 1048576} MB")):
            settings.append(dict(group="Registry", area="Event logs", title=f"Event log {channel}: {what}", path=None, hive="Machine", key=key, name=name,
                                 operator=operator, expected=expected, sourceId=gpo.label, severity="Low", channel=channel))
    for key, sddl in gpo.registry_keys():
        settings.append(dict(group="Registry", area="Registry auditing", title=f"Audit access to the registry key HKLM\\{key} (SACL)", path=None,
                             hive="Machine", key="manual", name=f"sacl:{key.lower()}", operator="matches", expected=".*", sourceId=gpo.label,
                             severity="Low", automated=False, expectedSddl=sddl))
    if skipped:
        warn(f"{gpo.label}: not taken over: {skipped} deletions of the Group Policy engine")
    for s in settings:
        s["scenario"] = gpo.scenario
    return settings


def identity(s):
    return sct.identity_of(s)


def combine(gpos):
    """One list of settings from the GPOs: the same value in ND and NE is one setting, the rest gets the scenario as condition."""
    by_scenario = {}
    for gpo, settings in gpos:
        by_scenario.setdefault(gpo.scenario, []).extend(settings)
    nd = {identity(s): s for s in by_scenario.get(DOMAIN_ONLY, [])}
    ne = {identity(s): s for s in by_scenario.get(STANDALONE_ONLY, [])}
    result = []
    for s in by_scenario.get(DOMAIN_ONLY, []):
        other = ne.get(identity(s))
        if other is None:
            result.append(dict(s, profile=DOMAIN_ONLY, condition=sct.DOMAIN_JOINED))
            continue
        if (other["operator"], other["expected"]) != (s["operator"], s["expected"]):
            if s["key"].endswith("denydeviceclasses"):
                # NE V1.1 has a typo in the GUID of the SBP-2 device class ({7ebefbc0-3200-11d2-b4c20-0a0C9697d07}); ND has the right one
                warn(f"NE differs from ND by a typo, the value of ND is taken for both: {s['key']}!{s['name']}: {other['expected']} -> {s['expected']}")
            else:
                result.append(dict(s, profile=DOMAIN_ONLY, condition=sct.DOMAIN_JOINED, variant="A"))
                result.append(dict(other, profile=STANDALONE_ONLY, condition=sct.NOT_DOMAIN_JOINED, variant="B"))
                continue
        result.append(dict(s, profile=NORMAL, sourceId="ND, NE"))
    for s in by_scenario.get(STANDALONE_ONLY, []):
        if identity(s) not in nd:
            result.append(dict(s, profile=STANDALONE_ONLY, condition=sct.NOT_DOMAIN_JOINED))
    for s in by_scenario.get(NORMAL, []) + by_scenario.get("log", []):
        result.append(dict(s, profile=NORMAL))
    # HD is written for domain members: a setting of NE only does not cover it
    normal = {identity(s): s for s in result if s.get("condition") != sct.NOT_DOMAIN_JOINED}
    for s in by_scenario.get(HIGH, []):
        lower = normal.get(identity(s))
        if lower is None:
            result.append(dict(s, profile=HIGH))
            continue
        if (lower["operator"], lower["expected"]) == (s["operator"], s["expected"]):
            continue  # HD repeats the value of ND
        # HD asks for a stricter value: at level 2 both are checked, so the normal setting accepts the HD value too
        if lower["operator"] != "eq" or not isinstance(lower["expected"], str):
            raise SystemExit(f"[ERROR] HD changes the value of {identity(s)} in a way the tool cannot combine")
        lower["operator"], lower["expected"] = "matches", f"^({re.escape(lower['expected'])}|{re.escape(s['expected'])})$"
        warn(f"HD is stricter than ND, the normal setting accepts both: {s['key']}!{s['name']}: {lower['expected']}")
        result.append(dict(s, profile=HIGH))
    return result


def parse_accounts(text):
    """The accounts of a user right in the spreadsheet: German names, "niemand" for none; the note after an empty line is left out."""
    value = text.split("\r\n\r\n")[0].split("\n\n")[0].strip()
    value = re.sub(r"\s*\(wenn[^)]*\)", "", value)
    # "niemand oder NT Virtual Machine\Virtuelle Computer (wenn das Hyper-V Feature installiert ist)": the account of the condition only
    value = re.sub(r"^niemand oder\s+", "", value, flags=re.I)
    if value.lower() == "niemand":
        return []
    sids = []
    for part in re.split(r",| und ", value):
        name = part.strip().lower()
        if name not in ACCOUNTS:
            raise SystemExit(f"[ERROR] unknown account '{part.strip()}' in the spreadsheet")
        sids.append(ACCOUNTS[name])
    return sids


def user_rights(recommendations, lists):
    """The user rights of the spreadsheet (they are not in the GPO backups)."""
    by_number = {n: right for right, numbers in lists.rights.items() for n in numbers}
    settings = []
    for number, row in recommendations.rows.items():
        if "Zuweisen von Benutzerrechten" not in row.get("E", ""):
            continue
        right = by_number.get(number)
        if right is None:
            raise SystemExit(f"[ERROR] no user right for row {number} ({row['F']}) in the finding lists")
        text, scenarios = row["G"], recommendations.scenarios(number)
        profile = HIGH if scenarios == {"HD"} else DOMAIN_ONLY if scenarios == {"ND"} else NORMAL
        entry = sct.user_right_setting(canonical_right(right), "", f"BSI {number}")
        entry.update(number=number, profile=profile)
        if profile == DOMAIN_ONLY:
            entry["condition"] = sct.DOMAIN_JOINED
        deny = "verweigern" in row["F"].lower()
        # a deny right may name further accounts: more denied is not weaker
        entry["operator"] = "accountsInclude" if deny else "accountsExactly"
        accounts = parse_accounts(text)
        lowered = text.lower()
        if "hyper-v" in lowered:
            settings += [dict(entry, expected=accounts if HYPER_V_ACCOUNT in accounts else accounts + [HYPER_V_ACCOUNT], condition=HYPER_V, variant="A"),
                         dict(entry, expected=[a for a in accounts if a != HYPER_V_ACCOUNT], condition=NO_HYPER_V, variant="B")]
        elif "iis_iusrs" in lowered:
            settings += [dict(entry, expected=accounts + [IIS_ACCOUNT], condition=IIS, variant="A"), dict(entry, expected=accounts, condition=NO_IIS, variant="B")]
        elif "einzelrechner" in lowered and "lokales konto" in lowered:
            # "Auf einem Einzelrechner sollte 'Lokales Konto' nicht konfiguriert werden"
            settings += [dict(entry, expected=accounts, condition=sct.DOMAIN_JOINED, profile=DOMAIN_ONLY, variant="A"),
                         dict(entry, expected=[a for a in accounts if a != LOCAL_ACCOUNT], condition=sct.NOT_DOMAIN_JOINED, profile=STANDALONE_ONLY, variant="B")]
        else:
            settings.append(dict(entry, expected=accounts))
    return settings


RIGHT_NAMES = {r.lower(): r for r in ("SeTrustedCredManAccessPrivilege", "SeNetworkLogonRight", "SeTcbPrivilege", "SeInteractiveLogonRight",
                                      "SeRemoteInteractiveLogonRight", "SeBackupPrivilege", "SeSystemtimePrivilege", "SeTimeZonePrivilege",
                                      "SeCreatePagefilePrivilege", "SeCreateTokenPrivilege", "SeCreateGlobalPrivilege", "SeCreatePermanentPrivilege",
                                      "SeCreateSymbolicLinkPrivilege", "SeDebugPrivilege", "SeDenyNetworkLogonRight", "SeDenyBatchLogonRight",
                                      "SeDenyServiceLogonRight", "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight",
                                      "SeEnableDelegationPrivilege", "SeRemoteShutdownPrivilege", "SeAuditPrivilege", "SeImpersonatePrivilege",
                                      "SeIncreaseBasePriorityPrivilege", "SeLoadDriverPrivilege", "SeLockMemoryPrivilege", "SeBatchLogonRight",
                                      "SeServiceLogonRight", "SeSecurityPrivilege", "SeRelabelPrivilege", "SeSystemEnvironmentPrivilege",
                                      "SeManageVolumePrivilege", "SeProfileSingleProcessPrivilege", "SeSystemProfilePrivilege",
                                      "SeAssignPrimaryTokenPrivilege", "SeRestorePrivilege", "SeShutdownPrivilege", "SeTakeOwnershipPrivilege",
                                      "SeIncreaseQuotaPrivilege")}


def canonical_right(name):
    return RIGHT_NAMES.get(name.lower(), name)


def spreadsheet_only(settings, recommendations, lists, titles):
    """The rows of the spreadsheet that no GPO backup sets: the services "Deaktiviert ODER Nicht installiert" (not installed on the reference
    computer, so the GPO could not name them) and the values that depend on the organization (logon message, names of the built-in accounts)."""
    taken = {sct.identity_of(s) for s in settings}
    added = []
    for number, row in recommendations.rows.items():
        scenarios = recommendations.scenarios(number)
        profile = HIGH if scenarios == {"HD"} else DOMAIN_ONLY if scenarios == {"ND"} else NORMAL
        entry = None
        if number in SPREADSHEET_ONLY:
            entry = dict(SPREADSHEET_ONLY[number], path=None)
        elif number in lists.service_rows and "nicht installiert" in row.get("G", "").lower():
            entry = sct.service_setting(lists.service_rows[number], "4", f"BSI {number}", titles)
        if entry is None or sct.identity_of(entry) in taken:
            continue
        entry.update(sourceId=f"BSI {number}", number=number, profile=profile, scenario=profile)
        if profile == DOMAIN_ONLY:
            entry["condition"] = sct.DOMAIN_JOINED
        added.append(entry)
    return added


def chapter5():
    settings = []
    for number, profile, title, value in CHAPTER5:
        entry = dict(group="Registry", area="Additional recommendations", title=title, path=None, hive="Machine", sourceId=f"Härtung {number}",
                     severity="Medium", profile=profile, document="H", number=number)
        if value is None:
            entry.update(key="manual", name=f"bsi-{number}", operator="matches", expected=".*", automated=False)
        else:
            group, key, name, operator, expected, path = value
            area, _ = base.area_of(key)
            entry.update(group=group, key=key, name=name, operator=operator, expected=expected, path=path, area=area, severity=sct.severity_of(area))
        settings.append(entry)
    return settings


# ------------------------------------------------------------------ numbers and ids

def logging_number(s):
    if s.get("channel"):
        return LOGGING_CHANNELS[s["channel"].lower()]
    if s["group"] == "AuditPolicy":
        return LOGGING_AUDIT[s["subcategoryGuid"][:8]]
    if s.get("automated") is False:
        return "5.6.1.2"
    m = re.search(r"windowsfirewall\\(\w+)\\logging$", s["key"])
    if m:
        return f"{FIREWALL_PROFILES[m.group(1)]}.{FIREWALL_LOGGING[s['name'].lower()]}"
    return LOGGING_REGISTRY[(s["key"], s["name"].lower())]


def spreadsheet_number(s, lists, recommendations):
    """The Lfd. Nr. of a setting of the hardening GPOs, or None."""
    if s["group"] == "Registry" and s["area"] == "System services":
        candidates = lists.services.get(s["key"].rsplit("\\", 1)[-1], set())
    elif s["group"] in ("AccountPolicy", "SecurityOption") and s["key"] == "systemaccess":
        candidates = lists.secedit.get(s["name"].lower(), set())
    else:
        candidates = lists.registry.get((s["hive"], s["key"], s["name"].lower())) or lists.keys.get((s["hive"], s["key"]), set())
    override = NUMBERS.get((s["key"], s["name"].lower()))
    if override:
        return override
    wanted = {HIGH: {"HD"}, DOMAIN_ONLY: {"ND"}, STANDALONE_ONLY: {"NE"}, NORMAL: {"ND", "NE"}}[s["profile"]]
    fitting = sorted((n for n in candidates if n in recommendations.rows and recommendations.scenarios(n) & wanted), key=int)
    return fitting[0] if fitting else None


def assign(settings, lists, recommendations):
    """BSIW10-<Lfd. Nr.>, BSIW10-L<chapter> (logging), BSIW10-H<chapter> (chapter 5), BSIW10-X<n> without a number; -2, -3 for further values of
    the same recommendation, A and B for the variants."""
    counts, unnumbered, missing = collections.Counter(), 0, []
    seen = {}
    # a policy that writes several values: a value without a number of its own gets the number of another value of the key (same profile)
    by_key = {}
    for s in settings:
        if s.get("document") != "H" and s["sourceId"] != GPO_LABELS["log"]:
            number = s.get("number") or spreadsheet_number(s, lists, recommendations)
            if number:
                s["number"] = number
                by_key.setdefault((s["hive"], s["key"], s["profile"]), number)
    for s in settings:
        if not s.get("number") and s.get("document") != "H" and s["sourceId"] != GPO_LABELS["log"]:
            s["number"] = by_key.get((s["hive"], s["key"], s["profile"]))
    for s in settings:
        if s.get("document") == "H":
            stem = f"H{s['number']}"
        elif s["sourceId"] == GPO_LABELS["log"]:
            stem = "L" + logging_number(s)
            if s["group"] == "Registry" and s["name"].lower() in LOGGING_OPERATORS and s["operator"] == "eq":
                s["operator"] = LOGGING_OPERATORS[s["name"].lower()]
        else:
            number = s.get("number")
            if number is None:
                unnumbered += 1
                missing.append(f"{s['key']}!{s['name']}")
                stem = f"X{unnumbered:02d}"
            else:
                stem = number
                s["sourceId"] = f"BSI {number}"
        variant = s.pop("variant", "")
        pair = (stem, s["group"], s["hive"], s["key"], s["name"].lower())
        if variant == "B" and pair in seen:
            s["id"] = seen[pair] + "B"
            continue
        counts[stem] += 1
        stem_id = PREFIX + stem + (f"-{counts[stem]}" if counts[stem] > 1 else "")
        seen[pair] = stem_id
        s["id"] = stem_id + variant
    if missing:
        warn(f"{len(missing)} settings of the GPOs without a number of the spreadsheet (ids BSIW10-X..): {', '.join(missing)}")


def report_coverage(settings, recommendations, lists):
    """The rows of the spreadsheet that no setting of the catalog carries."""
    numbers = {re.match(r"BSIW10-(\d+)", s["id"]).group(1) for s in settings if re.match(r"BSIW10-\d", s["id"])}
    open_rows = [n for n in recommendations.rows if n not in numbers]
    for n in sorted(open_rows, key=int):
        row = recommendations.rows[n]
        warn(f"row {n} ({row['B']}) without a setting: {row['F']} = {row['G'][:80]!r}  [{lists.names.get(n, '-')}]")
    return open_rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder")
    parser.add_argument("output")
    parser.add_argument("--titles", action="append", default=[], required=True, help="finding list of a BSI scenario (csv)")
    parser.add_argument("--spreadsheet", help="the package of the Microsoft Security Baseline 1809 (zip or folder) for the names of the settings")
    args = parser.parse_args()

    folder = Path(args.folder)
    gpo_root = next(folder.glob("Workpackage12_GPOs_*"), None)
    xlsx = next(folder.glob("Workpackage11_*.xlsx"), None)
    if gpo_root is None or xlsx is None:
        raise SystemExit("[ERROR] the folder needs Workpackage12_GPOs_*/ and Workpackage11_*.xlsx")
    recommendations, lists = Recommendations(xlsx), FindingLists(args.titles)
    titles, audits = titles_of(args), audit_names()
    gpos = [Gpo(d) for d in sorted(gpo_root.iterdir()) if d.is_dir()]
    settings = combine([(g, gpo_settings(g, titles, audits)) for g in gpos])
    settings += user_rights(recommendations, lists)
    settings += spreadsheet_only(settings, recommendations, lists, titles)
    settings += chapter5()

    # the order of the catalog: the hardening by number of the spreadsheet, then chapter 5, then logging
    assign(settings, lists, recommendations)

    def order(s):
        m = re.match(r"BSIW10-(\d+)(?:-(\d+))?", s["id"])
        if m:
            return (0, (int(m.group(1)),), int(m.group(2) or 1), s["id"])
        kind = s["id"][len(PREFIX)]
        return ({"X": 1, "H": 2, "L": 3}[kind], tuple(int(x) for x in re.findall(r"\d+", s["id"][len(PREFIX):])), 0, s["id"])

    settings.sort(key=order)
    duplicates = [i for i, c in collections.Counter(s["id"] for s in settings).items() if c > 1]
    if duplicates:
        raise SystemExit(f"[ERROR] duplicate ids: {duplicates}")
    # a user configuration that repeats a title of the computer configuration
    # the same name for several entries: first the last part of the policy path (WinRM Client, WinRM Service), then the hive, then the value
    # name (a policy that writes several values, a list policy), then the profile (HD asks for another value than ND)
    for qualify in (lambda s: f"{s['path'].rsplit(chr(92), 1)[-1]}: {s['title']}" if s.get("path") and not s["title"].startswith(s["path"].rsplit(chr(92), 1)[-1]) else s["title"],
                    lambda s: f"{s['title']}, user configuration" if s["hive"] == "User" else s["title"],
                    lambda s: f"{s['title']} ({s['name']})", lambda s: f"{s['title']} ({s['profile']})"):
        by_title = collections.defaultdict(list)
        for s in settings:
            by_title[(s["title"], s.get("condition"))].append(s)
        for group in by_title.values():
            if len(group) > 1:
                for s in group:
                    s["title"] = qualify(s)
    report_coverage(settings, recommendations, lists)

    ordered = []
    for s in settings:
        entry = {"id": s["id"], "sourceId": s["sourceId"], "profile": s["profile"], "group": s["group"], "area": s["area"], "title": s["title"],
                 "applicable": True, "severity": s["severity"], "operator": s["operator"], "expected": s["expected"], "hive": s["hive"], "key": s["key"],
                 "name": s["name"]}
        for optional in ("subcategoryGuid", "condition", "absentMeets", "automated"):
            if optional in s:
                entry[optional] = s[optional]
        entry.update(benchmark=BENCHMARK, source=SOURCE)
        ordered.append(entry)

    catalog = {"catalogId": "bsi-win10", "version": 1, "source": SOURCE, "benchmark": BENCHMARK, "windowsVersions": ["win10"], "roles": ["workstation"],
               "package": f"{gpo_root.name}, {xlsx.name}, Konfigurationsempfehlungen_zur_Haertung_von_Windows_10.pdf, "
                          "Empfehlung_zur_Konfiguration_der_Protokollierung_Win_10.pdf",
               "settings": ordered}
    out = Path(args.output)
    out.write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    counts = collections.Counter(s["group"] for s in ordered)
    profiles = collections.Counter(s["profile"] for s in ordered)
    print(f"wrote {out}: {len(ordered)} settings {dict(counts)}; profiles {dict(profiles)}; manual {sum(1 for s in ordered if s.get('automated') is False)}")


if __name__ == "__main__":
    main()
