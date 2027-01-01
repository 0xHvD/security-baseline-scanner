#!/usr/bin/env python3
"""Builds a baseline catalog of the security-baseline-scanner from a package of the Microsoft Security Compliance Toolkit (SCT).

Usage: tools/extract_baseline_sct.py <baseline zip> <output json> --catalog-id <id> --id-prefix <prefix> --benchmark "<name>"
                                     [--windows-versions win11] [--windows11-releases 25H2] [--role dc|ms] [--titles <finding list csv>]

Windows 11 25H2:
  tools/extract_baseline_sct.py "Windows 11 v25H2 Security Baseline.zip" \\
      src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-win11-25h2.json \\
      --catalog-id microsoft-win11-25h2 --id-prefix MSW11-25H2- --benchmark "Microsoft Security Baseline, Windows 11 v25H2" \\
      --windows-versions win11 --windows11-releases 25H2 \\
      --titles finding_list_msft_security_baseline_windows_11_25h2_machine.csv --titles finding_list_msft_security_baseline_windows_11_25h2_user.csv

The values come from the GPO backups of the package (GPOs/{guid}/DomainSysvol/GPO): Machine and User registry.pol, the security template
GptTmpl.inf ([System Access], [Registry Values], [Privilege Rights], [Service General Setting]) and audit.csv. Every GPO of the package (or of the
server role) is read: Microsoft applies all of them to the operating system (Scripts/Baseline-LocalInstall.ps1). The changes for computers that are not
joined to a domain (Scripts/ConfigFiles/DeltaForNonDomainJoined.*) become two variants of the setting with the condition "Domain-joined" and
"Not domain-joined". The titles come from the documentation spreadsheet of the package (the name of the Group Policy setting); a value the
spreadsheet does not name gets the name of a finding list (--titles, csv; see NOTICE.md) or the registry path.

Windows Server 2025 v2602 (domain controller and member server; the package has no GPO backups, so Documentation/*.PolicyRules is read):
  tools/extract_baseline_sct.py "Windows Server 2025 Security Baseline - 2602" \\
      src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-server2025-dc.json \\
      --catalog-id microsoft-server2025-dc --id-prefix MS2025-DC- --benchmark "Microsoft Security Baseline, Windows Server 2025 v2602 (domain controller)" \\
      --windows-versions server2025 --role dc
  (the same with -ms, MS2025-MS-, "(member server)" and --role ms)

Windows 10 20H2 (--role client --feature-releases 20H2) and Windows Server 20H2 (--role dc|ms) come from the package "Windows 10 and Windows
Server v20H2". Windows 11 26H2 (package v2) and Windows Server 2019 (the package "Windows 10 Version 1809 and Windows Server 2019 Security Baseline", whose GPOs of
Windows 10 1809 are left out for a server role) are built the same way; the commands are in docs/GPO-BASELINE.md.

The package is the zip of the download page or the folder it was unpacked to. With --role only the GPOs of that server role are read, as
Scripts/Baseline-LocalInstall.ps1 applies them. AppLocker rules (domain controllers) are taken over as manual checks: a rule is stored under a
GUID of its own, so it cannot be looked up by the GUID of the package; the enforcement mode of each rule collection is checked.

Not taken over, with a line on stderr: deletions of the Group Policy engine (**del., **delvals.: values a policy removes as a side effect),
scheduled tasks and audit subcategories with "No Auditing". Standard library only; the zip is read, never executed.
"""
import argparse
import csv
import html
import importlib.util
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("extract_baseline_microsoft", HERE / "extract_baseline_microsoft.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

SOURCE = "Microsoft Security Baseline"

# [System Access] items that are account policies; the rest are security options
ACCOUNT_POLICY = {"minimumpasswordlength", "passwordcomplexity", "passwordhistorysize", "lockoutbadcount", "resetlockoutcount", "lockoutduration",
                  "allowadministratorlockout", "cleartextpassword", "maximumpasswordage", "minimumpasswordage"}
SYSTEM_ACCESS_TITLES = {
    "minimumpasswordlength": "Minimum password length", "passwordcomplexity": "Password must meet complexity requirements",
    "passwordhistorysize": "Enforce password history", "lockoutbadcount": "Account lockout threshold",
    "resetlockoutcount": "Reset account lockout counter after", "lockoutduration": "Account lockout duration",
    "allowadministratorlockout": "Allow Administrator account lockout", "cleartextpassword": "Store passwords using reversible encryption",
    "maximumpasswordage": "Maximum password age", "minimumpasswordage": "Minimum password age",
    "lsaanonymousnamelookup": "Network access: Allow anonymous SID/Name translation", "enableguestaccount": "Accounts: Guest account status",
    "enableadminaccount": "Accounts: Administrator account status", "newadministratorname": "Accounts: Rename administrator account",
    "newguestname": "Accounts: Rename guest account", "forcelogoffwhenhourexpire": "Network security: Force logoff when logon hours expire",
}
# the threshold of the lockout must not be 0 (no lockout); the others may be stricter
ACCOUNT_OPERATORS = dict(base.ACCOUNT_OPERATORS)

USER_RIGHTS = {
    "setrustedcredmanaccessprivilege": "Access Credential Manager as a trusted caller", "senetworklogonright": "Access this computer from the network",
    "seincreasequotaprivilege": "Adjust memory quotas for a process",
    "setcbprivilege": "Act as part of the operating system", "seinteractivelogonright": "Allow log on locally",
    "seremoteinteractivelogonright": "Allow log on through Remote Desktop Services", "sebackupprivilege": "Back up files and directories",
    "sesystemtimeprivilege": "Change the system time", "setimezoneprivilege": "Change the time zone", "secreatepagefileprivilege": "Create a pagefile",
    "secreatetokenprivilege": "Create a token object", "secreateglobalprivilege": "Create global objects",
    "secreatepermanentprivilege": "Create permanent shared objects", "secreatesymboliclinkprivilege": "Create symbolic links",
    "sedebugprivilege": "Debug programs", "sedenynetworklogonright": "Deny access to this computer from the network",
    "sedenybatchlogonright": "Deny log on as a batch job", "sedenyservicelogonright": "Deny log on as a service",
    "sedenyinteractivelogonright": "Deny log on locally", "sedenyremoteinteractivelogonright": "Deny log on through Remote Desktop Services",
    "seenabledelegationprivilege": "Enable computer and user accounts to be trusted for delegation",
    "seremoteshutdownprivilege": "Force shutdown from a remote system", "seauditprivilege": "Generate security audits",
    "seimpersonateprivilege": "Impersonate a client after authentication", "seincreasebasepriorityprivilege": "Increase scheduling priority",
    "seloaddriverprivilege": "Load and unload device drivers", "selockmemoryprivilege": "Lock pages in memory",
    "sebatchlogonright": "Log on as a batch job", "seservicelogonright": "Log on as a service", "sesecurityprivilege": "Manage auditing and security log",
    "serelabelprivilege": "Modify an object label", "sesystemenvironmentprivilege": "Modify firmware environment values",
    "semanagevolumeprivilege": "Perform volume maintenance tasks", "seprofilesingleprocessprivilege": "Profile single process",
    "sesystemprofileprivilege": "Profile system performance", "seassignprimarytokenprivilege": "Replace a process level token",
    "serestoreprivilege": "Restore files and directories", "seshutdownprivilege": "Shut down the system",
    "setakeownershipprivilege": "Take ownership of files or other objects",
}

FIREWALL_TITLES = {"enablefirewall": "Firewall state", "defaultinboundaction": "Inbound connections", "defaultoutboundaction": "Outbound connections",
                   "disablenotifications": "Display a notification", "logfilesize": "Logging: size limit", "logdroppedpackets": "Logging: log dropped packets",
                   "logsuccessfulconnections": "Logging: log successful connections", "logfilepath": "Logging: name",
                   "allowlocalpolicymerge": "Apply local firewall rules", "allowlocalipsecpolicymerge": "Apply local connection security rules"}

APPLOCKER_COLLECTIONS = {"exe": "AppLocker Executable Rules", "dll": "AppLocker DLL Rules", "script": "AppLocker Script Rules",
                         "msi": "AppLocker Windows Installer Rules", "appx": "AppLocker Packaged app Rules"}

APPLOCKER_VALUES = {"enforcementmode": "Enforcement mode", "allowwindows": "AllowWindows (written by the policy editor)"}

# settings the spreadsheet names without a registry path (Security Template sheet, column "Registry Information" empty)
EXTRA_TITLES = {(r"system\currentcontrolset\services\ntds\parameters", "ldapserverenforceintegrity"):
                "Domain controller: LDAP server signing requirements Enforcement"}

# display names of the services of the baselines, for a run without the finding lists
SERVICE_NAMES = {"appidsvc": "Application Identity", "xboxgipsvc": "Xbox Accessory Management Service", "xblauthmanager": "Xbox Live Auth Manager",
                 "xblgamesave": "Xbox Live Game Save", "xboxnetapisvc": "Xbox Live Networking Service"}

ASR_RULES_KEY = r"windows defender exploit guard\asr\rules"
ASR_POLICY_PATH = r"Windows Components\Microsoft Defender Antivirus\Microsoft Defender Exploit Guard\Attack Surface Reduction"

DOMAIN_JOINED, NOT_DOMAIN_JOINED ="Domain-joined", "Not domain-joined"


def warn(text):
    print(text, file=sys.stderr)


# ------------------------------------------------------------------ readers of the package

def read_pol(data):
    """The entries of a registry.pol file (PReg version 1): (key, value name, type, value)."""
    if data[:8] != b"PReg\x01\x00\x00\x00":
        raise ValueError("not a registry.pol file")
    raw, p, out = data[8:], 0, []

    def until_semicolon(p):
        q = p
        while raw[q:q + 2] != b";\x00":
            q += 2
        return raw[p:q].decode("utf-16-le").rstrip("\x00"), q + 2

    while p < len(raw):
        if raw[p:p + 2] != b"[\x00":
            raise ValueError("broken registry.pol entry")
        key, p = until_semicolon(p + 2)
        name, p = until_semicolon(p)
        kind = struct.unpack("<I", raw[p:p + 4])[0]
        size = struct.unpack("<I", raw[p + 6:p + 10])[0]
        value = raw[p + 12:p + 12 + size]
        p += 12 + size + 2
        if kind == 4:
            parsed = struct.unpack("<I", value[:4])[0] if size >= 4 else 0
        elif kind == 11:
            parsed = struct.unpack("<Q", value[:8])[0]
        elif kind in (1, 2):
            parsed = value.decode("utf-16-le").rstrip("\x00")
        elif kind == 7:
            parsed = [s for s in value.decode("utf-16-le").split("\x00") if s]
        else:
            parsed = value.hex()
        out.append((key, name, kind, parsed))
    return out


def read_inf(data):
    """The sections of a security template (UTF-16 or UTF-8) as {section: [(name, value)]}."""
    text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8-sig")
    sections, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip().lower(), [])
            continue
        if current is None:
            continue
        if "=" in line and not line.startswith('"'):
            name, value = line.split("=", 1)
            current.append((name.strip(), value.strip()))
        else:
            current.append((line, None))
    return sections


def read_xlsx(data):
    """The sheets of the documentation spreadsheet as {sheet name: [{column letter: text}]}; standard library only."""
    import io
    z = zipfile.ZipFile(io.BytesIO(data))
    names = re.findall(r'<sheet [^>]*name="([^"]*)"', z.read("xl/workbook.xml").decode())
    strings = [html.unescape(re.sub(r"<[^>]+>", "", m)) for m in re.findall(r"<si>(.*?)</si>", z.read("xl/sharedStrings.xml").decode(), re.S)]
    sheets = {}
    for index, name in enumerate(names, start=1):
        rows = []
        for row in re.findall(r"<row[^>]*>(.*?)</row>", z.read(f"xl/worksheets/sheet{index}.xml").decode(), re.S):
            cells = {}
            for ref, attrs, body in re.findall(r'<c r="([A-Z]+)\d+"([^>]*?)(?:/>|>(.*?)</c>)', row, re.S):
                v = re.search(r"<v>(.*?)</v>", body or "", re.S)
                shared = re.search(r't="s"', attrs)
                value = v.group(1) if v else re.sub(r"<[^>]+>", "", body or "")
                cells[ref] = html.unescape(strings[int(value)] if shared and v else value).strip()
            rows.append(cells)
        sheets[html.unescape(name)] = rows
    return sheets


class Package:
    """A baseline package of the Security Compliance Toolkit: the zip from the download page or the folder it was unpacked to.

    The settings come from the GPO backups (GPOs/{guid}/DomainSysvol/GPO). A package without GPO backups (the folder of Windows Server 2025 v2602
    has only Documentation/) is read from its Policy Analyzer file Documentation/*.PolicyRules, which lists the same values per GPO.
    """

    def __init__(self, path):
        self.path = Path(path)
        if self.path.is_dir():
            self.zip = None
            self.names = sorted(f.relative_to(self.path).as_posix() for f in self.path.rglob("*") if f.is_file())
        else:
            self.zip = zipfile.ZipFile(path)
            self.names = self.zip.namelist()
        self.rules = None
        manifest = self.find(r"(^|/)GPOs/manifest\.xml$")
        if manifest:
            text = self.read(manifest[0]).decode("utf-8", errors="replace")
            self.gpos = dict(re.findall(r"<ID><!\[CDATA\[(\{[^\]]*\})\]\]></ID>.*?<GPODisplayName><!\[CDATA\[([^\]]*)\]\]>", text, re.S))
        else:
            rules = self.find(r"(^|/)Documentation/[^/]*\.PolicyRules$")
            if len(rules) != 1:
                raise SystemExit("[ERROR] the package has neither GPO backups (GPOs/manifest.xml) nor one Documentation/*.PolicyRules file")
            warn(f"no GPO backups in the package: the values come from {rules[0]}")
            self.rules = PolicyRules(self.read(rules[0]))
            self.gpos = self.rules.gpos

    def find(self, pattern):
        return [n for n in self.names if re.search(pattern, n, re.IGNORECASE)]

    def read(self, name):
        return self.zip.read(name) if self.zip else (self.path / name).read_bytes()

    def read_one(self, pattern):
        found = self.find(pattern)
        if len(found) != 1:
            raise SystemExit(f"[ERROR] expected one file matching {pattern} in the package, found {len(found)}")
        return self.read(found[0])

    def gpo_file(self, guid, tail):
        found = [n for n in self.names if f"/{guid}/DomainSysvol/GPO/".lower() in n.lower() and n.lower().endswith(tail.lower())]
        return self.read(found[0]) if found else None

    def registry(self, guid, hive):
        """The entries of the registry.pol of a GPO and hive: (key, value name, type, value)."""
        if self.rules:
            return self.rules.registry.get((guid, hive), [])
        pol = self.gpo_file(guid, f"/{hive}/registry.pol")
        return read_pol(pol) if pol else []

    def template(self, guid):
        """The sections of the security template (GptTmpl.inf) of a GPO."""
        if self.rules:
            return self.rules.template.get(guid, {})
        inf = self.gpo_file(guid, "/SecEdit/GptTmpl.inf")
        return read_inf(inf) if inf else {}

    def audit(self, guid):
        """The rows of the advanced audit policy (audit.csv) of a GPO, with the columns of audit.csv."""
        if self.rules:
            return self.rules.audit.get(guid, [])
        audit = self.gpo_file(guid, "/Audit/audit.csv")
        return list(csv.DictReader(audit.decode("utf-8-sig").splitlines())) if audit else []


class PolicyRules:
    """A .PolicyRules file of Policy Analyzer (GPO2PolicyRules): the values of every GPO of a baseline, with the file each one comes from."""

    REG_TYPES = {"REG_SZ": 1, "REG_EXPAND_SZ": 2, "REG_BINARY": 3, "REG_DWORD": 4, "REG_MULTI_SZ": 7, "REG_QWORD": 11}

    def __init__(self, data):
        import xml.etree.ElementTree as ET
        text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8-sig")
        root = ET.fromstring(text)
        self.gpos, self.registry, self.template, self.audit = {}, {}, {}, {}
        for element in root:
            source = element.findtext("SourceFile") or ""
            match = re.search(r"\\GPOs\\(\{[0-9A-Fa-f-]+\})\\", source)
            if not match:
                continue  # client-side extensions and other entries without a GPO
            guid = match.group(1)
            self.gpos.setdefault(guid, element.findtext("PolicyName") or guid)
            if element.tag in ("ComputerConfig", "UserConfig"):
                kind = element.findtext("RegType") or ""
                name = element.findtext("Value") or ""
                if kind == "REG_NONE" or not name:
                    continue  # a key the policy creates, not a value
                raw = element.findtext("RegData") or ""
                code = self.REG_TYPES.get(kind)
                if code is None:
                    raise SystemExit(f"[ERROR] unknown registry type {kind} in the PolicyRules file")
                if code in (4, 11):
                    value = int(raw, 0)
                elif code == 7:
                    value = [part for part in re.split(r"\\0|\n", raw) if part]
                else:
                    value = raw.replace("\\r\\n", "\r\n").rstrip()
                hive = "Machine" if element.tag == "ComputerConfig" else "User"
                self.registry.setdefault((guid, hive), []).append((element.findtext("Key") or "", name, code, value))
            elif element.tag == "SecurityTemplate":
                line = element.findtext("LineItem") or ""
                name, sep, value = line.partition("=")
                entry = (name.strip(), value.strip()) if sep and not line.startswith('"') else (line.strip(), None)
                self.template.setdefault(guid, {}).setdefault(element.get("Section", "").lower(), []).append(entry)
            elif element.tag == "AuditSubcategory":
                self.audit.setdefault(guid, []).append({"Subcategory": element.findtext("Name") or "", "Subcategory GUID": element.findtext("GUID") or "",
                                                        "Setting Value": element.findtext("Setting") or "0"})


# ------------------------------------------------------------------ titles

def column_of(rows, header):
    """The column letter of a heading in the first row of a sheet (the packages put the columns in different places)."""
    for letter, text in (rows[0] if rows else {}).items():
        if text.strip().lower() == header.lower():
            return letter
    raise SystemExit(f"[ERROR] a sheet of the documentation spreadsheet has no column '{header}'")


class Titles:
    """The name of each setting: the documentation spreadsheet first, then the finding lists."""

    def __init__(self, sheets, finding_lists):
        self.registry, self.keys = {}, {}
        # the sheet of the computer settings is "Computer" up to 25H2 and "Machine" from 26H2 on
        for sheet in ("Computer", "Machine", "User"):
            rows = sheets.get(sheet, [])
            if not rows:
                continue
            info_column = column_of(rows, "Registry Information")
            for row in rows[1:]:
                info, name, path = row.get(info_column, ""), row.get("B", ""), row.get("A", "")
                if not name:
                    continue
                # one cell may name several values ("HKLM\\a!x; HKLM\\a!y", from 26H2 on also "HKLM\\a!x, HKLM\\a!y") or a key without a value (a list policy)
                for piece in re.split(r"(?=\b(?:HKLM|HKCU)\\)", info):
                    m = re.match(r"(HKLM|HKCU)\\([^!]+?)\s*(?:!(.*?))?\s*[;,]?\s*$", piece.strip(), re.S)
                    if not m:
                        continue
                    hive, key, value = "Machine" if m.group(1) == "HKLM" else "User", m.group(2), (m.group(3) or "").strip()
                    if value:
                        self.registry.setdefault((hive, key.strip().lower(), value.strip().lower()), (path, name))
                    else:
                        self.keys.setdefault((hive, key.strip().lower()), (path, name))
        rows = sheets.get("Security Template", [])
        info_column = column_of(rows, "Registry Information")
        for row in rows[1:]:
            info, name = row.get(info_column, ""), row.get("B", "")
            m = re.match(r"(?:MACHINE\\)?(.+)\\([^\\]+)$", info)
            if row.get("A") == "Security Options" and m and name:
                self.registry.setdefault(("Machine", m.group(1).lower(), m.group(2).lower()), ("Security Options", name))
        self.listed, self.listed_services = {}, {}
        for path in finding_lists:
            with open(path, encoding="utf-8-sig", newline="") as stream:
                for row in csv.DictReader(stream):
                    key = (row.get("RegistryPath") or "").split(":\\", 1)[-1].lower()
                    hive = "User" if (row.get("RegistryPath") or "").upper().startswith("HKCU") else "Machine"
                    if row.get("Method") in ("Registry", "RegistryList") and key:
                        self.listed.setdefault((hive, key, (row.get("RegistryItem") or "").lower()), row["Name"])
                    elif row.get("Method") == "service" and row.get("MethodArgument"):
                        # "Xbox Accessory Management Service (XboxGipSvc) (Service Startup type)"
                        display = re.sub(r"\s*\(Service Startup type\).*$", "", row["Name"])
                        self.listed_services[row["MethodArgument"].lower()] = re.sub(r"\s*\(" + re.escape(row["MethodArgument"]) + r"\)\s*$", "", display, flags=re.IGNORECASE)

    def registry_title(self, hive, key, name):
        key, name = key.lower(), name.lower()
        parent, _, last = key.rpartition("\\")
        firewall = re.search(r"windowsfirewall\\(domain|private|public)profile", key)
        if firewall and name in FIREWALL_TITLES:
            return f"Windows Firewall, {firewall.group(1)} profile: {FIREWALL_TITLES[name]}", None
        hit = self.registry.get((hive, key, name)) or self.keys.get((hive, key)) or self.registry.get((hive, parent, last))
        if hit:
            return hit[1], hit[0]
        listed = self.listed.get((hive, key, name))
        if listed:
            return listed, None
        if key.endswith(ASR_RULES_KEY):
            # the spreadsheet of Server 2019 names the policy only by its switch; each rule is a value named by the GUID of the rule
            switch = self.registry.get((hive, key.rpartition("\\")[0], "exploitguard_asr_rules"))
            return (switch[1], switch[0]) if switch else ("Configure Attack Surface Reduction rules", ASR_POLICY_PATH)
        return None, None


# ------------------------------------------------------------------ settings

def expected_of(kind, value):
    """Operator and expected value of a registry value."""
    if kind in (4, 11):
        return "eq", int(value)
    if kind == 7:
        return "sameSet", list(value)
    text = str(value)
    if re.fullmatch(r"\s*\w+=\d+(\s*,\s*\w+=\d+)+\s*", text):
        # Hardened UNC paths: the order and the spaces of the flags do not matter
        return "containsAll", [part.strip() for part in text.split(",")]
    return "eq", int(text) if re.fullmatch(r"-?\d+", text) else text


def registry_setting(hive, key, name, kind, value, gpo, titles):
    operator, expected = expected_of(kind, value)
    title, path = titles.registry_title(hive, key, name)
    applocker = re.match(r"software\\policies\\microsoft\\windows\\srpv2\\(\w+)(\\[0-9a-f-]+)?$", key.lower())
    if applocker and title is None:
        collection = APPLOCKER_COLLECTIONS.get(applocker.group(1), applocker.group(1))
        path = f"AppLocker\\{collection}"
        if applocker.group(2):
            rule = re.search(r'Name="([^"]*)"[^>]*Action="(\w+)"', str(value))
            title = f"{collection}: {rule.group(2) if rule else 'Rule'} rule \"{rule.group(1) if rule else applocker.group(2)[1:]}\""
        else:
            title = f"{collection}: {APPLOCKER_VALUES.get(name.lower(), name)}"
    if title is None and (key.lower(), name.lower()) in EXTRA_TITLES:
        title, path = EXTRA_TITLES[(key.lower(), name.lower())], "Security Options"
    if title is None:
        title = f"{key}\\{name}"
        warn(f"no title: {hive} {key}!{name}")
    area, _ = base.area_of(key.lower())
    if hive == "User":
        area = "User configuration"
    entry = dict(group="Registry", area=area, title=title, path=path, hive=hive, key=key.lower(), name=name, operator=operator, expected=expected,
                 sourceId=gpo, severity=severity_of(area))
    if applocker and applocker.group(2):
        # a rule is stored under its own GUID, which differs on every computer that has the rule: the scanner cannot find it by the GUID of the package
        entry["automated"] = False
    return entry


def severity_of(area):
    return "High" if area in base.HIGH_AREAS else "Medium" if area in {"Microsoft Defender", "PowerShell", "Event logs", "Security options",
                                                                      "Attack surface reduction", "Windows Firewall"} else "Low"


def system_access_setting(name, raw, gpo):
    value = raw.strip().strip('"')
    lower = name.lower()
    group = "AccountPolicy" if lower in ACCOUNT_POLICY else "SecurityOption"
    expected = int(value) if re.fullmatch(r"-?\d+", value) else value
    operator = ACCOUNT_OPERATORS.get(lower, "eq")
    return dict(group=group, area="Account policy" if group == "AccountPolicy" else "Security options", title=SYSTEM_ACCESS_TITLES.get(lower, name),
                hive="Machine", key="systemaccess", name=name, operator=operator, expected=expected, sourceId=gpo,
                severity="High" if lower in {"cleartextpassword", "lsaanonymousnamelookup", "passwordcomplexity", "minimumpasswordlength"} else "Medium")


def user_right_setting(right, raw, gpo):
    accounts = [a.strip().lstrip("*") for a in (raw or "").split(",") if a.strip()]
    if right.lower() not in USER_RIGHTS:
        warn(f"user right without a title: {right}")
    return dict(group="UserRight", area="User rights", title=USER_RIGHTS.get(right.lower(), right), hive="Machine", key="rights", name=right,
                operator="accountsExactly", expected=accounts, sourceId=gpo, severity="High" if right.lower() in base.HIGH_RIGHTS else "Medium")


def service_setting(service, start, gpo, titles):
    display = titles.listed_services.get(service.lower()) or SERVICE_NAMES.get(service.lower())
    if display is None:
        warn(f"no display name for the service {service}")
    state = {"4": "Disabled", "3": "Manual", "2": "Automatic"}.get(str(start), f"start type {start}")
    title = f"{display} ({service}): {state}" if display else f"Service {service}: {state}"
    entry = dict(group="Registry", area="System services", title=title, hive="Machine",
                 key=f"system\\currentcontrolset\\services\\{service.lower()}", name="Start", operator="eq", expected=int(start), sourceId=gpo, severity="Low")
    if str(start) == "4":
        entry["absentMeets"] = True  # a service that is not installed cannot run either
    return entry


def audit_setting(row, gpo):
    flags = int(row["Setting Value"])
    return dict(group="AuditPolicy", area="Advanced audit policy", title=row["Subcategory"], hive="Machine", key="audit",
                name=re.sub(r"^Audit ", "", row["Subcategory"]), subcategoryGuid=row["Subcategory GUID"].strip("{}").lower(), operator="auditFlags",
                expected=flags, sourceId=gpo, severity="Medium")


def settings_of(package, titles, gpos):
    settings, skipped = [], {"deletions": 0, "no auditing": 0}
    order = sorted(gpos.items(), key=lambda item: (" - User" in item[1], "Internet Explorer" in item[1], item[1]))
    for guid, gpo in order:
        for hive in ("Machine", "User"):
            for key, name, kind, value in package.registry(guid, hive):
                if not name:
                    continue  # a key without a value: the policy only creates it
                if name.startswith("**"):
                    skipped["deletions"] += 1
                    continue
                if key.lower().endswith("\\windowsfirewall") and name.lower() == "policyversion":
                    continue  # the version of the firewall policy format, not a setting
                settings.append(registry_setting(hive, key, name, kind, value, gpo, titles))
        sections = package.template(guid)
        if sections:
            for name, value in sections.get("system access", []):
                settings.append(system_access_setting(name, value, gpo))
            for name, value in sections.get("registry values", []):
                path, _, item = name.partition("=")[0].rpartition("\\")
                kind, _, data = value.partition(",")
                key = re.sub(r"^MACHINE\\", "", path, flags=re.IGNORECASE)
                data = data.strip()
                if kind == "7":
                    parsed = [d.strip() for d in data.split(",") if d.strip()]
                elif kind == "4":
                    parsed = int(data)
                else:
                    parsed = data.strip('"')
                settings.append(registry_setting("Machine", key, item, {"4": 4, "7": 7}.get(kind, 1), parsed, gpo, titles))
            for right, value in sections.get("privilege rights", []):
                settings.append(user_right_setting(right, value, gpo))
            for line, _ in sections.get("service general setting", []):
                service, start = [part.strip().strip('"') for part in line.split(",")][:2]
                settings.append(service_setting(service, start, gpo, titles))
        for row in package.audit(guid):
            if not row.get("Subcategory GUID"):
                continue
            if int(row["Setting Value"]) == 0:
                skipped["no auditing"] += 1
                continue
            settings.append(audit_setting(row, gpo))
    tasks = [r for r in titles_sheet_rows(package, "Services") if r.get("A") == "Scheduled Task"]
    if tasks:
        warn(f"not taken over (no collector for scheduled tasks): {', '.join(r.get('B', '') for r in tasks)}")
    warn(f"not taken over: {skipped['deletions']} deletions of the Group Policy engine, {skipped['no auditing']} audit subcategories with 'No Auditing'")
    return settings


def titles_sheet_rows(package, sheet):
    return package.sheets.get(sheet, [])


def apply_non_domain_joined(package, settings, apply=True):
    """The changes for computers that are not joined to a domain: the setting gets a variant for each case."""
    changes = {}
    if not apply:
        return settings
    inf = package.find(r"ConfigFiles/DeltaForNonDomainJoined\.inf$")
    if inf:
        for right, value in read_inf(package.read(inf[0])).get("privilege rights", []):
            changes[("UserRight", right.lower())] = [a.strip().lstrip("*") for a in (value or "").split(",") if a.strip()]
    txt = package.find(r"ConfigFiles/DeltaForNonDomainJoined\.txt$")
    if txt:
        lines = [l.strip() for l in package.read(txt[0]).decode("utf-8-sig", errors="replace").splitlines() if l.strip() and not l.startswith(";")]
        for i in range(0, len(lines) - 3, 4):
            if lines[i].lower() == "computer" and lines[i + 3].upper().startswith("DWORD:"):
                changes[("Registry", (lines[i + 1].lower(), lines[i + 2].lower()))] = int(lines[i + 3].split(":", 1)[1])
    result = []
    for s in settings:
        change_key = ("UserRight", s["name"].lower()) if s["group"] == "UserRight" else ("Registry", (s["key"], s["name"].lower()))
        if change_key not in changes:
            result.append(s)
            continue
        joined = dict(s, condition=DOMAIN_JOINED, variant="A")
        standalone = dict(s, condition=NOT_DOMAIN_JOINED, variant="B", expected=changes.pop(change_key))
        result += [joined, standalone]
    for key in changes:
        warn(f"change for computers outside a domain without a setting of the baseline: {key}")
    return result


def gpos_of_role(gpos, role):
    """The GPOs a role gets (Scripts/Baseline-LocalInstall.ps1): the shared ones (Domain Security, Defender Antivirus, Internet Explorer 11) and
    those of the role ("Domain Controller ...", "Member Server ..." or, for "client", the GPOs of Windows 10 or 11)."""
    if role is None:
        return dict(gpos)
    if role == "client":
        # a package for Windows 10 and Windows Server (20H2): the client leaves out "MSFT Windows Server 20H2 - Member Server" and the GPOs of the
        # domain controllers; the Credential Guard GPO ("Windows 10 20H2 and Server 20H2 Member Server - Credential Guard") is applied to both
        chosen = {guid: name for guid, name in gpos.items() if not re.search(r"Windows Server|Domain Controller", name)}
        if not any(re.search(r"Windows 1[01] [^-]*- Computer", name) for name in chosen.values()):
            raise SystemExit(f"[ERROR] the package has no Computer GPO of a client: {', '.join(sorted(gpos.values()))}")
        return chosen
    own, other = ("Domain Controller", "Member Server") if role == "dc" else ("Member Server", "Domain Controller")
    # Server 2019 shares its package with Windows 10 1809: the GPOs of the client ("MSFT Windows 10 1809 - Computer", "- User", "- BitLocker")
    # are not applied to a server
    client = re.compile(r"Windows 1[01]\b(?!.*Server)")
    chosen = {guid: name for guid, name in gpos.items() if other not in name and not client.search(name)}
    if not any(own in name for name in chosen.values()):
        raise SystemExit(f"[ERROR] the package has no GPO for the role '{own}': {', '.join(sorted(gpos.values()))}")
    return chosen


def identity_of(s):
    """What makes a setting the same in two catalogs: kind, hive, key and name (the GUID for an audit subcategory)."""
    name = (s.get("subcategoryGuid") or s["name"]).strip("{}").lower() if s["group"] == "AuditPolicy" else s["name"].lower()
    return (s["group"], s["hive"], s["key"].lower(), name)


def load_ids(path):
    """The ids of an earlier catalog by identity, with their "applicable" flag."""
    old = json.loads(Path(path).read_text(encoding="utf-8"))["settings"]
    return {identity_of(s): (s["id"], s.get("applicable", True)) for s in old if not s.get("condition")}


def ad_excluded(s):
    """Settings the ad-security-scanner does not assess on the Group Policy of the domain controllers: Internet Explorer and the user
    configuration (they only matter on clients, as in the earlier catalog), AppLocker rules (stored under a GUID of their own) and the start type
    of services (the scanner does not read [Service General Setting])."""
    if s.get("keptApplicable") is not None:
        return not s.pop("keptApplicable")
    return s["hive"] == "User" or s["area"] in ("Internet Explorer", "System services") or s.get("automated") is False


def assign_ids(settings, prefix, kept=None):
    letters = {"Registry": "R", "SecurityOption": "S", "AccountPolicy": "P", "UserRight": "U", "AuditPolicy": "A"}
    counters, previous = {}, {}
    if kept:
        # an id of the earlier catalog stays; the new settings are numbered after the highest number of their letter
        for old_id, _ in kept.values():
            m = re.match(re.escape(prefix) + r"([A-Z])(\d+)$", old_id)
            if m:
                counters[m.group(1)] = max(counters.get(m.group(1), 0), int(m.group(2)))
    for s in settings:
        letter = "V" if s["area"] == "System services" else letters[s["group"]]
        identity = (s["group"], s["hive"], s["key"], s["name"].lower())
        if kept and identity_of(s) in kept and not s.get("condition"):
            s["id"], s["keptApplicable"] = kept[identity_of(s)]
            s.pop("variant", None)
            continue
        if s.get("variant") == "B" and identity in previous:
            number = previous[identity]
        else:
            counters[letter] = counters.get(letter, 0) + 1
            number = counters[letter]
            previous[identity] = number
        s["id"] = f"{prefix}{letter}{number:03d}{s.pop('variant', '')}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("package")
    parser.add_argument("output")
    parser.add_argument("--catalog-id", required=True)
    parser.add_argument("--id-prefix", required=True)
    parser.add_argument("--benchmark", required=True)
    parser.add_argument("--windows-versions", default="")
    parser.add_argument("--windows11-releases", default="")
    parser.add_argument("--feature-releases", default="", help="the feature updates of Windows 10 or 11 the catalog is written for (field featureReleases)")
    parser.add_argument("--titles", action="append", default=[], help="finding list (csv) for names the spreadsheet does not give")
    parser.add_argument("--role", choices=["dc", "ms", "client"],
                        help="packages for several systems: the GPOs of the domain controllers, of the member servers or of the client")
    parser.add_argument("--keep-ids", help="an earlier catalog: a setting it has (same kind, key and name) keeps its id; new ones are numbered after the highest id")
    parser.add_argument("--ad-scope", action="store_true",
                        help="catalog of the ad-security-scanner (Group Policy of the domain controllers): settings it cannot assess there are applicable: false")
    args = parser.parse_args()

    package = Package(args.package)
    spreadsheet = [n for n in package.find(r"Documentation/(?:[^/]*-)?MS Security Baseline [^/]*\.xlsx$")]
    if len(spreadsheet) != 1:
        raise SystemExit("[ERROR] the documentation spreadsheet (Documentation/MS Security Baseline *.xlsx) is missing")
    package.sheets = read_xlsx(package.read(spreadsheet[0]))
    titles = Titles(package.sheets, args.titles)

    gpos = gpos_of_role(package.gpos, args.role)
    warn("GPOs: " + ", ".join(sorted(gpos.values())))
    # a domain controller is always joined to a domain: the changes for computers outside a domain do not apply
    settings = apply_non_domain_joined(package, settings_of(package, titles, gpos), apply=args.role != "dc")
    seen, unique = {}, []
    for s in settings:
        identity = (s["group"], s["hive"], s["key"], s["name"].lower(), s.get("condition"))
        first = seen.get(identity)
        if first is None:
            seen[identity] = s
            unique.append(s)
        elif (first["operator"], first["expected"]) == (s["operator"], s["expected"]):
            # Server 2025: the GPO of the role and the one of Internet Explorer 11 both set DisableInternetExplorerLaunchViaCOM to 1
            warn(f"set by two GPOs with the same value, taken once from {first['sourceId']}: {s['key']}!{s['name']} ({s['sourceId']})")
        else:
            raise SystemExit(f"[ERROR] {identity} is set by two GPOs of the package with different values ({first['sourceId']}, {s['sourceId']})")
    settings = unique
    assign_ids(settings, args.id_prefix, load_ids(args.keep_ids) if args.keep_ids else None)
    if args.ad_scope:
        for s in settings:
            s["applicable"] = not ad_excluded(s)
    # the same name for several entries: first the last part of the policy path ("Binary Behavior Security Restriction: Internet Explorer
    # Processes"), then the value name for a setting that writes several values, then the hive, then the last part of the key
    for qualify in (lambda s: f"{s['path'].rsplit(chr(92), 1)[-1]}: {s['title']}" if s.get("path") else s["title"], lambda s: f"{s['title']} ({s['name']})",
                    lambda s: f"{s['title']}, user configuration" if s["hive"] == "User" else s["title"],
                    # Internet Explorer writes FormSuggest Passwords under "Control Panel" and under "Main"
                    lambda s: f"{s['title']} ({s['key'].rsplit(chr(92), 1)[-1].title()})"):
        by_title = {}
        for s in settings:
            by_title.setdefault((s["title"], s.get("condition")), []).append(s)
        for group in by_title.values():
            if len(group) > 1:
                for s in group:
                    s["title"] = qualify(s)

    ordered = []
    for s in settings:
        s.pop("keptApplicable", None)
        entry = {"id": s["id"], "sourceId": s["sourceId"], "group": s["group"], "area": s["area"], "title": s["title"], "applicable": s.get("applicable", True),
                 "severity": s["severity"], "operator": s["operator"], "expected": s["expected"], "hive": s["hive"], "key": s["key"], "name": s["name"]}
        for optional in ("subcategoryGuid", "condition", "absentMeets", "automated"):
            if optional in s:
                entry[optional] = s[optional]
        entry.update(benchmark=args.benchmark, source=SOURCE)
        ordered.append(entry)

    catalog = {"catalogId": args.catalog_id, "version": 1, "source": SOURCE, "benchmark": args.benchmark}
    if args.windows_versions:
        catalog["windowsVersions"] = [v.strip() for v in args.windows_versions.split(",") if v.strip()]
    if args.windows11_releases:
        catalog["windows11Releases"] = [v.strip().upper() for v in args.windows11_releases.split(",") if v.strip()]
    if args.feature_releases:
        catalog["featureReleases"] = [v.strip().upper() for v in args.feature_releases.split(",") if v.strip()]
    if args.role in ("dc", "ms"):
        catalog["roles"] = ["domain-controller"] if args.role == "dc" else ["member-server"]
    catalog["package"] = Path(args.package).name
    catalog["settings"] = ordered
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    counts = {}
    for s in ordered:
        counts[s["group"]] = counts.get(s["group"], 0) + 1
    print(f"wrote {out}: {len(ordered)} settings {counts}; services {sum(1 for s in ordered if s['area'] == 'System services')}, "
          f"variants by domain membership {sum(1 for s in ordered if s.get('condition'))}")


if __name__ == "__main__":
    main()
