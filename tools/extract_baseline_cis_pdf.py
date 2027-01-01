#!/usr/bin/env python3
"""Builds a CIS baseline catalog of the security-baseline-scanner from the PDF of a CIS Microsoft Windows Benchmark.

Usage: tools/extract_baseline_cis_pdf.py <benchmark pdf or text> <output json> --catalog-id <id> --id-prefix <prefix>
                                         --windows-versions <release> [--roles member-server] [--membership standalone|joined]
                                         [--text-out <file>] [--report <file>]

Example (Windows Server 2025, domain controllers and member servers in one catalog):
  tools/extract_baseline_cis_pdf.py cis-benchmarks/CIS_Microsoft_Windows_Server_2025_Benchmark_v2.1.1.pdf \\
      src/ADSecurityScanner.Baseline.Core/Resources/baseline-cis-server2025.json \\
      --catalog-id cis-server2025 --id-prefix CIS2025- --windows-versions server2025

The PDF is read with pypdf (pip install pypdf; it is the only package outside the standard library and only needed for a PDF). A text file
made earlier with --text-out is read as it is. The PDFs are licensed by CIS and stay outside the repository (cis-benchmarks/ is git-ignored);
the catalog takes over the recommendation number, the title, the profile and the value to check, not the texts of the benchmark.

What is read, per recommendation (a numbered title followed by "Profile Applicability:"):
  * the title, "(Automated)" or "(Manual)", "(DC only)" / "(MS only)" and a "[... installed]" role qualifier;
  * the profiles: Level 1 / Level 2 (L1, L2), BitLocker (BL), Next Generation Windows Security (NG), per role on the server benchmarks;
  * the registry location and the value of the "Audit:" section ("... registry location with a REG_DWORD value of 1. HKLM\\...:Name"), or in
    the benchmarks of Google Chrome "... registry location which should be set to 1 or 2: HKLM\\...:Name" (and "This registry path will not exist
    if it is set to Disabled: HKLM\\...\\ListPolicy\\" for a list policy that must be empty, and "any REG_DWORD value except 0" of
    the Microsoft Edge benchmark, "1 or higher" of the Microsoft Defender Antivirus benchmark as at least 1);
  * for settings without a registry value (account policies, user rights, the advanced audit policy and a few security options) the kind is
    taken from the UI path of the "Remediation:" section and the value from the title.
A recommendation that cannot be read becomes a manual check ("automated": false) and is reported on stderr, so nothing is dropped unseen.

The benchmark of an application (Microsoft Edge, Google Chrome, Mozilla Firefox, Microsoft Defender Antivirus) gets --application <id> (the field "application" of the catalog, "scope":
"application") and optionally --minimum-version. Its areas and sections come from the table of contents: --area-level 1 makes the headings of
level 1 the areas ("Attack Surface Reduction") and the headings below them the section ("Extensions"); --area names one area for every setting,
the headings below --area-level are then the section. The weight comes from words of the title (BROWSER_HIGH, BROWSER_LOW; for Microsoft Defender
Antivirus DEFENDER_HIGH, DEFENDER_LOW). Known errors of a
benchmark are corrected by CORRECTIONS (catalog id and number), each with the reason. --archived marks a benchmark that CIS has archived,
--maximum-version names the newest version the catalog is written for. --preferences reads a benchmark of about:config preferences (CIS Mozilla
Firefox 102 ESR): one setting of group Preference (collector firefox-prefs) per lockPref() / pref() line of the remediation, a note "N also conforms"
as oneOf, "a value less than N also conforms" as le; the "(Manual)" of CIS is ignored when the remediation names the value.

Example (Mozilla Firefox ESR, every setting in the area "Mozilla Firefox", the headings of level 3 as section):
  tools/extract_baseline_cis_pdf.py cis-benchmarks/CIS_Mozilla_Firefox_ESR_GPO_Benchmark_v1.0.1.pdf \\
      src/ADSecurityScanner.Baseline.Core/Resources/baseline-cis-firefox-esr.json --catalog-id cis-firefox-esr --id-prefix CISFF- \\
      --application mozilla-firefox --minimum-version 60 --area-level 2 --area "Mozilla Firefox"
Standard library only, except pypdf for reading a PDF.
"""
import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
spec = importlib.util.spec_from_file_location("extract_baseline_cis", HERE / "extract_baseline_cis.py")
cis = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cis)

SOURCE = "CIS Benchmark"

SECTIONS = ("Profile Applicability:", "Description:", "Rationale:", "Impact:", "Audit:", "Remediation:", "Default Value:", "References:",
            "CIS Controls:", "Additional Information:", "Mitigation:")

ACCOUNT_POLICIES = {
    "enforce password history": "PasswordHistorySize", "maximum password age": "MaximumPasswordAge", "minimum password age": "MinimumPasswordAge",
    "minimum password length": "MinimumPasswordLength", "password must meet complexity requirements": "PasswordComplexity",
    "store passwords using reversible encryption": "ClearTextPassword", "account lockout duration": "LockoutDuration",
    "account lockout threshold": "LockoutBadCount", "allow administrator account lockout": "AllowAdministratorLockout",
    "reset account lockout counter after": "ResetLockoutCount",
}
# security options that live in [System Access] of the security template, not in the registry
SYSTEM_ACCESS_OPTIONS = {
    "accounts: guest account status": "EnableGuestAccount", "accounts: administrator account status": "EnableAdminAccount",
    "accounts: rename administrator account": "NewAdministratorName", "accounts: rename guest account": "NewGuestName",
    "network access: allow anonymous sid/name translation": "LSAAnonymousNameLookup",
    "network security: force logoff when logon hours expire": "ForceLogoffWhenHourExpire",
}
USER_RIGHTS = {
    "access credential manager as a trusted caller": "SeTrustedCredManAccessPrivilege", "access this computer from the network": "SeNetworkLogonRight",
    "act as part of the operating system": "SeTcbPrivilege", "add workstations to domain": "SeMachineAccountPrivilege",
    "adjust memory quotas for a process": "SeIncreaseQuotaPrivilege", "allow log on locally": "SeInteractiveLogonRight",
    "allow log on through remote desktop services": "SeRemoteInteractiveLogonRight",
    "allow log on through terminal services": "SeRemoteInteractiveLogonRight",
    "deny log on through terminal services": "SeDenyRemoteInteractiveLogonRight", "back up files and directories": "SeBackupPrivilege",
    "bypass traverse checking": "SeChangeNotifyPrivilege", "change the system time": "SeSystemtimePrivilege", "change the time zone": "SeTimeZonePrivilege",
    "create a pagefile": "SeCreatePagefilePrivilege", "create a token object": "SeCreateTokenPrivilege", "create global objects": "SeCreateGlobalPrivilege",
    "create permanent shared objects": "SeCreatePermanentPrivilege", "create symbolic links": "SeCreateSymbolicLinkPrivilege",
    "debug programs": "SeDebugPrivilege", "deny access to this computer from the network": "SeDenyNetworkLogonRight",
    "deny log on as a batch job": "SeDenyBatchLogonRight", "deny log on as a service": "SeDenyServiceLogonRight",
    "deny log on locally": "SeDenyInteractiveLogonRight", "deny log on through remote desktop services": "SeDenyRemoteInteractiveLogonRight",
    "enable computer and user accounts to be trusted for delegation": "SeEnableDelegationPrivilege",
    "force shutdown from a remote system": "SeRemoteShutdownPrivilege", "generate security audits": "SeAuditPrivilege",
    "impersonate a client after authentication": "SeImpersonatePrivilege", "increase a process working set": "SeIncreaseWorkingSetPrivilege",
    "increase scheduling priority": "SeIncreaseBasePriorityPrivilege", "load and unload device drivers": "SeLoadDriverPrivilege",
    "lock pages in memory": "SeLockMemoryPrivilege", "log on as a batch job": "SeBatchLogonRight", "log on as a service": "SeServiceLogonRight",
    "manage auditing and security log": "SeSecurityPrivilege", "modify an object label": "SeRelabelPrivilege",
    "modify firmware environment values": "SeSystemEnvironmentPrivilege", "perform volume maintenance tasks": "SeManageVolumePrivilege",
    "profile single process": "SeProfileSingleProcessPrivilege", "profile system performance": "SeSystemProfilePrivilege",
    "remove computer from docking station": "SeUndockPrivilege", "replace a process level token": "SeAssignPrimaryTokenPrivilege",
    "restore files and directories": "SeRestorePrivilege", "shut down the system": "SeShutdownPrivilege",
    "synchronize directory service data": "SeSyncAgentPrivilege", "take ownership of files or other objects": "SeTakeOwnershipPrivilege",
}
ACCOUNTS = {
    "administrators": "S-1-5-32-544", "users": "S-1-5-32-545", "guests": "S-1-5-32-546", "backup operators": "S-1-5-32-551",
    "remote desktop users": "S-1-5-32-555", "iis_iusrs": "S-1-5-32-568", "local service": "S-1-5-19", "network service": "S-1-5-20",
    "service": "S-1-5-6", "authenticated users": "S-1-5-11", "everyone": "S-1-1-0", "local account": "S-1-5-113",
    "local account and member of administrators group": "S-1-5-114", "enterprise domain controllers": "S-1-5-9",
    "window manager\\window manager group": "S-1-5-90-0", "nt virtual machine\\virtual machines": "S-1-5-83-0",
    "nt service\\wdiservicehost": "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420",
    "restricted services\\printspoolerservice": "S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229",
    "restricted services\\printspooler": "S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229",
}
# advanced audit policy subcategories (auditpol /list /subcategory:* /v)
AUDIT_GUIDS = {
    "credential validation": "0cce923f", "kerberos authentication service": "0cce9242", "kerberos service ticket operations": "0cce9240",
    "other account logon events": "0cce9241", "application group management": "0cce9239", "computer account management": "0cce9236",
    "distribution group management": "0cce9238", "other account management events": "0cce923a", "security group management": "0cce9237",
    "user account management": "0cce9235", "dpapi activity": "0cce922d", "pnp activity": "0cce9248", "process creation": "0cce922b",
    "process termination": "0cce922c", "rpc events": "0cce922e", "token right adjusted events": "0cce924a",
    "detailed directory service replication": "0cce923e", "directory service access": "0cce923b", "directory service changes": "0cce923c",
    "directory service replication": "0cce923d", "account lockout": "0cce9217", "group membership": "0cce9249", "ipsec extended mode": "0cce921a",
    "ipsec main mode": "0cce9218", "ipsec quick mode": "0cce9219", "logoff": "0cce9216", "logon": "0cce9215", "network policy server": "0cce9243",
    "other logon/logoff events": "0cce921c", "special logon": "0cce921b", "user / device claims": "0cce9247",
    "application generated": "0cce9222", "certification services": "0cce9221", "detailed file share": "0cce9244", "file share": "0cce9224",
    "file system": "0cce921d", "filtering platform connection": "0cce9226", "filtering platform packet drop": "0cce9225", "handle manipulation": "0cce9223",
    "kernel object": "0cce921f", "other object access events": "0cce9227", "registry": "0cce921e", "removable storage": "0cce9245", "sam": "0cce9220",
    "central policy staging": "0cce9246", "audit policy change": "0cce922f", "authentication policy change": "0cce9230",
    "authorization policy change": "0cce9231", "filtering platform policy change": "0cce9233", "mpssvc rule-level policy change": "0cce9232",
    "other policy change events": "0cce9234", "non sensitive privilege use": "0cce9229", "other privilege use events": "0cce922a",
    "sensitive privilege use": "0cce9228", "ipsec driver": "0cce9213", "other system events": "0cce9214", "security state change": "0cce9210",
    "security system extension": "0cce9211", "system integrity": "0cce9212",
}
AUDIT_GUID_SUFFIX = "-69ae-11d9-bed3-505054503030"
# local accounts without a fixed SID (Windows XP): the catalog keeps the name, the legacy collector writes the name of such an account
LOCAL_ACCOUNTS = {"support_388945a0": "Support_388945a0"}
# the nine audit categories of Windows XP ([Event Audit] of the security template)
LEGACY_AUDIT = {
    "account logon events": "AuditAccountLogon", "account management": "AuditAccountManage", "directory service access": "AuditDSAccess",
    "logon events": "AuditLogonEvents", "object access": "AuditObjectAccess", "policy change": "AuditPolicyChange",
    "privilege use": "AuditPrivilegeUse", "process tracking": "AuditProcessTracking", "system events": "AuditSystemEvents",
}
# the event log settings of the security template (Windows XP) are applied to the registry of the event log service
EVENT_LOG_KEY = r"system\currentcontrolset\services\eventlog"

# set by --legacy: the archived benchmarks (Windows 7 v3.2.0, Windows XP v3.1.0) name the registry location but not the value
LEGACY = False

# False when the text of the PDF has no trailing spaces that tell a wrap between two words from a wrap inside one (the benchmarks of Google Chrome):
# then words are joined with a space and only a registry path that runs over the end of a line is joined without one (set by main)
WRAP_HINTS = True


def warn(text):
    print(text, file=sys.stderr)


# ---------------------------------------------------------------- reading the text

def read_text(path, text_out=None):
    path = Path(path)
    if path.suffix.lower() != ".pdf":
        return path.read_text(encoding="utf-8")
    try:
        import pypdf
    except ImportError:
        raise SystemExit("[ERROR] reading a PDF needs pypdf (pip install pypdf), or give a text file made with --text-out")
    reader = pypdf.PdfReader(str(path))
    text = "".join(f"\n<<<PAGE {i + 1}>>>\n" + (page.extract_text() or "") for i, page in enumerate(reader.pages))
    if text_out:
        Path(text_out).write_text(text, encoding="utf-8")
    return text


def clean_lines(text):
    """The lines without page markers and page footers. Lines keep a trailing space: it tells a wrap between two words from a wrap inside one."""
    lines = []
    for line in text.split("\n"):
        # "ARCHIVED" is the watermark of an archived benchmark (Google Chrome v3.0.0); it lands between the lines of the text
        if line.startswith("<<<PAGE ") or re.fullmatch(r"\s*(?:Page \d+|\d+ \| P a g e|ARCHIVED)\s*", line) or not line.strip():
            continue
        lines.append(line)
    return lines


PATH_END = re.compile(r"(?:^|\s)(?:HKLM|HKEY_|HKU\\|HKCU)\S*$|\\\S*$")


def join(lines):
    """Joins wrapped lines: a line that ends with a space continues with a new word, one that does not is a word cut by the wrap. Without such
    hints (WRAP_HINTS) a line continues with a new word unless it ends inside a registry path."""
    out = ""
    for line in lines:
        if not out:
            out = line.strip()
        elif re.search(r"\s$", previous) or (not WRAP_HINTS and not PATH_END.search(previous.rstrip())):
            out += " " + line.strip()
        else:
            out += line.strip()
        previous = line
    return out


HEADER = re.compile(r"^(\d+(?:\.\d+)+) (.*)$")


def recommendations(lines):
    """Yields (number, title, sections) for every recommendation of the body (the table of contents and the summary table have no profiles)."""
    starts = []
    for i, line in enumerate(lines):
        if line.strip() != "Profile Applicability:":
            continue
        for back in range(1, 6):
            m = HEADER.match(lines[i - back].strip())
            if m:
                starts.append((i - back, i))
                break
        else:
            warn(f"no title before 'Profile Applicability:' at line {i}: {lines[i - 1].strip()}")
    for n, (start, profile_line) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        title = join(lines[start:profile_line])
        number, title = HEADER.match(title).groups()
        sections, current = {}, None
        for line in lines[profile_line:end]:
            head = line.strip()
            if head in SECTIONS:
                current = head[:-1]
                sections[current] = []
            elif current:
                sections[current].append(line)
        # the last recommendation of a section is followed by the heading of the next section ("2.3.2 Audit"); cut it off
        if "CIS Controls" in sections:
            sections["CIS Controls"] = []
        yield number, title.strip(), sections


# ---------------------------------------------------------------- profiles

def profiles(lines):
    """{role: profile}: role is "both" for the client benchmarks, "DC" / "MS" for the server benchmarks; the profile is the lowest one that has the
    recommendation: L1, else L2, else the add-on profiles BL (BitLocker) and NG (Next Generation Windows Security)."""
    found = {}
    for line in lines:
        text = line.strip().lstrip("•").strip()
        if not text:
            continue
        if not line.strip().startswith("•"):
            break
        role = "DC" if "Domain Controller" in text else "MS" if "Member Server" in text else "both"
        parts = [p.strip() for p in text.split("+")]
        if len(parts) > 1:
            continue  # "Level 1 (L1) + BitLocker (BL)": the recommendation is also in the plain profile, or in BL / NG alone
        if re.match(r"Level 1", text):
            profile = "L1"
        elif re.match(r"Level 2", text):
            profile = "L2"
        elif text.startswith("BitLocker"):
            profile = "BL"
        elif text.startswith("Next Generation"):
            profile = "NG"
        else:
            continue
        order = ["L1", "L2", "BL", "NG"]
        if role not in found or order.index(profile) < order.index(found[role]):
            found[role] = profile
    if not found:
        # only combined profiles ("Level 1 (L1) + BitLocker (BL)"): the add-on decides
        text = " ".join(l.strip() for l in lines[:6])
        found["both"] = "BL" if "BitLocker" in text else "NG" if "Next Generation" in text else "L1"
    return found


# ---------------------------------------------------------------- values

REG_LOCATION = re.compile(r"(HKLM|HKEY_LOCAL_MACHINE|HKU\\\[USER SID\]|HKEY_USERS\\\[USER SID\]|HKEY_USERS?(?=\\)|HKCU|HKEY_CURRENT_USER)\\([^:]+?):(\S+)")


def registry_locations(audit):
    found = []
    for m in REG_LOCATION.finditer(audit):
        hive = "User" if m.group(1).startswith(("HKU", "HKEY_USER", "HKCU", "HKEY_CURRENT")) else "Machine"
        key = re.sub(r"\s*\\\s*", r"\\", m.group(2).strip()).lower()
        name = m.group(3).rstrip(".,;)")
        found.append((hive, key, name))
    return found


def number(text):
    return int(text.replace(",", ""))


def parse_value(phrase):
    """(operator, expected, absentMeets) for the words after 'value of', or None."""
    t = phrase.strip().rstrip(".").strip().strip("`").strip()
    t = re.sub(r"(\d)or\b", r"\1 or", t)
    t = re.sub(r"\bor(\d)", r"or \1", t)
    absent = False
    m = re.fullmatch(r"(.*?),? or that the key does not exist", t)
    if m:
        t, absent = m.group(1), True
    if re.fullmatch(r"-?\d+", t):
        return "eq", int(t), absent
    m = re.fullmatch(r"([1-9]\d*) or (?:more|greater|higher),? but not 0|(\d+) or (?:more|greater|higher)", t)
    if m:
        return "ge", int(m.group(1) or m.group(2)), absent
    m = re.fullmatch(r"(\d+) or (?:less|fewer),? but not 0", t)
    if m:
        return f"range:1-{m.group(1)}", 0, absent
    m = re.fullmatch(r"(\d+) or (?:less|fewer)", t)
    if m:
        return "le", int(m.group(1)), absent
    m = re.fullmatch(r"anything other than (\d+)", t)
    if m:
        return "ne", int(m.group(1)), absent
    if re.fullmatch(r"\d+(?:\s*,\s*\d+)*,?\s*(?:or|and)\s+\d+", t):
        return "oneOf", sorted({int(n) for n in re.findall(r"\d+", t)}), absent
    m = re.fullmatch(r"between (\d+) and (\d+)(?: \w+)?", t)
    if m:
        return f"range:{m.group(1)}-{m.group(2)}", 0, absent
    if re.fullmatch(r"(?:does not exist|<blank>.*)", t):
        return "notConfigured", 0, absent
    if t in ("text", "O") or t.startswith("<path>"):
        return "matches", ".+", absent
    return None


def text_value(reg_type, phrase):
    """Values of REG_SZ and REG_MULTI_SZ: a list of paths or pipes (REG_MULTI_SZ), 'name=1, name=1' (REG_SZ), a blank list, or one word."""
    t = phrase.strip().rstrip(".").strip()
    if not reg_type or ("SZ" not in reg_type) or "DWORD" in reg_type:
        return None
    if re.match(r"(?:that is )?blank\b", t):
        return "sameSet", [], False
    if "MULTI_SZ" in reg_type:
        items = [i.strip() for i in re.split(r",|\s+and\s+", t) if i.strip()]
        return ("sameSet", items, False) if items and all(re.fullmatch(r"[\w\\ .\-]+", i) for i in items) else None
    if re.fullmatch(r"\w+=\d+(?:\s*,\s*\w+=\d+)+", t):
        return "containsAll", [i.strip() for i in t.split(",")], False
    if re.fullmatch(r"-?\d+", t):
        return None
    if re.fullmatch(r"\S+", t) and t not in ("text", "O"):
        return "eq", t, False
    return None


def widen(parsed, setting_value):
    """The Audit section sometimes names only the number ('REG_DWORD value of 32768') where the title says '32,768 or greater': the title wins."""
    m = re.search(r"(\d[\d,]*)\s*%?\s*(?:\w+(?:\(s\))?\s+)?or (more|greater|fewer|less)(,? but not 0)?", setting_value)
    if not m or number(m.group(1)) != parsed[1]:
        return parsed
    if m.group(2) in ("more", "greater"):
        return "ge", parsed[1], parsed[2]
    return (f"range:1-{parsed[1]}", 0, parsed[2]) if m.group(3) else ("le", parsed[1], parsed[2])


def pairs(phrase):
    """'1 (EnableSmartScreen) and REG_SZ value of Block (ShellSmartScreenLevel)' -> {name: value}."""
    found = re.findall(r"(?:value of )?(\S+) \((\w+)\)", phrase)
    return {name.lower(): value for value, name in found}


def value_phrase(audit):
    """(registry type, words that say the value) of the Audit section: 'REG_DWORD value of 1', 'REG_DWORD value between 5 and 14',
    'REG_MULTI_SZ value that is blank', 'when set properly a value does not exist'."""
    m = re.search(r"(REG_\w+(?: or REG_\w+)?)?\s*values? (of|to|between|that is|does not exist)(.*?)(?=\s(?:HKLM|HKEY_|HKU\\|HKCU)|\s*Note:|$)", audit, re.S)
    if not m:
        return None, None
    kind, words = m.group(2), m.group(3).strip()
    if kind == "between":
        words = "between " + words
    elif kind == "that is":
        words = "that is " + words
    elif kind == "does not exist":
        words = "does not exist"
    return m.group(1), words


# the sentence of the benchmarks of Google Chrome: "... backed by the following registry location which should be set to 1 or 2: HKLM\\...:Name",
# "which should NOT be set to auto_detect", "which should not exist", "which should be set individually to your organization's allowed URLs", and
# for a list policy that must be empty "This registry path will not exist if it is set to Disabled" / "will have no registry value (the key will not exist)"
GP_SENTENCE = re.compile(r"registry (?:location|path|value)\b.*?(which should NOT be set to|which should not exist|which should be set individually|which should be set to"
                         r"|will not exist if it is set to Disabled|\(the key will not exist\) if it is set to Disabled)\s*(.*?)(?=\s(?:HKLM|HKEY_|HKU\\|HKCU))", re.S)
KEY_LOCATION = re.compile(r"(HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER)\\(\S+)")


# the Intune benchmarks: an attack surface reduction rule is one part of a list "<guid>=<mode>|<guid>=<mode>"; the scanner reads the list below this key
ASR_KEY = r"software\policies\microsoft\windows defender\policy manager\asrrules"
ASR_SENTENCE = re.compile(r"confirm the value contains ((?:[0-9a-f-]{36}=\d \(\w+\)(?: or )?)+)", re.I)
# "This policy setting is in effect when the following registry value does not exist, or when it exists with a value of 1"
ABSENT_OR = re.compile(r"when the following registry value does not exist, or when it exists with a value of (\d+)")


def asr_rule(audit):
    """(guid, modes) of an attack surface reduction rule of the Intune benchmarks, or None."""
    m = ASR_SENTENCE.search(re.sub(r"\s+", " ", audit))
    found = re.findall(r"([0-9a-f-]{36})=(\d)", m.group(1), re.I) if m else []
    return (found[0][0].lower(), sorted({int(mode) for _, mode in found})) if len({guid.lower() for guid, _ in found}) == 1 else None


def gp_sentence(audit):
    """(kind, words) of the sentence of the Chrome benchmarks: kind is set, not, absent (the value or the list must not exist) or manual (set by the
    organization); None when the Audit section has no such sentence."""
    m = GP_SENTENCE.search(audit)
    if not m:
        return None
    lead, words = m.group(1), m.group(2).strip()
    if lead == "which should NOT be set to":
        return "not", words
    if lead == "which should be set to":
        return "set", words
    if lead == "which should be set individually":
        return "manual", words
    return "absent", ""


def gp_value(kind, words):
    """(operator, expected, absentMeets) of the sentence of the Chrome benchmarks, or None (manual)."""
    t = words.strip().rstrip(":.").strip()
    if kind == "not":
        return ("ne", t, False) if re.fullmatch(r"[\w*.\-]+", t) else None
    m = re.fullmatch(r"[0-9a-fA-F]+ \((\d+) in hexadecimal format\)", t)
    if m:
        return "eq", int(m.group(1)), False
    m = re.fullmatch(r"any (?:REG_DWORD )?value except (\d+)", t)
    if m:
        return "ne", int(m.group(1)), False
    if "(" in t:
        return None  # "0 or 1 (Organization dependent)"
    parsed = parse_value(t)
    if parsed:
        return parsed
    return ("eq", t, False) if re.fullmatch(r"[\w*.\-]+", t) else None


def list_key(audit):
    """(hive, key) of a list policy named without a value: "HKLM\\...\\Chrome\\SafeBrowsingAllowlistDomains\\" or "...\\Origins\\<number> = <url>"."""
    m = KEY_LOCATION.search(audit)
    if not m:
        return None
    key = re.sub(r"\\<number>.*$", "", m.group(2)).rstrip("\\").lower()
    return ("User" if m.group(1) in ("HKCU", "HKEY_CURRENT_USER") else "Machine"), key


TITLE_VALUE = re.compile(r"'([^']+)' (?:is set to include|is set to|to include|is configured to) '(.+?)'", re.S)


# the titles of the imported benchmarks (Windows XP): "Set 'Audit logon events' to 'Success, Failure'"
SET_TITLE = re.compile(r"^Set '(.+?)' to '(.+?)'( or (?:less|more|higher|greater|fewer))?$", re.S)


def title_setting(title):
    m = TITLE_VALUE.search(title)
    if m:
        return m.group(1), m.group(2), " to include " in title[m.start():m.end()]
    m = SET_TITLE.match(title.strip())
    if m:
        return m.group(1), m.group(2) + (m.group(3) or ""), False
    m = re.search(r"'([^']+)'", title)
    return (m.group(1), None, False) if m else (None, None, False)


def policy_value(text):
    """Account policy or security option value of the title: '24 or more password(s)', '365 or fewer days, but not 0', 'Enabled'."""
    t = text.strip().lower()
    if LEGACY:
        # the archived benchmarks write "Enabled: 32,768 or greater" and "15 or less minute(s)"
        t = re.sub(r"(?<=\d),(?=\d{3})", "", re.sub(r"^enabled:\s*", "", t))
        t = re.sub(r"\bor (?:greater|higher)\b", "or more", re.sub(r"\bor less\b", "or fewer", t))
    if t == "enabled":
        return "eq", 1
    if t == "disabled":
        return "eq", 0
    m = re.match(r"(\d+) or fewer [^,]*, but not 0", t)
    if m:
        return f"range:1-{m.group(1)}", 0
    m = re.match(r"(\d+) or more", t)
    if m:
        return "ge", int(m.group(1))
    m = re.match(r"(\d+) or fewer", t)
    if m:
        return "le", int(m.group(1))
    return None


def accounts(text):
    """'Administrators, LOCAL SERVICE, NETWORK SERVICE' -> SIDs; 'No One' -> []. None when a name is unknown."""
    if text.strip().lower() in ("no one", "none"):
        return []
    names = [n.strip() for n in re.split(r",\s*|\s+and\s+(?=[A-Z])", text) if n.strip()]
    # "Guests, Local account and member of Administrators group" is one account, not two
    joined, out = " ".join(names), []
    text_l = text.lower()
    if "local account and member of administrators group" in text_l:
        names = [n for n in re.split(r",\s*", text) if n.strip()]
    for name in names:
        sid = ACCOUNTS.get(name.strip().lower()) or LOCAL_ACCOUNTS.get(name.strip().lower())
        if sid is None:
            return None
        out.append(sid)
    return out


# ---------------------------------------------------------------- the archived benchmarks (--legacy)

def norm_state(text):
    """A title value for the comparison between benchmarks: lower case, single spaces, no trailing dot or '(recommended)'."""
    t = re.sub(r"\s+", " ", text.strip().lower()).rstrip(".").strip()
    t = re.sub(r"\s*\((?:recommended|default)\)$", "", t)
    t = re.sub(r"\s*,\s*", ", ", t)
    return re.sub(r"^enabled\s*:\s*", "enabled: ", t)


ENCODINGS = {}
# policy name (lower case) -> [(state, hive, key, name, operator, expected, absentMeets, source)], for recommendations whose Audit section names no place
BY_POLICY = {}


def load_encodings(extra_sources=()):
    """(hive, key, name) -> [(state, operator, expected, absentMeets, source)]. The registry encoding of a policy (what 'Enabled: All drives'
    writes) does not change between the versions of a benchmark; the recommended state may, which is why only the same state (or the plain opposite
    of Enabled / Disabled) is taken over. Order of the sources: the current CIS catalogs built from PDFs that write the registry value, then the
    benchmarks given with --encoding-source (PDF or text, read like any current benchmark), then the earlier CIS catalogs."""
    found = {}

    def add(settings, source):
        for s in settings:
            if s["group"] != "Registry" or s.get("automated") is False or s["key"] == "manual":
                continue
            policy, state, _ = title_setting(re.sub(r"\s*\((?:DC|MS|STIG \w+) only\)\s*$", "", s["title"]))
            state = norm_state(state) if state else ""
            found.setdefault((s["hive"], s["key"].lower(), s["name"].lower()), []).append(
                (state, s["operator"], s["expected"], bool(s.get("absentMeets")), source))
            if policy:
                BY_POLICY.setdefault(policy.lower(), []).append(
                    (state, s["hive"], s["key"].lower(), s["name"], s["operator"], s["expected"], bool(s.get("absentMeets")), source))

    for path in sorted((ROOT / "src" / "ADSecurityScanner.Baseline.Core" / "Resources").glob("baseline-cis-*.json")):
        catalog = json.loads(path.read_text(encoding="utf-8"))
        if catalog["catalogId"] not in ("cis-win7", "cis-win81", "cis-winxp") and not catalog.get("application"):
            add(catalog["settings"], catalog["catalogId"])
    global LEGACY
    for source in extra_sources:
        LEGACY = False  # an encoding source is a current benchmark that writes its values
        settings = []
        for number, title, sections in recommendations(clean_lines(read_text(source))):
            settings += [e for e in build(number, title, sections, {}) if e.get("automated") is not False]
        LEGACY = True
        add(settings, Path(source).stem)
    for path in sorted((ROOT / "src" / "ADSecurityScanner.Core" / "Resources").glob("gpo-baseline-cis*.json")):
        add(json.loads(path.read_text(encoding="utf-8"))["settings"], path.stem + " (earlier catalog)")
    return found


def by_policy(policy, state):
    """The registry values of a policy in a current catalog with the same state, one per value name (first source wins); [] when there is none."""
    s = norm_state(state) if state else ""
    found, names = [], set()
    for entry in BY_POLICY.get(policy.lower(), []):
        if entry[0] == s and (entry[2], entry[3].lower()) not in names:
            names.add((entry[2], entry[3].lower()))
            found.append(entry)
    return found


def policy_places(policy):
    """The one place (hive, key, name) of a policy in the current catalogs; [] when there is none or more than one."""
    places = {(e[1], e[2], e[3]) for e in BY_POLICY.get(policy.lower(), [])}
    return sorted(places) if len({(h, k, n.lower()) for h, k, n in places}) == 1 else []


def remediation_value(remediation):
    """Windows XP: 'set the following Group Policy setting to 0' / '... to True' -> '0' / 'Enabled'."""
    m = re.search(r"set the following (?:Group Policy setting|UI path|registry value) to:? ([\w$ ,.%&-]+?)[:.]?\s+(?:Computer|User|HKEY|HKLM)", remediation)
    if not m:
        return None
    value = m.group(1).strip()
    return {"true": "Enabled", "false": "Disabled"}.get(value.lower(), value)


# choices of security options that the title names in words (the values are the ones of the security template, see secedit /export)
CHOICES = {
    "allocatedasd": {"administrators": "0", "administrators and power users": "1", "administrators and interactive users": "2"},
    # BitLocker startup options (Require = 1, Do not allow = 0, Allow = 2) and the consent of Windows Error Reporting
    "usetpm": {"enabled: do not allow tpm": 0, "enabled: require tpm": 1, "enabled: allow tpm": 2},
    "usetpmpin": {"enabled: do not allow startup pin with tpm": 0, "enabled: require startup pin with tpm": 1, "enabled: allow startup pin with tpm": 2},
    "usetpmkey": {"enabled: do not allow startup key with tpm": 0, "enabled: require startup key with tpm": 1, "enabled: allow startup key with tpm": 2},
    "usetpmkeypin": {"enabled: do not allow startup key and pin with tpm": 0, "enabled: require startup key and pin with tpm": 1,
                     "enabled: allow startup key and pin with tpm": 2},
    "defaultconsent": {"enabled: always ask before sending data": 1},
}
# REG_MULTI_SZ lists that the title names separated by blanks (Windows XP: 'comcfg dfs$')
BLANK_LISTS = {"nullsessionshares", "nullsessionpipes"}
# flags of "Network security: Minimum session security for NTLM SSP based (including secure RPC) clients / servers"
NTLM_FLAGS = {"require message integrity": 0x10, "require message confidentiality": 0x20, "require ntlmv2 session security": 0x80000,
              "require 128-bit encryption": 0x20000000}
# a few policies that no current catalog writes and whose encoding is fixed: the screen saver policies of the user (REG_SZ "1") and the memory dumps
# of Windows Error Reporting
FIXED = {
    ("User", r"software\policies\microsoft\windows\control panel\desktop", "screensaveactive", "enabled"): ("eq", "1"),
    ("User", r"software\policies\microsoft\windows\control panel\desktop", "screensaverissecure", "enabled"): ("eq", "1"),
    # Windows 8.1: "Automatically send memory dumps for OS-generated error reports" writes AutoApproveOSDumps (Enabled = 1, Disabled = 0)
    ("Machine", r"software\policies\microsoft\windows\windows error reporting", "autoapproveosdumps", "disabled"): ("eq", 0),
}
NEGATIVE = re.compile(r"^(?:turn off|do not|don't|prevent|prohibit|disable|disallow|remove|hide|block|deny)\b", re.I)
POSITIVE = re.compile(r"^(?:allow|enable|turn on|require|use|protect|display|show)\b", re.I)
NEGATIVE_NAME = re.compile(r"^(?:no|dont|disable|deny|prevent|turnoff|block|hide|prohibit)", re.I)
POSITIVE_NAME = re.compile(r"^(?:allow|enable|show)|enabled$", re.I)
UNIT = r"(?:second|minute|hour|day|password|logon|attempt|invalid logon attempt|character)s?(?:\(s\))?"


def polarity(policy, value_name):
    """Enabled = 1 when the name of the policy and the name of the value say the same ("Turn off ..." / NoXxx, "Allow ..." / AllowXxx, "Prompt for
    password ..." / PromptPasswordOnResume); None when they do not, because then the template may write anything ("Do not preserve zone information"
    writes SaveZoneInformation = 1). A value named "Enabled" (Windows Firewall: ...\\Services\\RemoteDesktop:Enabled) says "on"."""
    policy = re.sub(r"^(?:Ensure|Set) '", "", policy.strip())
    policy = re.sub(r"^[\w ]+: (?=[A-Z])", "", policy)  # "Windows Firewall: Allow ..."
    first = re.match(r"[A-Za-z]+", policy)
    if first and re.match(first.group(0) + r"(?=[A-Z])", value_name, re.I) and not NEGATIVE.match(policy) and not NEGATIVE_NAME.match(value_name):
        return 1
    if NEGATIVE.match(policy) and NEGATIVE_NAME.match(value_name):
        return 1
    if POSITIVE.match(policy) and POSITIVE_NAME.search(value_name) and not NEGATIVE_NAME.match(value_name):
        return 1
    return None


def direction_of(value, known):
    """A bare number of the archived benchmark ('set ... to 30'): the current benchmarks state a direction for most of these values ('30 or fewer
    days, but not 0'); take it when the current catalogs have one, else the number itself. 0 stays 0."""
    if value == 0 and [k for k in known if k[1] == "le" or k[1].startswith("range:")]:
        return "eq", 0, False
    ops = [k[1] for k in known if k[1] in ("ge", "le") or k[1].startswith("range:1-")]
    if not ops:
        return "eq", value, False
    return (f"range:1-{value}", 0, False) if ops[0].startswith("range:") else (ops[0], value, False)


def first_number(text):
    m = re.search(r"\d[\d,]*", text or "")
    return number(m.group(0)) if m else None


def scale_of(known):
    """The factor between the number of a title and the registry value ('Enabled: 1 minute' = 60000): 1 when no current entry says otherwise."""
    for state, op, expected, _, _ in known:
        n = first_number(state)
        value = int(op.split("-")[1]) if op.startswith("range:") else expected if isinstance(expected, int) else None
        if n and value and value != n and value % n == 0:
            return value // n
    return 1


def bare_number(state):
    """'Enabled: 900 seconds or fewer, but not 0' -> (900, 'le'/'ge'/'range'/'eq')."""
    t = re.sub(r"(?i)^enabled\s*:\s*", "", state.strip()).lower()
    t = re.sub(r"(?<=\d),(?=\d{3})", "", t)
    t = re.sub(rf"(\d+)\s*%?\s*{UNIT}?\s*", r"\1 ", t).strip()
    t = re.sub(rf"\s+{UNIT}$", "", t)
    m = re.fullmatch(r"(\d+)(?: or (more|greater|higher|fewer|less))?(,? but not 0)?(?:,? but not never \(0\))?", t)
    if not m:
        return None
    direction = {"more": "ge", "greater": "ge", "higher": "ge", "fewer": "le", "less": "le"}.get(m.group(2), "eq")
    if direction == "le" and (m.group(3) or "never" in t):
        direction = "range"
    return int(m.group(1)), direction


def legacy_value(number_, location, setting_value, remediation, earlier, title="", original_name=""):
    """(operator, expected, absentMeets) of a registry value that the archived benchmark names without its value, or None (manual). The sources, in this
    order: a number of the remediation, the same state in a current catalog, a fixed rule (choices, flags, start type of a service, security options,
    texts), a number of the title, the opposite of Enabled / Disabled in a current catalog, the names of policy and value."""
    hive, key, name = location
    state = setting_value
    from_remediation = remediation_value(remediation)
    known = ENCODINGS.get(location, [])
    parsed, how = None, None
    if from_remediation and re.fullmatch(r"-?\d+", from_remediation):
        parsed, how = direction_of(int(from_remediation), known), "the remediation"
    state = state if state is not None else from_remediation
    s = norm_state(state) if state is not None else ""
    same = [k for k in known if k[0] == s]
    limit = re.search(r"value (less|greater) than or equal to (\d+)", remediation)
    if parsed is None and same and state is None and len({json.dumps(k[1:3]) for k in same}) > 1:
        # a title without a value ("Configure ...", a list of paths): the current catalogs keep different lists, none of them is the one of this benchmark
        warn(f"{number_}: no value in the title and the current catalogs differ -> manual")
        return None
    if parsed is None and same:
        values = {json.dumps(k[1:3]) for k in same}
        if len(values) > 1:
            warn(f"{number_}: the current catalogs disagree on '{state}' ({sorted(values)}); the first one is taken")
        parsed, how = same[0][1:4], None
    elif parsed is None and state is None and name == "dllname" and re.search(r"(?i)\bis installed$", title):
        parsed, how = ("matches", ".+", False), "the title (the client-side extension is installed)"
    elif parsed is None and state is None:
        pass
    elif parsed is None and (hive, key, name, s) in FIXED:
        parsed, how = FIXED[(hive, key, name, s)] + (False,), "a fixed encoding"
    elif parsed is None and name in CHOICES and s in CHOICES[name]:
        parsed, how = ("eq", CHOICES[name][s], False), "the choices of the security option"
    elif parsed is None and name in ("ntlmminclientsec", "ntlmminserversec") and all(f.strip() in NTLM_FLAGS for f in s.split(",")):
        parsed, how = ("eq", sum(NTLM_FLAGS[f.strip()] for f in s.split(",")), False), "the flags of the NTLM session security"
    elif parsed is None and name in BLANK_LISTS and re.fullmatch(r"[\w$ ]+", s):
        parsed, how = ("sameSet", state.split(), False), "the title (a list separated by blanks)"
    elif parsed is None and s == "defined: (blank)":
        parsed, how = ("sameSet", [], False), "the title (an empty list)"
    elif parsed is None and name == "dependonservice" and re.fullmatch(r"enabled: [\w, ]+", s):
        parsed, how = ("sameSet", [w.strip() for w in state.split(":", 1)[1].split(",")], False), "the title (the list of services)"
    elif parsed is None and "require mutual authentication" in s and "require integrity" in s:
        flags = ["RequireMutualAuthentication=1", "RequireIntegrity=1"] + (["RequirePrivacy=1"] if "require privacy" in s else [])
        parsed, how = ("containsAll", flags, False), "the title (the flags of the hardened path)"
    elif parsed is None and re.match(r"disabled\b", s) and key.startswith("system\\currentcontrolset\\services\\") and name == "start":
        parsed, how = ("eq", 4, False), "the start type of a service (Disabled = 4)"
    elif parsed is None and s in ("enabled", "disabled") and "Security Options\\" in remediation:
        parsed, how = ("eq", 1 if s == "enabled" else 0, False), "a security option (Enabled = 1, Disabled = 0)"
    elif parsed is None and s.startswith("enabled") and name.endswith("enabled") and name != "enabled":
        parsed, how = ("eq", 1, False), "the switch of an 'Enabled: ...' policy"
    elif parsed is None and s in ("enabled: true", "enabled: false") and re.search(r"allow|restrict", name):
        # a check box of a policy (BitLocker: "Use BitLocker software-based encryption ...", "Restrict encryption algorithms ..."): checked = 1
        parsed, how = ("eq", 1 if s == "enabled: true" else 0, False), "the check box of the policy (True = 1, False = 0)"
    elif parsed is None and re.fullmatch(r"enabled: ?\d+(?:\.\d+)+(?:;\d+(?:\.\d+)+)+", s):
        # a list of object identifiers separated by ';' (BitLocker: the allowed hardware encryption algorithms), kept as the text the policy writes
        parsed, how = ("eq", re.sub(r"(?i)^enabled:\s*", "", state.strip()), False), "the title (a list of object identifiers)"
    elif parsed is None and re.fullmatch(r"(?:enabled: ?)?[%\w\\ .:-]*[\\.][\w\\ .-]+", s) and not re.fullmatch(r"(?:enabled: ?)?[\d.,]+", s):
        parsed, how = ("eq", re.sub(r"(?i)^enabled:\s*", "", state.strip()), False), "the title (a text value)"
    elif parsed is None and bare_number(state):
        value, direction = bare_number(state)
        if limit:
            direction, value = ("le" if limit.group(1) == "less" else "ge"), int(limit.group(2))
        if direction == "eq":
            ops = [k[1] for k in known if k[1] in ("ge", "le") or k[1].startswith("range:1-")]
            direction = "range" if ops and ops[0].startswith("range:") else ops[0] if ops else "eq"
        factor = scale_of(known)
        if factor == 1 and not known and re.search(r"minute|hour", s) and "terminal services" in key:
            warn(f"{number_}: '{state}' needs the unit of the registry value, which no current catalog gives -> manual")
            return None
        value *= factor
        parsed = (f"range:1-{value}", 0, False) if direction == "range" and value > 0 else (direction if direction != "range" else "eq", value, False)
        how = "the title" + (f" (factor {factor} from the current catalogs)" if factor != 1 else "")
    if parsed is None and s in ("enabled", "disabled"):
        opposite = [k for k in known if k[0] in ("enabled", "disabled") and k[1] == "eq" and k[2] in (0, 1)]
        if opposite:
            k = opposite[0]
            on = k[2] if k[0] == "enabled" else 1 - k[2]
            parsed, how = ("eq", on if s == "enabled" else 1 - on, False), f"'{k[0]}' = {k[2]} in {k[4]}"
        elif title and polarity(title, "Enabled" if location[2] == "enabled" else original_name) is not None:
            parsed, how = ("eq", 1 if s == "enabled" else 0, False), "the names of the policy and the value (Enabled = 1)"
    if parsed is None:
        reason = "no current catalog has this value" if not known else f"no current catalog has the state '{state}'"
        warn(f"{number_}: value of '{state}' unknown ({reason}) -> manual")
        return None
    if how:
        warn(f"{number_}: '{state}' read from {how}: {parsed[0]} {parsed[1]}")
    if earlier and (earlier["operator"], earlier["expected"]) != tuple(parsed[:2]):
        warn(f"{number_}: differs from the earlier CIS catalog ({earlier['operator']} {earlier['expected']}), kept {parsed[0]} {parsed[1]}")
    return tuple(parsed)


def legacy_policy_number(name, value):
    """Account policy as a bare number (Windows XP 'Set Minimum password length to 8'): the direction of the current benchmarks."""
    if name in ("MaximumPasswordAge", "LockoutBadCount"):
        return (f"range:1-{value}", 0) if value > 0 else ("eq", 0)
    if name in ("PasswordHistorySize", "MinimumPasswordLength", "MinimumPasswordAge", "LockoutDuration", "ResetLockoutCount"):
        return "ge", value
    return "eq", value


def event_log_entry(setting_name, setting_value):
    """Windows XP event log settings -> (log, value name, (operator, expected)); None when it is no event log setting."""
    m = re.fullmatch(r"(?i)(maximum|retention method for|prevent local guests group from accessing|retain) (application|security|system) log(?: size)?",
                     setting_name.strip())
    if not m:
        return None
    kind, log = m.group(1).lower(), m.group(2).capitalize()
    value = (setting_value or "").strip().lower()
    if kind == "maximum":
        # the policy is in KB, the event log service keeps bytes
        return (log, "MaxSize", ("ge", int(value) * 1024)) if value.isdigit() else (log, "MaxSize", None)
    if kind == "retention method for":
        return log, "Retention", ("eq", 0) if value == "overwrites events as needed" else None
    if kind == "prevent local guests group from accessing":
        return log, "RestrictGuestAccess", ("eq", 1) if value == "enabled" else ("eq", 0) if value == "disabled" else None
    return log, "Retention", None


# ---------------------------------------------------------------- one recommendation

def scope_of(title, roles):
    if re.search(r"\(DC only\)", title):
        return "DC"
    if re.search(r"\(MS only\)", title):
        return "MS"
    if set(roles) == {"DC"}:
        return "DC"
    if set(roles) == {"MS"}:
        return "MS"
    return "Both"


# registry paths a list needs only on a server with the role: the sentence of the "Remediation" section, the last part of the path, the condition
ROLE_PATHS = [(r"(?i)Certification Authority Role Service, the above list should also include", "certsvc", "CA Role Service installed"),
              (r"(?i)WINS Server Feature installed, the above list should also include", "wins", "WINS Role Feature installed")]


def role_variants(entry, sections):
    """One entry per server role when the benchmark wants paths of a list only with the role; the "Audit" section names all of them at once."""
    text = re.sub(r"\s+", " ", " ".join(v if isinstance(v, str) else " ".join(v) for v in sections.values()))
    roles = [(end, condition) for sentence, end, condition in ROLE_PATHS if re.search(sentence, text)]
    if entry["operator"] != "sameSet" or len(roles) != len(ROLE_PATHS):
        return [entry]
    path_of = {end: [e for e in entry["expected"] if e.lower().endswith("\\" + end)] for end, _ in roles}
    common = [e for e in entry["expected"] if not any(e in paths for paths in path_of.values())]
    # shortcut: a server with both roles gets both role variants, add a condition for the combination when such a server turns up
    return [dict(entry, expected=common, condition="WINS Role Feature and CA Role Service NOT installed")] \
        + [dict(entry, expected=common + path_of[end], condition=condition) for end, condition in roles]


def applies_in_group_policy(entry, scope):
    """Whether the ad-security-scanner can compare the setting with the Group Policy (--ad-scope): it knows neither users nor installed roles."""
    return not (scope == "domaincontroller" and entry["appliesTo"] == "MS" or entry["hive"] == "User" or entry.get("automated") is False
                or ("condition" in entry and not entry["condition"].endswith("NOT installed")))


def build(number, title, sections, fallback):
    """The catalog entries of one recommendation (one for each registry value; none when it says nothing to check)."""
    # "(Scored)" of the archived benchmarks is "(Automated)"; "(Not Scored)" is "(Manual)"
    automated = bool(re.search(r"\((?:Automated|Scored)\)\s*$", title))
    clean_title = re.sub(r"\s*\((?:Automated|Manual|Scored|Not Scored)\)\s*$", "", title).strip()
    clean_title = re.sub(r"^\((?:L1|L2|BL|NG)\)\s*", "", clean_title)
    role_profiles = profiles(sections.get("Profile Applicability", []))
    audit = join(sections.get("Audit", []))
    remediation = join(sections.get("Remediation", []))
    setting_name, setting_value, include = title_setting(clean_title)
    condition, default_variant = cis.role_condition(clean_title)
    common = dict(cisId=number, sourceId=number, title=clean_title)

    entries = []
    if PREFERENCES:
        entries = preference_entries(number, common, audit, remediation)
        locations = []
    locations = registry_locations(audit)
    reg_type, phrase = value_phrase(audit)
    absent_or = ABSENT_OR.search(re.sub(r"\s+", " ", audit))
    rule = asr_rule(audit)
    if rule:
        guid, modes = rule
        entries.append(dict(common, group="Registry", hive="Machine", key=ASR_KEY, name=guid, operator="eq" if len(modes) == 1 else "oneOf",
                            expected=modes[0] if len(modes) == 1 else modes))
        locations = []
    gp = gp_sentence(audit) if phrase is None and not LEGACY else None
    gp_parsed = None
    if gp and gp[0] == "absent" and not re.search(r"(?i)\bdisabled'?$", clean_title):
        # the list must be empty only when the recommendation is Disabled ("... with a domain defined" names its entries)
        gp = ("manual", "")
    if gp and gp[0] == "absent":
        # a list policy that must be empty (or a value that must not exist): its first entry is the value named 1
        place = list_key(audit) if not locations or locations[0][2].startswith("<") else locations[0][:2]
        if place and not locations:
            entries.append(dict(common, group="Registry", hive=place[0], key=place[1], name="1", operator="notConfigured", expected=0, absentMeets=True))
        elif locations:
            hive, key, name = locations[0]
            entries.append(dict(common, group="Registry", hive=hive, key=key, name=name, operator="notConfigured", expected=0, absentMeets=True))
        locations = []
    elif gp and gp[0] == "manual":
        # the organization decides the value: one manual check of the first place (the others are examples), a list by its first entry
        place = list_key(audit)
        if place and (not locations or re.search(r"[<=]|\s", locations[0][1] + locations[0][2])):
            locations = [(place[0], place[1], "1")]
        locations = locations[:1]
    elif gp:
        gp_parsed = gp_value(*gp)
    if len(locations) == 1 and locations[0][2].startswith("<numeric") and phrase:
        # a list policy: each entry is a value named 1, 2, 3 ... in the order of the policy
        hive, key, _ = locations[0]
        for i, guid in enumerate(re.findall(r"\{[0-9A-Fa-f-]+\}", phrase)):
            entries.append(dict(common, group="Registry", hive=hive, key=key, name=str(i + 1), operator="eq", expected=guid))
        locations = []
    if rule:
        pass  # read above
    elif gp and entries and not locations:
        pass  # a list policy that must be empty, read above
    elif PREFERENCES:
        pass  # read above
    elif locations:
        per_name = pairs(phrase) if phrase and len(locations) > 1 else {}
        for hive, key, name in locations:
            parsed = None
            if per_name.get(name.lower()) is not None:
                v = per_name[name.lower()]
                parsed = ("eq", int(v), False) if re.fullmatch(r"-?\d+", v) else ("eq", v, False)
            elif absent_or:
                parsed = ("eq", int(absent_or.group(1)), True)
            elif phrase:
                parsed = text_value(reg_type, phrase) or parse_value(phrase)
            elif gp_parsed is not None:
                parsed = gp_parsed
            if parsed and parsed[0] == "eq" and isinstance(parsed[1], int) and setting_value:
                parsed = widen(parsed, setting_value)
            known = fallback.get((hive, key, name.lower()))
            if parsed is None and LEGACY:
                parsed = legacy_value(number, (hive, key, name.lower()), setting_value, remediation, known, clean_title, name)
            if parsed is None and setting_value and not LEGACY and not gp:
                from_title = policy_value(setting_value)
                if from_title and known and known["operator"] == from_title[0] and known["expected"] == from_title[1]:
                    parsed = (from_title[0], from_title[1], False)
                elif from_title and not re.fullmatch(r"(?i)enabled|disabled", setting_value.strip()):
                    parsed = (from_title[0], from_title[1], False)
                    warn(f"{number}: value taken from the title '{setting_value}': {from_title[0]} {from_title[1]}")
            if parsed is None and known and not LEGACY and not gp:
                parsed = (known["operator"], known["expected"], False)
                warn(f"{number}: value '{phrase}' taken over from the earlier CIS catalog: {known['operator']} {known['expected']}")
            entry = dict(common, group="Registry", hive=hive, key=key, name=name)
            if parsed is None:
                warn(f"{number}: no value in '{(phrase or setting_value or audit)[:160]}' -> manual")
                entry.update(operator="matches", expected=".*", automated=False)
            else:
                entry.update(operator=parsed[0], expected=parsed[1])
                if parsed[2]:
                    entry["absentMeets"] = True
            if key.startswith(r"system\currentcontrolset\services") and name.lower() == "start" and "not installed" in clean_title.lower():
                entry["absentMeets"] = True
            entries.append(entry)
    elif "User Rights Assignment" in remediation and setting_name:
        right = USER_RIGHTS.get(setting_name.lower())
        sids = accounts(re.sub(r"\s*\(.*?\)", "", setting_value)) if setting_value else None
        if right and sids is not None:
            entries.append(dict(common, group="UserRight", hive="Machine", key="rights", name=right,
                                operator="accountsInclude" if include else "accountsExactly", expected=sids))
        else:
            warn(f"{number}: user right '{setting_name}' = '{setting_value}' not understood -> manual")
            entries.append(dict(common, group="UserRight", hive="Machine", key="rights", name=right or setting_name, operator="accountsExactly",
                                expected=[], automated=False))
    elif "Advanced Audit Policy" in remediation and setting_name:
        sub = re.sub(r"^Audit ", "", setting_name).strip()
        guid = AUDIT_GUIDS.get(sub.lower())
        value = (setting_value or "").lower()
        flags = (1 if "success" in value else 0) | (2 if "failure" in value else 0)
        if not guid:
            warn(f"{number}: audit subcategory '{sub}' unknown")
        entries.append(dict(common, group="AuditPolicy", hive="Machine", key="audit", name=sub,
                            subcategoryGuid=guid + AUDIT_GUID_SUFFIX if guid else None, operator="auditFlags", expected=flags))
    elif LEGACY and "Audit Policy\\" in remediation and "Advanced Audit" not in remediation and setting_name \
            and re.sub(r"^audit ", "", setting_name.lower()) in LEGACY_AUDIT:
        name = LEGACY_AUDIT[re.sub(r"^audit ", "", setting_name.lower())]
        value = (setting_value or "").lower()
        flags = (1 if "success" in value else 0) | (2 if "failure" in value else 0)
        entry = dict(common, group="AuditPolicy", collector="secedit", hive="Machine", key="eventaudit", name=name)
        if setting_value is None:
            warn(f"{number}: audit category '{setting_name}' has no value -> manual")
            entry.update(operator="auditFlags", expected=0, automated=False)
        else:
            # "No Auditing" is a value of its own; otherwise the named events must be audited
            entry.update(operator="eq" if flags == 0 else "auditFlags", expected=flags)
        entries.append(entry)
    elif LEGACY and "Security Settings\\Event Log\\" in remediation and setting_name and event_log_entry(setting_name, setting_value):
        log, name, parsed = event_log_entry(setting_name, setting_value)
        entry = dict(common, group="Registry", hive="Machine", key=EVENT_LOG_KEY + "\\" + log, name=name)
        if parsed is None:
            warn(f"{number}: event log setting '{setting_name}' = '{setting_value}' -> manual")
            entry.update(operator="matches", expected=".*", automated=False)
        else:
            entry.update(operator=parsed[0], expected=parsed[1])
        entries.append(entry)
    elif setting_name and (setting_name.lower() in ACCOUNT_POLICIES or setting_name.lower() in SYSTEM_ACCESS_OPTIONS):
        lower = setting_name.lower()
        group = "AccountPolicy" if lower in ACCOUNT_POLICIES else "SecurityOption"
        name = ACCOUNT_POLICIES.get(lower) or SYSTEM_ACCESS_OPTIONS[lower]
        if name in ("NewAdministratorName", "NewGuestName"):
            parsed = ("ne", "Administrator" if name == "NewAdministratorName" else "Guest")
        else:
            parsed = policy_value(setting_value or "")
            if parsed and LEGACY and parsed[0] == "le" and name in ("MaximumPasswordAge", "LockoutBadCount"):
                parsed = (f"range:1-{parsed[1]}", 0)  # 0 means "never expires" / "never locks": the current benchmarks add "but not 0"
            if parsed is None and LEGACY and re.fullmatch(r"\d+", (setting_value or "").strip()):
                parsed = legacy_policy_number(name, int(setting_value.strip()))
                warn(f"{number}: '{setting_name}' = '{setting_value}' read as {parsed[0]} {parsed[1]} (the direction of the current CIS benchmarks)")
        entry = dict(common, group=group, hive="Machine", key="systemaccess", name=name)
        if parsed is None:
            warn(f"{number}: value '{setting_value}' of '{setting_name}' not understood -> manual")
            entry.update(operator="matches", expected=".*", automated=False)
        else:
            entry.update(operator=parsed[0], expected=parsed[1])
        entries.append(entry)
    elif LEGACY and setting_name and (by_policy(setting_name, setting_value) or policy_places(setting_name)):
        found = by_policy(setting_name, setting_value)
        for state, hive, key, name, operator, expected, absent, source in found:
            warn(f"{number}: no place in the Audit section; '{setting_name}' = '{setting_value}' found in {source}: {key}:{name} {operator} {expected}")
            entry = dict(common, group="Registry", hive=hive, key=key, name=name, operator=operator, expected=expected)
            if absent:
                entry["absentMeets"] = True
            entries.append(entry)
        if not found:
            # one place in the current catalogs, but another state: the value is read like that of a named place
            hive, key, name = policy_places(setting_name)[0]
            warn(f"{number}: no place in the Audit section; the current catalogs keep '{setting_name}' at {key}:{name}")
            parsed = legacy_value(number, (hive, key, name.lower()), setting_value, remediation, fallback.get((hive, key, name.lower())), clean_title, name)
            entry = dict(common, group="Registry", hive=hive, key=key, name=name)
            if parsed is None:
                entry.update(operator="matches", expected=".*", automated=False)
            else:
                entry.update(operator=parsed[0], expected=parsed[1])
                if parsed[2]:
                    entry["absentMeets"] = True
            entries.append(entry)
    else:
        warn(f"{number}: nothing to check automatically ({clean_title[:110]}) -> manual")
        entries.append(dict(common, group="Registry", hive="Machine", key="manual", name=number, operator="matches", expected=".*", automated=False))

    out = []
    for entry in entries:
        # the preferences benchmark labels many recommendations "(Manual)" although the remediation names the exact lockPref: those are checked
        if not automated and not (PREFERENCES and entry.get("automated") is not False):
            entry["automated"] = False
        entry["area"] = area_for(entry)
        entry["severity"] = severity_for(entry)
        if condition:
            entry["condition"] = condition
        # role variants ("[CA Role Service installed]") are decided by the local scanner from the installed roles (field condition)
        entry["applicable"] = True
        scope = scope_of(clean_title, [r for r in role_profiles if r != "both"])
        by_role = {r: p for r, p in role_profiles.items() if r != "both"}
        if by_role and len(set(by_role.values())) > 1 and scope == "Both":
            # the profile differs per role: one entry per role
            for role, profile in sorted(by_role.items()):
                out.append(dict(entry, profile=profile, appliesTo=role))
        else:
            profile = next(iter(by_role.values()), None) or role_profiles.get("both", "L1")
            out.append(dict(entry, profile=profile, appliesTo=scope))
    return [variant for entry in out for variant in role_variants(entry, sections)]


# ---------------------------------------------------------------- the preferences of Firefox (about:config)

# set by --preferences: the benchmark checks about:config preferences, set by lockPref() in mozilla.cfg (CIS Mozilla Firefox 102 ESR)
PREFERENCES = False

PREF_CALL = re.compile(r'\b(lockPref|defaultPref|pref)\(\s*"([^"]+)"\s*,\s*(true|false|-?\d+|"[^"]*")\s*\)?')


def pref_value(text):
    """The value of a pref call as it goes into the catalog: a boolean as the text "true" / "false", an integer as a number, a text as it is."""
    if text in ("true", "false"):
        return text
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text.strip('"')


def preference_entries(number, common, audit, remediation):
    """One setting per preference that the remediation sets with lockPref() or pref() ("Add the following lines to mozilla.cfg: lockPref(...)"). A note
    "A configuration of 2 also conforms" allows that value as well, "a value less than N also conforms" makes it at most N. Without a pref call the
    recommendation is manual (a file or its permissions)."""
    entries = []
    seen = set()
    for function, name, raw in PREF_CALL.findall(remediation):
        name = re.sub(r"\s+", "", name)
        if name in seen:
            continue
        seen.add(name)
        value = pref_value(raw)
        entry = dict(common, group="Preference", collector="firefox-prefs", hive="Machine", key="about:config", name=name, operator="eq", expected=value)
        also = re.search(r"(?i)configuration of (\d+) also conforms|setting to (\d+) also conforms", audit + " " + remediation)
        if also and isinstance(value, int):
            entry.update(operator="oneOf", expected=[str(value), also.group(1) or also.group(2)])
        if isinstance(value, int) and re.search(r"(?i)value less than \d+ also conforms", audit + " " + remediation):
            entry.update(operator="le", expected=value)
        entries.append(entry)
    if not entries:
        warn(f"{number}: no about:config preference to check -> manual")
        entries.append(dict(common, group="Preference", collector="firefox-prefs", hive="Machine", key="about:config", name=number, operator="matches",
                            expected=".*", automated=False))
    return entries


def area_for(entry):
    group = entry["group"]
    if group == "AccountPolicy":
        return "Account policy"
    if group == "SecurityOption":
        return "Security options"
    if group == "UserRight":
        return "User rights"
    if group == "AuditPolicy":
        return "Audit policy" if entry["key"] == "eventaudit" else "Advanced audit policy"
    if entry["hive"] == "User":
        return "User configuration"
    if entry["key"].startswith(EVENT_LOG_KEY + "\\"):
        return "Event logs"
    return cis.area_of_key(entry["key"])


def severity_for(entry):
    group, name = entry["group"], entry["name"].lower()
    if group == "UserRight":
        return "High" if name in cis.base.HIGH_RIGHTS else "Medium"
    if group in ("AccountPolicy", "SecurityOption"):
        return "High" if name in {"cleartextpassword", "lsaanonymousnamelookup", "passwordcomplexity", "minimumpasswordlength"} else "Medium"
    if group == "AuditPolicy":
        return "Medium"
    return cis.severity_for(entry["area"])


def earlier_values():
    """(hive, key, name) -> setting of the earlier CIS catalogs, for values the PDF writes in prose."""
    known = {}
    for path in (ROOT / "src" / "ADSecurityScanner.Core" / "Resources").glob("gpo-baseline-cis*.json"):
        for s in json.loads(path.read_text(encoding="utf-8"))["settings"]:
            if s["group"] == "Registry":
                known.setdefault((s["hive"], s["key"].lower(), s["name"].lower()), s)
    return known


# ---------------------------------------------------------------- the benchmarks of applications

TOC = re.compile(r"^(\d+(?:\.\d+)*) (.+?)\s*(?:\.\s?){3,}\s*\d+\s*$")

# words of a title that make a deviation of a browser setting weigh more or less (the benchmarks of applications rate every setting the same);
# the exceptions are looked at first: words of BROWSER_HIGH in a title that is about something smaller
BROWSER_LOW_FIRST = re.compile(r"(?i)recommendations|history")
BROWSER_MEDIUM_FIRST = re.compile(r"(?i)encrypted media|update notifications|hardware platform")
BROWSER_HIGH = re.compile(r"(?i)safe ?browsing|update|extension|add-?on|plug-?in|flash|native messaging|certificate|ocsp|hsts|ssl|tls|cipher|insecure|"
                          r"mixed.content|password|remote access|remote users|remote debugging|site isolation|authentication|ntlm|sandbox|"
                          r"injection|lookalike|download|command-line flags|developer tools|dns interception|smartscreen|https warning|"
                          r"process isolation|code integrity")
BROWSER_LOW = re.compile(r"(?i)telemetry|feedback|studies|pocket|import|cache size|history|suggest|new tab|recommendations|variations|"
                         r"notification|cast|time service|background apps|translate|spell|metrics|form|cookie|tracking|fingerprint|cryptomining|"
                         r"forget button|private browsing|incognito|ephemeral|location")

# errors of a benchmark, corrected in the catalog: (catalog id, number) -> fields of the setting
CORRECTIONS = {
    # the audit names the key of "Tracking Protection" (1.1.22.2); the policy "Proxy Settings\Do not allow proxy settings to be changed" of
    # firefox.admx writes Proxy:Locked
    ("cis-firefox-esr", "1.1.19.2"): {"key": "software\\policies\\mozilla\\firefox\\proxy"},
    # the audit leaves "Google" out of the path; chrome.admx writes below Policies\Google\Chrome
    ("cis-chrome", "1.26"): {"key": "software\\policies\\google\\chrome\\overridesecurityrestrictionsoninsecureorigin"},
    # preference names are case-sensitive in Firefox: the benchmark capitalizes the first letter of two of them, so the lockPref of the
    # remediation would set a preference that Firefox does not use
    ("cis-firefox102", "3.1"): {"name": "network.dns.disablePrefetch"},
    ("cis-firefox102", "6.13"): {"name": "privacy.sanitize.sanitizeOnShutdown"},
    # the value contradicts the title and the rationale ("Disable Firefox Shield Studies"; opting in shares data): true enables the studies.
    # The intent is not certain enough to change the value, so the recommendation is checked by hand
    ("cis-firefox102", "6.3"): {"automated": False},
    # browser.contentblocking.category is a text ("standard", "strict", "custom"), not a boolean: the value true of the benchmark is no valid value
    ("cis-firefox102", "6.10"): {"automated": False},
    # the audit names a value below Policies\Microsoft\Edge, but these are list policies: msedge.admx writes their entries as the values 1, 2, ...
    # of a key of the policy's name, so the value of the audit never exists and the check would always pass. The list is empty when its first
    # entry does not exist (as for the list policies of Chrome)
    ("cis-edge", "1.4.1"): {"key": "software\\policies\\microsoft\\edge\\filesystemreadaskforurls", "name": "1", "absentMeets": True},
    ("cis-edge", "1.78"): {"key": "software\\policies\\microsoft\\edge\\hstspolicybypasslist", "name": "1", "absentMeets": True},
    ("cis-edge", "1.85"): {"key": "software\\policies\\microsoft\\edge\\overridesecurityrestrictionsoninsecureorigin", "name": "1", "absentMeets": True},
    # the same, the audit names the value "Default" of the key of the list
    ("cis-edge", "1.131"): {"name": "1", "absentMeets": True},
    # the audit wants the number 2 or 3, but Microsoft documents this policy as a list "threat level=action" (Policy CSP Defender,
    # ThreatSeverityDefaultAction): checked by hand until a computer with Intune shows what is stored
    ("cis-defender-intune", "2.48"): {"automated": False},
    # quotation marks of the titles
    ("cis-defender-intune", "2.28"): {"title": "Ensure 'Cloud Block Level' is set to 'Enabled: High blocking level' or higher"},
    ("cis-defender-intune", "2.29"): {"title": "Ensure 'Cloud Extended Timeout' is set to '1 or higher, but not 0'"},
    # the title leaves out the quotation mark before "Enabled"
    ("cis-defender", "1.7.2"): {"title": "Ensure 'Select cloud protection level' is set to 'Enabled: Moderate blocking level' or higher"},
}


def outline(text):
    """{number: title} of the headings of the table of contents (not the recommendations), in both layouts of the dot leaders."""
    headings = {}
    for line in text.split("\n"):
        m = TOC.match(line.strip())
        if m and "Ensure " not in m.group(2) and not re.match(r"\((?:L\d|NG|BL)\)", m.group(2)):
            headings.setdefault(m.group(1), m.group(2).strip().rstrip(".").strip())
    return headings


def application_area(number, headings, level, fixed):
    """(area, section) of a recommendation: the heading of level `level` (or `fixed`) and the headings between it and the recommendation. A
    recommendation that stands directly below a higher heading (Defender 1.16 below chapter 1, with --area-level 2) gets that heading as its area."""
    parts = number.split(".")
    area = fixed or next((headings[p] for p in (".".join(parts[:i]) for i in range(level, 0, -1)) if p in headings), "Other")
    section = [headings[".".join(parts[:i])] for i in range(level + 1, len(parts)) if ".".join(parts[:i]) in headings]
    return area, " > ".join(section)


def browser_severity(title):
    if BROWSER_LOW_FIRST.search(title):
        return "Low"
    if BROWSER_MEDIUM_FIRST.search(title):
        return "Medium"
    if BROWSER_HIGH.search(title):
        return "High"
    if BROWSER_LOW.search(title):
        return "Low"
    return "Medium"


# Microsoft Defender Antivirus: the words for browsers say nothing here ("scan", "real-time protection"). High: what switches the protection itself on
# (real-time protection, behavior monitoring, cloud protection, network protection, updates, remediation) and the three attack surface reduction
# rules that Microsoft calls standard protection rules (vulnerable drivers, LSASS, WMI persistence); low: reports and the times of the scans
DEFENDER_LOW = re.compile(r"(?i)watson|dynamic signature dropped|file hash|day of the week|time for a daily|time of day|scan type|after X days|"
                          r"schedule (?:quick )?scan|scan parameter")
DEFENDER_HIGH = re.compile(r"(?i)turn off real-time protection|monitor file and program activity|downloaded files|behavior monitoring|script scanning|"
                           r"join microsoft maps|block at first sight|cloud protection level|dangerous websites|check for security intelligence updates|"
                           r"routine remediation|potentially unwanted|EDR in block mode|surface reduction rules' is set|"
                           r"allow realtime monitoring|allow on access protection|allow cloud protection|cloud block level|enable network protection|"
                           r"signature update interval|pua protection|"
                           r"56a863a9-875e-4185-98a7-b882c64b5ce5|9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2|e6db77e5-3df2-4cf1-b95a-636979351e5b")


def defender_severity(title):
    return "Low" if DEFENDER_LOW.search(title) else "High" if DEFENDER_HIGH.search(title) else "Medium"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", help="the CIS benchmark PDF, or a text file written by --text-out")
    parser.add_argument("output")
    parser.add_argument("--catalog-id", required=True)
    parser.add_argument("--id-prefix", required=True)
    parser.add_argument("--benchmark", help="name of the benchmark; default: from the file name")
    parser.add_argument("--windows-versions", default="")
    parser.add_argument("--roles", default="", help="workstation, member-server, domain-controller (comma separated); default: every role")
    parser.add_argument("--membership", choices=["joined", "standalone"], help="the benchmark is written for computers joined to a domain or for stand-alone ones")
    parser.add_argument("--text-out", help="write the text of the PDF to this file")
    parser.add_argument("--application", help="the benchmark of an application: its id (for example google-chrome); the catalog gets scope application")
    parser.add_argument("--minimum-version", help="with --application: the oldest version of the application the catalog is written for")
    parser.add_argument("--area-level", type=int, default=1, help="with --application: the level of the headings that are the areas")
    parser.add_argument("--area", help="with --application: one area for every setting; the headings below --area-level are the section")
    parser.add_argument("--archived", action="store_true", help="CIS has archived the benchmark (field archived of the catalog; the report says so)")
    parser.add_argument("--management", choices=["mdm"], help="with --application: the catalog is for computers managed by MDM, for example Intune")
    parser.add_argument("--ad-scope", action="store_true", help="for the ad-security-scanner: applicable is false for what it cannot compare with the Group Policy")
    parser.add_argument("--maximum-version", help="with --application: the newest version of the application the catalog is written for")
    parser.add_argument("--preferences", action="store_true",
                        help="the benchmark checks about:config preferences of Firefox (lockPref in mozilla.cfg): group Preference, collector firefox-prefs")
    parser.add_argument("--encoding-source", action="append", default=[],
                        help="with --legacy: a further current benchmark (PDF or text) whose registry values tell the encoding of a state")
    parser.add_argument("--legacy", action="store_true",
                        help="an archived benchmark (Windows 7 v3.2.0, Windows XP v3.1.0): titles '(L1) ... (Scored)' and 'Set ... to ...', values from the "
                             "title and the remediation, the registry encoding from the current CIS catalogs")
    args = parser.parse_args()
    global LEGACY, ENCODINGS, PREFERENCES
    LEGACY = args.legacy
    PREFERENCES = args.preferences
    if LEGACY:
        ENCODINGS = load_encodings(args.encoding_source)

    text = read_text(args.source, args.text_out)
    global WRAP_HINTS
    body = clean_lines(text)
    WRAP_HINTS = sum(1 for line in body if line.endswith(" ")) >= len(body) / 2
    name = args.benchmark
    if not name:
        stem = Path(args.source).stem
        m = re.match(r"CIS_(.*?)_(?:Benchmark_)?v(\d+(?:\.\d+)*)", stem)
        name = f"CIS {m.group(1).replace('_', ' ')} Benchmark v{m.group(2)}" if m else stem.replace("_", " ")
        name = name.replace(" Benchmark Benchmark", " Benchmark")
    fallback = earlier_values()

    entries, numbers = [], set()
    for number, title, sections in recommendations(clean_lines(text)):
        if number in numbers:
            warn(f"{number}: appears twice, the second one is left out")
            continue
        numbers.add(number)
        entries += build(number, title, sections, fallback)

    if args.application:
        headings = outline(text)
        for e in entries:
            e["area"], section = application_area(e["cisId"], headings, args.area_level, args.area)
            if section:
                e["section"] = section
            if not args.ad_scope:  # the ad-security-scanner rates by area, like its other catalogs
                e["severity"] = defender_severity(e["title"] + " " + e["name"]) if args.application == "microsoft-defender-antivirus" else browser_severity(e["title"])
            fix = CORRECTIONS.get((args.catalog_id, e["cisId"]))
            if fix:
                e.update(fix)
                warn(f"{e['cisId']}: corrected {fix}")

    seen = {}
    for e in entries:
        stem = args.id_prefix + e["cisId"]
        n = seen.get(stem, 0)
        seen[stem] = n + 1
        e["id"] = stem if n == 0 else f"{stem}-{e['appliesTo']}" if e["appliesTo"] != "Both" and f"{stem}-{e['appliesTo']}" not in seen else f"{stem}-{n + 1}"
        seen.setdefault(e["id"], 1)
        e["benchmark"] = name
        e["source"] = SOURCE
        if e.get("subcategoryGuid") is None:
            e.pop("subcategoryGuid", None)
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1][:5]

    scope = "application" if args.application else "workstation" if args.roles == "workstation" else "domaincontroller"
    if args.ad_scope:
        for e in entries:
            e["applicable"] = applies_in_group_policy(e, scope)

    order = ["id", "sourceId", "cisId", "profile", "appliesTo", "group", "collector", "area", "section", "title", "applicable", "automated", "severity", "operator", "expected",
             "absentMeets", "hive", "key", "name", "subcategoryGuid", "condition", "benchmark", "source"]
    settings = [{k: e[k] for k in order if k in e} for e in entries]
    catalog = {"catalogId": args.catalog_id, "version": 1, "source": SOURCE, "benchmark": name,
               "scope": scope}
    if args.application:
        catalog["application"] = args.application
        if args.minimum_version:
            catalog["minimumVersion"] = args.minimum_version
        if args.maximum_version:
            catalog["maximumVersion"] = args.maximum_version
        if args.management:
            catalog["management"] = args.management
    if args.archived:
        catalog["archived"] = True
    if args.windows_versions:
        catalog["windowsVersions"] = [v.strip() for v in args.windows_versions.split(",") if v.strip()]
    if args.roles:
        catalog["roles"] = [r.strip() for r in args.roles.split(",") if r.strip()]
    if args.membership:
        catalog["membership"] = args.membership
    catalog["package"] = Path(args.source).name
    catalog["settings"] = settings
    Path(args.output).write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    groups, manual = {}, sum(1 for e in settings if e.get("automated") is False)
    for e in settings:
        groups[e["group"]] = groups.get(e["group"], 0) + 1
    profiles_count = {}
    for e in settings:
        profiles_count[e["profile"]] = profiles_count.get(e["profile"], 0) + 1
    print(f"wrote {args.output}: {len(numbers)} recommendations, {len(settings)} settings {groups}; profiles {profiles_count}; manual {manual}")


if __name__ == "__main__":
    main()
