#!/usr/bin/env python3
"""Extracts the CIS benchmark entries of the open-source audit definitions (third-party notices: see NOTICE.md) into a baseline catalog of the Security Scanner.

Usage: tools/extract_baseline_cis.py <folder of the audit definitions> [benchmark prefix] [output json] [--scope workstation]
                                     [--id-prefix CISW11-] [--benchmark "<name>"] [--source-key win11]

Default: "Microsoft Windows Server 2022-CIS-3.0.0" -> src/ADSecurityScanner.Core/Resources/gpo-baseline-cis2022.json (domain controllers)
Windows 11:  tools/extract_baseline_cis.py <groups> "Microsoft Windows 11-CIS-4.0.0" src/ADSecurityScanner.Core/Resources/gpo-baseline-cis-win11.json \\
                 --scope workstation --id-prefix CISW11- --benchmark "CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0"

Unlike tools/extract_baseline_microsoft.py (Microsoft baseline) this reads the "Expected:" message of each test, so it also understands
ranges, alternatives and minimum values, and it reads the DomainRole constraint to tell controller-only from member-server-only
recommendations. Every entry keeps the CIS recommendation number in "cisId" and the profile (L1/L2) in "profile".
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("extract_baseline_microsoft", HERE / "extract_baseline_microsoft.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

BENCHMARK = "CIS Microsoft Windows Server 2022 Benchmark v3.0.0"
SOURCE = "CIS Benchmark"
DC_ROLES = {"primary domain controller", "backup domain controller"}

# first match wins; the second value says whether the area is worth a "High" rating
CIS_AREAS = [
    (r"^software\\policies\\microsoft\\windowsfirewall", "Windows Firewall"),
    (r"^software\\policies\\microsoft services\\admpwd|^software\\microsoft\\windows\\currentversion\\policies\\system\\.*laps|^software\\policies\\microsoft\\windows\\laps", "LAPS"),
    (r"^system\\currentcontrolset\\control\\lsa|^system\\currentcontrolset\\services\\netlogon|^system\\currentcontrolset\\services\\lanmanserver|^system\\currentcontrolset\\services\\lanmanworkstation|^system\\currentcontrolset\\services\\ldap|^system\\currentcontrolset\\services\\ntds|^system\\currentcontrolset\\services\\mrxsmb|^system\\currentcontrolset\\control\\securityproviders|^system\\currentcontrolset\\services\\lanman", "Authentication and network protocols"),
    (r"^software\\microsoft\\windows\\currentversion\\policies\\system", "Security options"),
    (r"^software\\microsoft\\windows nt\\currentversion\\winlogon|^software\\microsoft\\windows nt\\currentversion", "Windows logon"),
    (r"^software\\policies\\microsoft\\windows defender\\windows defender exploit guard", "Attack surface reduction"),
    (r"^software\\policies\\microsoft\\windows defender|^software\\microsoft\\windows defender", "Microsoft Defender"),
    (r"^software\\policies\\microsoft\\windows nt\\terminal services", "Remote Desktop"),
    (r"^software\\policies\\microsoft\\windows\\winrm", "Remote management (WinRM)"),
    (r"^software\\policies\\microsoft\\windows\\eventlog", "Event logs"),
    (r"^software\\policies\\microsoft\\windows\\powershell", "PowerShell"),
    (r"^software\\policies\\microsoft\\windows\\credentialsdelegation", "Credentials delegation"),
    (r"^software\\policies\\microsoft\\windows\\credui|^software\\policies\\microsoft\\windows\\system", "Credentials and logon"),
    (r"^software\\policies\\microsoft\\windows\\windowsupdate|^software\\policies\\microsoft\\windows\\datacollection", "Windows Update and telemetry"),
    (r"^software\\policies\\microsoft\\windows\\deviceguard", "Device Guard / VBS"),
    (r"^software\\policies\\microsoft\\windows\\networkprovider|^software\\policies\\microsoft\\windows\\lanmanworkstation", "Network provider (UNC paths, SMB client)"),
    (r"^software\\policies\\microsoft\\windows nt\\printers|^software\\policies\\microsoft\\windows\\printers", "Printing"),
    (r"^software\\policies\\microsoft\\windows nt\\dns client|^system\\currentcontrolset\\services\\dnscache", "DNS client"),
    (r"^system\\currentcontrolset\\services\\(tcpip|tcpip6|netbt)", "Network stack (MSS legacy)"),
    (r"^software\\policies\\microsoft\\windows", "Windows components"),
    (r"^software\\policies\\microsoft", "Microsoft policies"),
    (r"^system\\currentcontrolset", "System"),
    (r"^software\\microsoft", "Windows settings"),
]

HIGH_AREAS = {"Authentication and network protocols", "Credentials delegation", "Credentials and logon", "LAPS", "Device Guard / VBS",
              "Remote Desktop", "Remote management (WinRM)", "Security options", "Network provider (UNC paths, SMB client)", "Windows Firewall"}
MEDIUM_AREAS = {"Microsoft Defender", "Attack surface reduction", "PowerShell", "Event logs", "Windows logon", "Printing"}


def field(block, name):
    """Value of '<name> = "..."' (the Windows 11 definitions align the equals signs with spaces)."""
    m = re.search(r"(?m)^\s*" + name + r'\s*=\s*"((?:[^"`]|`.)*)"', block)
    return m.group(1).replace('`"', '"') if m else None


def block_fields(block):
    task = field(block, "Task") or ""
    roles = set()
    constraint = re.search(r"Constraints = @\((.*?)\)\s*\n\s*Test", block, re.S)
    if constraint:
        roles = {r.strip().strip('"').lower() for r in re.findall(r'"([^"]+)"', constraint.group(1).split('"Values" =')[-1])}
    profile = re.match(r"\((L1|L2|BL|NG)\)", task)
    return task, roles, profile.group(1) if profile else ""


def role_condition(task):
    """Text of a '[... installed]' qualifier. A recommendation that only applies when a role is installed cannot be assessed from Group Policy."""
    m = re.search(r"\[([^\]]*installed[^\]]*)\]", task, re.I)
    if not m:
        return None, True
    text = m.group(1).strip()
    # "[WINS Role Feature and CA Role Service NOT installed]" is the default variant, "[CA Role Service installed]" the exception
    return text, bool(re.search(r"\bNOT installed\b", text, re.I))


SCOPE = "domaincontroller"


def role_applies(scope, roles, default_variant=True):
    """Whether a recommendation applies to the computers of the catalog (domain controllers or domain-joined workstations)."""
    if not default_variant:
        return False
    if SCOPE == "workstation":
        return not roles or "member workstation" in roles
    return scope != "MS"


def applies_to(task, roles):
    """DC / MS / Both: the DomainRole constraint wins over the qualifier in the title."""
    if roles:
        dc, ms = bool(roles & DC_ROLES), "member server" in roles or "member workstation" in roles
        return "Both" if dc and ms else "DC" if dc else "MS"
    if re.search(r"\(DC only\)", task, re.I):
        return "DC"
    if re.search(r"\(MS only\)", task, re.I):
        return "MS"
    return "Both"


def parse_expected(text):
    """Turns the 'Expected: ...' message of the audit definition into (operator, expected)."""
    t = text.strip()
    if re.fullmatch(r"-?\d+", t):
        return "eq", int(t)
    m = re.fullmatch(r"(\d+) or (\d+)", t)
    if m:
        return "oneOf", [int(m.group(1)), int(m.group(2))]
    m = re.fullmatch(r"x == (\d+)(?: or x == (\d+))+", t)
    if m:
        return "oneOf", [int(n) for n in re.findall(r"x == (\d+)", t)]
    m = re.fullmatch(r"Matching expression '(.*)'", t)
    if m:
        return "matches", m.group(1)

    # comparisons joined by "and": x >= 15 minutes and x <= 99999 minutes, x <= 10 and x > 3, x <= 900 and x != 0
    parts = re.findall(r"x\s*(==|!=|>=|<=|>|<)\s*(-?\d+)(?:\s+(?:minutes|days))?", t)
    if parts and re.fullmatch(r"(?:x\s*(?:==|!=|>=|<=|>|<)\s*-?\d+(?:\s+(?:minutes|days))?)(?:\s+and\s+x\s*(?:==|!=|>=|<=|>|<)\s*-?\d+(?:\s+(?:minutes|days))?)*", t):
        low, high, excluded = None, None, set()
        for op, number in parts:
            n = int(number)
            if op == "==":
                return "eq", n
            if op == ">=":
                low = n if low is None else max(low, n)
            elif op == ">":
                low = n + 1 if low is None else max(low, n + 1)
            elif op == "<=":
                high = n if high is None else min(high, n)
            elif op == "<":
                high = n - 1 if high is None else min(high, n - 1)
            else:
                excluded.add(n)
        if low is None and 0 in excluded:
            low = 1   # "!= 0" with an upper bound means "at least 1" for these counters
        if low is not None and high is not None:
            return f"range:{low}-{high}", 0
        if low is not None:
            return "ge", low
        if high is not None:
            return "le", high
    return "eq", t


def severity_for(area, name=""):
    return "High" if area in HIGH_AREAS else "Medium" if area in MEDIUM_AREAS else "Low"


def area_of_key(key):
    for pattern, area in CIS_AREAS:
        if re.search(pattern, key):
            return area
    return "Other"


def registry_entries(path):
    entries = []
    for block in base.blocks(path):
        source_id = field(block, "Id")
        task, roles, profile = block_fields(block)
        if not source_id or not task:
            continue
        entry = None
        expected_msg = re.search(r"Registry value is '[^']*'\. Expected: ([^\"\n]*)", block)
        direct = re.search(r'-Path "Registry::(HKEY_\w+)\\([^"]*)"\s*`?\s*\n?\s*-Name "([^"]*)"', block)
        asr = re.search(r'\$Path2 = "Registry::HKEY_LOCAL_MACHINE\\([^"]*)"\s*\n\s*\$Value2 = "([^"]*)"', block)
        firewall = re.search(r'\$path1 = "Registry::HKEY_LOCAL_MACHINE\\([^"]*)"', block)
        if asr:
            entry = dict(operator="eq", expected=1, hive="Machine", key=asr.group(1).lower(), name=asr.group(2))
        elif firewall and re.search(r'\$key = "([^"]*)"', block):
            expected = re.search(r'\$expectedValue = (\d+|"[^"]*")', block)
            if expected:
                raw = expected.group(1)
                entry = dict(operator="eq", expected=int(raw) if raw.isdigit() else raw.strip('"'), hive="Machine", key=firewall.group(1).lower(),
                             name=re.search(r'\$key = "([^"]*)"', block).group(1))
        elif direct:
            elements = re.search(r"\$elementsToCheck = @\(([^)]*)\)", block)
            reference = re.search(r"\$reference = @\((.*?)\n\s*\)", block, re.S)
            if elements:
                values = [e.strip().strip('"') for e in elements.group(1).split(",") if e.strip()]
                entry = dict(operator="containsAll", expected=values)
            elif reference:
                # REG_MULTI_SZ that must contain exactly these entries
                entry = dict(operator="sameSet", expected=re.findall(r'"([^"]+)"', reference.group(1)))
            elif expected_msg:
                operator, expected = parse_expected(expected_msg.group(1))
                entry = dict(operator=operator, expected=expected)
            if entry:
                entry.update(hive="User" if direct.group(1) == "HKEY_CURRENT_USER" else "Machine", key=direct.group(2).lower(), name=direct.group(3))
        if entry is None and direct and "Registry value found." in block and "Compliant. Registry value not found." in block:
            # the recommendation is "Not Configured": the value must not be set by any policy
            entry = dict(operator="notConfigured", expected=0, hive="Machine", key=direct.group(2).lower(), name=direct.group(3))
        if entry is None and direct and re.search(r"if \(\$regValue -eq (\d+)\) \{\s*return @\{\s*Message = \"Compliant\"", block):
            value = int(re.search(r"if \(\$regValue -eq (\d+)\) \{\s*return @\{\s*Message = \"Compliant\"", block).group(1))
            entry = dict(operator="eq", expected=value, hive="Machine", key=direct.group(2).lower(), name=direct.group(3))
        if entry is None and "Get-SmbServerConfiguration" in block:
            smb = re.search(r"Get-SmbServerConfiguration[^\n]*\)\.(\w+) -ne \$True", block)
            registry = re.search(r'-Name "(\w+)"', block)
            if smb and registry:
                entry = dict(operator="eq", expected=1, hive="Machine", key=r"system\currentcontrolset\services\lanmanserver\parameters", name=registry.group(1))
        if entry is None:
            print(f"skipped {source_id}: {task}", file=sys.stderr)
            continue
        # the audit text sometimes ends the number with a full stop ("Expected: 1."): it is a number all the same
        if isinstance(entry["expected"], str) and entry["operator"] == "eq" and re.fullmatch(r"-?\d+\.?", entry["expected"]):
            entry["expected"] = int(entry["expected"].rstrip("."))
        area = area_of_key(entry["key"])
        scope = applies_to(task, roles)
        condition, default_variant = role_condition(task)
        item = dict(sourceId=source_id, cisId=source_id, profile=profile, appliesTo=scope, group="Registry", area=area, title=task,
                    applicable=role_applies(scope, roles, default_variant) and entry["hive"] == "Machine", severity=severity_for(area), **entry)
        if condition:
            item["condition"] = condition
        entries.append(item)
    return entries


def system_access_entries(path, group):
    entries = []
    for block in base.blocks(path):
        source_id = field(block, "Id")
        task, roles, profile = block_fields(block)
        name = re.search(r"\['System Access'\]\[\"(\w+)\"\]", block)
        if not source_id or not task or not name:
            continue
        name = name.group(1)
        if name.lower() in {"newadministratorname", "newguestname"}:
            print(f"skipped {source_id}: {task} (free text, the account may be renamed to anything but the default name)", file=sys.stderr)
            continue
        expected_msg = re.search(r"Expected: ([^\"\n]*)", block)
        if not expected_msg:
            print(f"skipped {source_id}: {task}", file=sys.stderr)
            continue
        operator, expected = parse_expected(expected_msg.group(1))
        scope = applies_to(task, roles)
        area = "Account policy" if group == "AccountPolicy" else "Security options"
        entries.append(dict(sourceId=source_id, cisId=source_id, profile=profile, appliesTo=scope, group=group, area=area, title=task,
                            hive="Machine", key="systemaccess", name=name, operator=operator, expected=expected,
                            applicable=role_applies(scope, roles),
                            severity="High" if name.lower() in {"cleartextpassword", "lsaanonymousnamelookup", "passwordcomplexity", "minimumpasswordlength"} else "Medium"))
    return entries


def user_right_entries(path):
    entries = []
    for block in base.blocks(path):
        source_id = field(block, "Id")
        task, roles, profile = block_fields(block)
        right = re.search(r'\["Privilege Rights"\]\["(\w+)"\]', block)
        if not source_id or not right:
            continue
        accounts_block = re.search(r"\$identityAccounts = @\((.*?)\)\s*\|", block, re.S)
        accounts = re.findall(r'"([^"]+)"', accounts_block.group(1)) if accounts_block else []
        accounts = [base.SID_NAMES.get(a, a) for a in accounts]
        scope = applies_to(task, roles)
        condition, default_variant = role_condition(task)
        item = dict(sourceId=source_id, cisId=source_id, profile=profile, appliesTo=scope, group="UserRight", area="User rights",
                    title=task, hive="Machine", key="rights", name=right.group(1), operator="accountsExactly", expected=accounts,
                    applicable=role_applies(scope, roles, default_variant),
                    severity="High" if right.group(1).lower() in base.HIGH_RIGHTS else "Medium")
        if condition:
            item["condition"] = condition
        entries.append(item)
    return entries


def audit_entries(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    guids = {name: guid.lower() for name, guid in re.findall(r'"([^"]+)"\s*=\s*"\{([0-9A-Fa-f-]+)\}"', text)}
    entries = []
    for block in base.blocks(path):
        source_id = field(block, "Id")
        task, roles, profile = block_fields(block)
        sub = re.search(r'-Subcategory "([^"]+)"', block)
        if not source_id or not sub:
            continue
        success = "'Success'" in task or "Success and Failure" in task
        failure = "'Failure'" in task or "Success and Failure" in task
        scope = applies_to(task, roles)
        entries.append(dict(sourceId=source_id, cisId=source_id, profile=profile, appliesTo=scope, group="AuditPolicy", area="Advanced audit policy",
                            title=task, hive="Machine", key="audit", name=sub.group(1), subcategoryGuid=guids.get(sub.group(1)),
                            operator="auditFlags", expected=(1 if success else 0) | (2 if failure else 0), applicable=role_applies(scope, roles), severity="Medium"))
    return entries


def main():
    global BENCHMARK, SCOPE
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("groups_dir")
    parser.add_argument("prefix", nargs="?", default="Microsoft Windows Server 2022-CIS-3.0.0")
    parser.add_argument("output", nargs="?")
    parser.add_argument("--scope", choices=["domaincontroller", "workstation"], default="domaincontroller")
    parser.add_argument("--id-prefix", default="CIS-")
    parser.add_argument("--benchmark", default=BENCHMARK)
    args = parser.parse_args()
    groups_dir = Path(args.groups_dir)
    prefix = args.prefix
    BENCHMARK, SCOPE = args.benchmark, args.scope
    output = Path(args.output) if args.output else HERE.parent / "src" / "ADSecurityScanner.Core" / "Resources" / "gpo-baseline-cis2022.json"
    entries = []
    entries += registry_entries(groups_dir / f"{prefix}#RegistrySettings.ps1")
    entries += system_access_entries(groups_dir / f"{prefix}#SecurityOptions.ps1", "SecurityOption")
    entries += system_access_entries(groups_dir / f"{prefix}#AccountPolicies.ps1", "AccountPolicy")
    entries += user_right_entries(groups_dir / f"{prefix}#UserRights.ps1")
    entries += audit_entries(groups_dir / f"{prefix}#AuditPolicies.ps1")

    seen = {}
    for e in entries:
        stem = args.id_prefix + e["sourceId"].replace(" ", "")
        n = seen.get(stem, 0)
        seen[stem] = n + 1
        # the same recommendation number can exist once for each role (domain controller / member server)
        e["id"] = stem if n == 0 else f"{stem}-{e['appliesTo']}" if e["appliesTo"] != "Both" else f"{stem}-{n + 1}"
        e["benchmark"] = BENCHMARK
        e["source"] = SOURCE
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1][:5]

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"version": 1, "source": SOURCE, "benchmark": BENCHMARK, "scope": args.scope, "settings": entries}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    by_group = {}
    for e in entries:
        by_group[e["group"]] = by_group.get(e["group"], 0) + 1
    print(f"wrote {output}: {len(entries)} settings {by_group}; applicable: {sum(e['applicable'] for e in entries)}")


if __name__ == "__main__":
    main()
