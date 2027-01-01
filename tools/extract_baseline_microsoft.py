#!/usr/bin/env python3
"""Extracts the Group Policy related audit entries of the open-source audit definitions (third-party notices: see NOTICE.md) into the baseline catalog of the Security Scanner.

Usage: tools/extract_baseline_microsoft.py <folder of the audit definitions> [benchmark prefix] [output json]

Default benchmark: "Microsoft Windows Server 2022-Microsoft-FINAL" (Microsoft Security Baseline). The audit groups read are
RegistrySettings, SecurityOptions, AccountPolicies, UserRights and AuditPolicies. Every catalog entry keeps the id of the audit definition in
"sourceId" so that attribution can be generated from the catalog.
"""
import json
import re
import sys
from pathlib import Path

SOURCE = "Microsoft Security Baseline"

# area by registry path prefix (lower case); first match wins
AREAS = [
    (r"^software\\policies\\microsoft\\internet explorer", "Internet Explorer", False),
    (r"^software\\(policies\\)?microsoft\\windows\\currentversion\\internet settings", "Internet Explorer", False),
    (r"^software\\policies\\microsoft\\biometrics", "Biometrics", False),
    (r"^software\\policies\\microsoft\\windowsinkworkspace", "Windows Ink", False),
    (r"^software\\policies\\microsoft\\windows defender", "Microsoft Defender", True),
    (r"^software\\policies\\microsoft services\\admpwd", "LAPS", True),
    (r"^software\\policies\\microsoft\\windows nt\\terminal services", "Remote Desktop", True),
    (r"^software\\policies\\microsoft\\windows nt\\printers", "Printing", True),
    (r"^software\\policies\\microsoft\\windows nt\\dns client", "DNS client", True),
    (r"^software\\policies\\microsoft\\windows\\credentialsdelegation", "Credentials delegation", True),
    (r"^software\\policies\\microsoft\\windows\\credui", "Credentials", True),
    (r"^software\\policies\\microsoft\\windows\\powershell", "PowerShell", True),
    (r"^software\\policies\\microsoft\\windows\\eventlog", "Event logs", True),
    (r"^software\\policies\\microsoft\\windows\\windowsupdate", "Windows Update", True),
    (r"^software\\policies\\microsoft\\windows\\networkprovider", "Network provider (UNC paths)", True),
    (r"^software\\policies\\microsoft\\windows\\winrm", "Remote management (WinRM)", True),
    (r"^software\\policies\\microsoft\\windows\\deviceguard", "Device Guard / VBS", True),
    (r"^software\\policies\\microsoft\\windows\\system", "System policies", True),
    (r"^software\\policies\\microsoft\\windows\\lanman", "SMB / LanMan", True),
    (r"^software\\policies\\microsoft\\windows\\network connections", "Network connections", True),
    (r"^software\\policies\\microsoft\\windows\\windows search|^software\\policies\\microsoft\\windows\\cloudcontent", "Cloud and search", True),
    (r"^software\\policies\\microsoft\\windows", "Windows policies", True),
    (r"^software\\policies\\microsoft\\windowsfirewall", "Windows Firewall", True),
    (r"^software\\microsoft\\windows nt\\currentversion", "Windows logon", True),
    (r"^software\\microsoft\\windows\\currentversion\\policies\\system", "Security options", True),
    (r"^software\\microsoft\\windows\\currentversion", "Windows policies", True),
    (r"^system\\currentcontrolset\\control\\lsa|^system\\currentcontrolset\\services\\netlogon|^system\\currentcontrolset\\services\\lanman|^system\\currentcontrolset\\services\\ldap|^system\\currentcontrolset\\services\\ntds|^system\\currentcontrolset\\services\\mrxsmb|^system\\currentcontrolset\\control\\securityproviders", "Authentication and network protocols", True),
    (r"^system\\currentcontrolset\\services\\(netbt|tcpip|tcpip6)", "Network stack", True),
    (r"^system\\currentcontrolset", "System", True),
]

# high impact areas: credentials, NTLM, SMB, LDAP, delegation, remote access
HIGH_AREAS = {"Authentication and network protocols", "Credentials delegation", "Credentials", "Network provider (UNC paths)", "LAPS",
              "Device Guard / VBS", "Remote Desktop", "Remote management (WinRM)"}
HIGH_RIGHTS = {"sedebugprivilege", "setcbprivilege", "secreatetokenprivilege", "seimpersonateprivilege", "sebackupprivilege",
               "serestoreprivilege", "setakeownershipprivilege", "seloaddriverprivilege", "seassignprimarytokenprivilege",
               "senetworklogonright", "seremoteinteractivelogonright", "seenabledelegationprivilege", "seactasoperatingsystemprivilege"}

# The audit definition compares with "==". For these settings a stricter or looser value is as good, so the catalog states the direction.
ACCOUNT_OPERATORS = {"minimumpasswordlength": "ge", "passwordhistorysize": "ge", "resetlockoutcount": "ge", "lockoutduration": "ge",
                     "lockoutbadcount": "range:1-10", "maximumpasswordage": "le", "minimumpasswordage": "ge"}

SID_NAMES = {"Administrators": "S-1-5-32-544", "Guests": "S-1-5-32-546", "Local account": "S-1-5-113", "Local Service": "S-1-5-19",
             "Network Service": "S-1-5-20", "NT AUTHORITY\\Authenticated Users": "S-1-5-11", "Remote Desktop Users": "S-1-5-32-555",
             "Service": "S-1-5-6", "Users": "S-1-5-32-545", "NT VIRTUAL MACHINE\\Virtual Machines": "S-1-5-83-0"}


def blocks(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    return re.split(r"(?m)^\[AuditTest\] @\{", text)[1:]


def field(block, name):
    m = re.search(name + r' = "((?:[^"`]|`.)*)"', block)
    return m.group(1).replace('`"', '"') if m else None


def area_of(key):
    for pattern, area, relevant in AREAS:
        if re.search(pattern, key):
            return area, relevant
    return "Other", True


def number_or_text(raw):
    raw = raw.strip()
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    return raw.strip('"')


def registry_entries(path):
    entries = []
    for block in blocks(path):
        source_id = field(block, "Id")
        task = field(block, "Task")
        if not source_id or not task:
            continue
        entry = None
        m = re.search(r'-Path "Registry::(HKEY_\w+)\\([^"]*)"\s*`?\s*\n?\s*-Name "([^"]*)"', block)
        if m:
            hive, key, name = m.group(1), m.group(2), m.group(3)
            elements = re.search(r'\$elementsToCheck = @\(([^)]*)\)', block)
            comparison = re.search(r'if\s*\(\s*\(?\s*\$regValue\s+-(ne|eq)\s+([^)\n]+?)\s*\)', block)
            if elements:
                expected = [e.strip().strip('"') for e in elements.group(1).split(",")]
                entry = dict(operator="containsAll", expected=expected)
            elif comparison:
                # "$regValue -ne X" fails when the value differs: the setting must equal X; "-eq X" fails when equal
                entry = dict(operator="eq" if comparison.group(1) == "ne" else "ne", expected=number_or_text(comparison.group(2)))
            if entry:
                entry.update(hive="User" if hive == "HKEY_CURRENT_USER" else "Machine", key=key.lower(), name=name)
        else:
            fw = re.search(r'\$path1 = "Registry::HKEY_LOCAL_MACHINE\\([^"]*)"', block)
            key = re.search(r'\$key = "([^"]*)"', block)
            expected = re.search(r'\$expectedValue = (\d+)', block)
            if fw and key and expected:
                entry = dict(operator="eq", expected=int(expected.group(1)), hive="Machine", key=fw.group(1).lower(), name=key.group(1))
        if entry is None and "Get-SmbServerConfiguration" in block and "RequireSecuritySignature" in block:
            # the registry value is the fallback of the Get-SmbServerConfiguration test
            entry = dict(operator="eq", expected=1, hive="Machine", key=r"system\currentcontrolset\services\lanmanserver\parameters", name="RequireSecuritySignature")
        if entry is None:
            print(f"skipped {source_id}: {task}", file=sys.stderr)
            continue
        area, relevant = area_of(entry["key"])
        if entry["hive"] == "User":
            relevant = False
            area = "User configuration"
        if re.search(r"\((member server|workstation)\)", task, re.IGNORECASE):
            # variants for member servers and workstations share the key with the domain controller variant and would contradict it
            relevant = False
        entries.append(dict(sourceId=source_id, group="Registry", area=area, title=task, applicable=relevant,
                            severity="High" if area in HIGH_AREAS else "Medium" if area in {"Microsoft Defender", "PowerShell", "Event logs", "Security options"} else "Low",
                            **entry))
    return entries


def system_access_entries(path, group):
    entries = []
    for block in blocks(path):
        source_id, task = field(block, "Id"), field(block, "Task")
        name = re.search(r"\['System Access'\]\[\"(\w+)\"\]", block)
        if not source_id or not task or not name:
            continue
        name = name.group(1)
        expected = re.search(r"is set to '(-?\d+)'", task)
        if not expected:
            print(f"skipped {source_id}: {task}", file=sys.stderr)
            continue
        operator = ACCOUNT_OPERATORS.get(name.lower(), "eq")
        entries.append(dict(sourceId=source_id, group=group, area="Account policy" if group == "AccountPolicy" else "Security options",
                            title=task, hive="Machine", key="systemaccess", name=name, operator=operator,
                            expected=int(expected.group(1)), applicable=True,
                            severity="High" if name.lower() in {"clearTextpassword".lower(), "lsaanonymousnamelookup", "passwordcomplexity", "minimumpasswordlength"} else "Medium"))
    return entries


def user_right_entries(path):
    entries = []
    for block in blocks(path):
        source_id, task = field(block, "Id"), field(block, "Task")
        right = re.search(r'\["Privilege Rights"\]\["(\w+)"\]', block)
        if not source_id or not right:
            continue
        accounts_block = re.search(r"\$identityAccounts = @\((.*?)\)\s*\|", block, re.S)
        accounts = re.findall(r'"([^"]+)"', accounts_block.group(1)) if accounts_block else []
        accounts = [SID_NAMES.get(a, a) for a in accounts]
        entries.append(dict(sourceId=source_id, group="UserRight", area="User rights", title=task, hive="Machine", key="rights",
                            name=right.group(1), operator="accountsExactly", expected=accounts, applicable=True,
                            severity="High" if right.group(1).lower() in HIGH_RIGHTS else "Medium"))
    return entries


def audit_entries(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    guids = {}
    for name, guid in re.findall(r'"([^"]+)"\s*=\s*"\{([0-9A-Fa-f-]+)\}"', text):
        guids[name] = guid.lower()
    entries = []
    for block in blocks(path):
        source_id, task = field(block, "Id"), field(block, "Task")
        sub = re.search(r'-Subcategory "([^"]+)"', block)
        if not source_id or not task or not sub:
            continue
        success = "'Success'" in task
        failure = "'Failure'" in task
        entries.append(dict(sourceId=source_id, group="AuditPolicy", area="Advanced audit policy", title=task, hive="Machine",
                            key="audit", name=sub.group(1), subcategoryGuid=guids.get(sub.group(1)), operator="auditFlags",
                            expected=(1 if success else 0) | (2 if failure else 0), applicable=True, severity="Medium"))
    return entries


def main():
    groups_dir = Path(sys.argv[1])
    prefix = sys.argv[2] if len(sys.argv) > 2 else "Microsoft Windows Server 2022-Microsoft-FINAL"
    output = Path(sys.argv[3]) if len(sys.argv) > 3 else Path("src/ADSecurityScanner.Core/Resources/gpo-baseline.json")
    benchmark = "Microsoft Security Baseline, Windows Server 2022"
    entries = []
    entries += registry_entries(groups_dir / f"{prefix}#RegistrySettings.ps1")
    entries += system_access_entries(groups_dir / f"{prefix}#SecurityOptions.ps1", "SecurityOption")
    entries += system_access_entries(groups_dir / f"{prefix}#AccountPolicies.ps1", "AccountPolicy")
    entries += user_right_entries(groups_dir / f"{prefix}#UserRights.ps1")
    entries += audit_entries(groups_dir / f"{prefix}#AuditPolicies.ps1")

    seen = set()
    for e in entries:
        e["id"] = "GPB-" + e["sourceId"].replace("Registry-", "R").replace("UserRight-", "U").replace("AuditPolicy-", "A") \
            .replace("AccountPolicy-", "P").replace("SecurityOption-", "S")
        e["benchmark"] = benchmark
        e["source"] = SOURCE
        e["name"] = e["name"]
        assert e["id"] not in seen, e["id"]
        seen.add(e["id"])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"version": 1, "source": SOURCE, "benchmark": benchmark, "settings": entries}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    by_group = {}
    for e in entries:
        by_group[e["group"]] = by_group.get(e["group"], 0) + 1
    print(f"wrote {output}: {len(entries)} settings {by_group}; not relevant for DCs: {sum(not e['applicable'] for e in entries)}")


if __name__ == "__main__":
    main()
