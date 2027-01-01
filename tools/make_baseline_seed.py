#!/usr/bin/env python3
"""Builds the simulation seeds of the baseline scanner (data/baseline/*.json) from the built-in baseline catalogs.

Usage: tools/make_baseline_seed.py

The seeds describe a computer for `security-baseline-scanner --simulate --data-seed <seed>`. They are demo data and test data, not measurements:
for every setting of the catalog that applies to the computer, a fixed rule decides whether the simulated computer meets it (most), deviates
(every 7th setting) or has no value (every 11th). A second fixed rule decides where a value comes from (the `policy` section of the seed): the
strongest Group Policy object, a weaker one, the local Group Policy, nothing (a value that no policy claims), a policy value that the computer does not follow (it was changed
on the computer), or a weaker Group Policy object that the strongest one overrides. Both rules are deterministic, so the files are the same on every run.

The seed `seed-windows10-bsi.json` is a Windows 10 22H2 client against the BSI recommendations SiSyPHuS Win10. `seed-windows7.json`,
`seed-windows81.json` and `seed-windowsxp.json` are Windows 7 SP1, Windows 8.1 and Windows XP SP3 clients against the archived CIS benchmarks
(v3.2.0, v2.4.0, v3.1.0).

Two clients have Microsoft Office installed and meet the CIS Office catalog by the same rules: Windows 11 25H2 runs Microsoft 365 Apps for
enterprise (Click-to-Run), Windows 10 22H2 runs Office Professional Plus 2016 (MSI, 32-bit). The scanner finds Office by the registry values of
`OFFICE_CLICK_TO_RUN` and `OFFICE_2016_MSI`. The Windows 11 25H2 client also runs Microsoft Edge, Google Chrome and Mozilla Firefox ESR and
meets their CIS catalogs (`cis-edge`, `cis-chrome`, `cis-firefox-esr`) by the same rules; the scanner finds them by `EDGE`, `CHROME` and
`FIREFOX_ESR`. One Edge policy that the computer does not set is set as a user policy of the simulated profile (`edge_user_policy`): the
scanner names it in the note of the result.

Windows 11 25H2 and the member server of Windows Server 2022 run Microsoft Defender Antivirus and meet its CIS catalog (`cis-defender`) by the same
rules (`DEFENDER`); the domain controller of Windows Server 2022 has it in passive mode (`DEFENDER_PASSIVE`), so the scanner does not check it.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "src" / "ADSecurityScanner.Core" / "Resources"
# the catalogs of the local scanner
LOCAL_RES = ROOT / "src" / "ADSecurityScanner.Baseline.Core" / "Resources"
OUT = ROOT / "data" / "baseline"

# the user setting of the simulated profile
USER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

# catalog entries without a subcategory GUID (see AuditSubcategories in Baseline.Core)
KNOWN_GUIDS = {"Mpssvc Rule-Level Policy Change": "0cce9232-69ae-11d9-bed3-505054503030", "Ipsec Driver": "0cce9213-69ae-11d9-bed3-505054503030"}


# what the scanner reads to find Office (OfficeDetector in Baseline.Core)
OFFICE_CLICK_TO_RUN = {
    "software\\microsoft\\office\\clicktorun\\configuration|VersionToReport": "16.0.18925.20158",
    "software\\microsoft\\office\\clicktorun\\configuration|ProductReleaseIds": "O365ProPlusRetail",
    "software\\microsoft\\office\\clicktorun\\configuration|Platform": "x64",
    "software\\microsoft\\office\\clicktorun\\configuration|CDNBaseUrl": "http://officecdn.microsoft.com/pr/55336b82-a18d-4dd6-b5f6-9e5095c314a6",
}
OFFICE_2016_MSI = {
    "software\\wow6432node\\microsoft\\office\\16.0\\common\\installroot|Path": "C:\\Program Files (x86)\\Microsoft Office\\root\\Office16\\",
    "software\\wow6432node\\microsoft\\office\\16.0\\common\\productversion|LastProduct": "16.0.5452.1000",
}

# what the scanner reads to find Edge, Chrome and Firefox (EdgeApplication, ChromeApplication and FirefoxApplication in Baseline.Core)
EDGE = {"software\\wow6432node\\microsoft\\edgeupdate\\clients\\{56eb18f8-b008-4cbd-b6d2-8c97fe7e9062}|pv": "131.0.2903.112"}
CHROME = {"software\\wow6432node\\google\\update\\clients\\{8a69d345-d564-463c-aff1-a69d9e530f96}|pv": "131.0.6778.86"}
FIREFOX_ESR = {"software\\mozilla\\mozilla firefox|CurrentVersion": "128.5.1esr (x64 en-US)"}

# what the scanner reads to find Microsoft Defender Antivirus next to the service WinDefend (DefenderApplication in Baseline.Core)
DEFENDER = {"software\\microsoft\\windows defender|InstallLocation": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\",
            "software\\microsoft\\windows defender|PassiveMode": 0,
            "software\\microsoft\\windows defender\\signature updates|EngineVersion": "1.1.24090.11"}
DEFENDER_PASSIVE = dict(DEFENDER, **{"software\\microsoft\\windows defender|PassiveMode": 1,
                                     "software\\policies\\microsoft\\windows advanced threat protection|ForceDefenderPassiveMode": 1})


def with_defender(seed, os, role, gpos, system):
    """Adds Microsoft Defender Antivirus: its service, the values the scanner reads, and the values and sources of its CIS catalog. The Microsoft
    baseline of the system (`system`) names many of these policies as well: what it leaves out or sets stays as it is."""
    seed["services"].append("WinDefend")
    seed["registry"].update(DEFENDER)
    extra = build(os, load("baseline-cis-defender.json", LOCAL_RES), role, gpos)
    named = {f'{s["key"]}|{s["name"]}'.lower() for s in load(system, LOCAL_RES)}
    for part in (extra, *extra["policy"]["layers"]):
        part["registry"] = {name: value for name, value in part.get("registry", {}).items() if name.lower() not in named}
    merge(seed, extra)
    return seed


def with_browsers(seed, os, role, gpos):
    """Adds Microsoft Edge, Google Chrome and Mozilla Firefox ESR: the values the scanner finds them by, and the values and sources of their CIS
    catalogs."""
    for detection, catalog in ((EDGE, "baseline-cis-edge.json"), (CHROME, "baseline-cis-chrome.json"), (FIREFOX_ESR, "baseline-cis-firefox-esr.json")):
        seed["registry"].update(detection)
        merge(seed, build(os, load(catalog, LOCAL_RES), role, gpos))
    edge_user_policy(seed)
    return seed


def edge_user_policy(seed):
    """Sets the first Edge policy of level 1 (a number) that the computer does not set as a user policy of the simulated profile, with the value
    of the benchmark: Edge applies it to that user, the rating follows the missing computer policy."""
    for s in load("baseline-cis-edge.json", LOCAL_RES):
        name = f'{s["key"]}|{s["name"]}'
        if s["key"] == "software\\policies\\microsoft\\edge" and s["profile"] == "L1" and s["operator"] == "eq" and isinstance(s["expected"], int) \
                and name not in seed["registry"]:
            seed.setdefault("userRegistry", {}).setdefault(USER_SID, {})[name] = s["expected"]
            return


def with_office(seed, os, role, gpos, detection):
    """Adds Microsoft Office: the values the scanner finds it by, and the values and sources of the CIS Office catalog."""
    seed["registry"].update(detection)
    merge(seed, build(os, load("baseline-cis-office.json", LOCAL_RES), role, gpos))
    return seed


def load(name, folder=RES):
    return json.load(open(folder / name, encoding="utf-8"))["settings"]


def good_value(s):
    """A value that meets the setting, or None when the operator cannot be satisfied generically."""
    op, exp = s["operator"], s["expected"]
    if op in ("eq", "ge", "le"):
        return exp
    if op.startswith("range:"):
        return int(op.split(":")[1].split("-")[0])
    if op == "oneOf":
        return int(exp[0])
    if op == "ne":
        return exp + 1 if isinstance(exp, int) else exp + "x"
    if op == "matches":
        return "x" if exp == ".+" else None
    if op in ("containsAll", "sameSet"):
        return list(exp)
    return None


def bad_value(s):
    """A value that does not meet the setting, or None."""
    op, exp = s["operator"], s["expected"]
    if op == "eq":
        return exp + 1 if isinstance(exp, int) else str(exp) + "x"
    if op == "ge":
        return exp - 1
    if op == "le":
        return exp + 1
    if op.startswith("range:"):
        return int(op.split(":")[1].split("-")[1]) + 1
    if op == "oneOf":
        return max(int(e) for e in exp) + 1
    if op == "ne":
        return exp
    if op in ("containsAll", "sameSet"):
        return list(exp)[:-1] if exp else ["x"]
    return None


def applies(s, role):
    at = s.get("appliesTo", "Both")
    return not ((at == "DC" and role != "dc") or (at == "MS" and role == "dc")) and s.get("profile", "L1") in ("L1", "L2", "BL", "NG", "", "ND, NE", "ND", "NE", "HD")


def new_layer(kind, name, id=None, link=None):
    layer = {"kind": kind, "name": name, "registry": {}, "systemAccess": {}, "privilegeRights": {}, "audit": {}}
    if id:
        layer["id"] = id
    if link:
        layer["link"] = link
    return layer


def put(target, group, s, value, is_user=False):
    """Writes one value into a seed structure (the computer itself, or a layer of the policy)."""
    if group == "UserRight":
        target["privilegeRights"][s["name"]] = value
    elif group == "AuditPolicy" and s.get("collector") == "secedit":
        # the legacy audit policy of Windows XP ([Event Audit] of secedit)
        target.setdefault("eventAudit", {})[s["name"]] = value
    elif group == "AuditPolicy":
        target["audit"][s.get("subcategoryGuid") or KNOWN_GUIDS[s["name"]]] = value
    elif group in ("AccountPolicy", "SecurityOption"):
        target["systemAccess"][s["name"]] = str(value)
    else:
        target["registry"][f'{s["key"]}|{s["name"]}'] = value


def build(os, settings, role, gpos, mdm=None):
    """`gpos` are three (name, id, link) tuples: the strongest Group Policy object, a weaker one and the local Group Policy has no id."""
    seed = {"os": os, "elevated": True, "registry": {}, "userRegistry": {USER_SID: {}}, "systemAccess": {}, "privilegeRights": {}, "audit": {}, "services": []}
    local = new_layer("local", "Local Group Policy")
    # a computer without a domain has no Group Policy objects: every value comes from the local Group Policy
    first, second = (new_layer("gpo", *gpos[0]), new_layer("gpo", *gpos[1])) if os.get("domainJoined", True) else (local, local)
    user_layer = new_layer("gpo", gpos[0][0] + " (user)", gpos[0][1], gpos[0][2])
    local_security = {"systemAccess": {}, "privilegeRights": {}, "registry": {}}
    for i, s in enumerate(settings):
        # the variant for the other domain membership does not apply, like an unmet role condition
        joined = os.get("domainJoined", True)
        if (s.get("condition") and s["condition"] != ("Domain-joined" if joined else "Not domain-joined")) or not applies(s, role):
            continue
        mode = "bad" if i % 7 == 3 else "absent" if i % 11 == 5 else "good"
        if mode == "absent":
            continue
        group = s["group"]
        if group == "UserRight":
            wanted = list(s["expected"])
            # "to include": further accounts are allowed, a missing one deviates
            short = wanted[:-1] if s["operator"] == "accountsInclude" else wanted + ["S-1-5-32-546"]
            value, other = (wanted, short) if mode == "good" else (short, wanted)
        elif group == "AuditPolicy":
            value, other = (s["expected"], 0) if mode == "good" else (0, s["expected"])
        else:
            value, other = (good_value(s), bad_value(s)) if mode == "good" else (bad_value(s), good_value(s))
            if value is None:
                continue
        is_user = group == "Registry" and s["hive"] == "User"

        # where the value comes from: by the position of the setting, so that the seed is the same on every run
        slot = i % 20
        place = "first" if slot < 10 or slot == 19 else "second" if slot < 13 else "local" if slot < 15 else "none" if slot < 17 else \
            "stack" if slot == 17 else "override"
        if place == "stack" and (mode != "good" or other is None):
            place = "first"
        if place == "override" and (mode != "good" or other is None):
            place = "first"

        # the computer itself
        if is_user:
            seed["userRegistry"][USER_SID][f'{s["key"]}|{s["name"]}'] = value
        else:
            put(seed, group, s, value)

        # the sources
        if is_user:
            if place in ("first", "second", "stack"):
                put(user_layer, group, s, value)
        elif place in ("first", "stack"):
            put(first, group, s, value)
            if place == "stack":
                put(second, group, s, other)
        elif place == "override":
            put(first, group, s, other)   # the policy says `other`, the computer has `value`: changed on the computer
        elif place == "second":
            put(second, group, s, value)
        elif place == "local":
            put(local, group, s, value)
        elif group in ("AccountPolicy", "SecurityOption"):
            local_security["systemAccess"][s["name"]] = str(value)
        elif group == "UserRight":
            local_security["privilegeRights"][s["name"]] = value
    if not seed["userRegistry"][USER_SID]:
        del seed["userRegistry"]
        user_layer = None

    def trim(layer):
        return {k: v for k, v in layer.items() if v != {}}

    layers = [trim(first), trim(second), trim(local)] if first is not local else [trim(local)]
    policy = {"layers": layers, "localSecurityPolicy": {k: v for k, v in local_security.items() if v}}
    if user_layer is not None:
        policy["userLayers"] = {USER_SID: [trim(user_layer)]}
    if mdm:
        policy["mdm"] = mdm
    seed["policy"] = policy
    return seed


def write(name, seed):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(seed, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(name, {k: len(v) for k, v in seed.items() if isinstance(v, dict)}, "layers:", [len(l.get("registry", {})) + len(l.get("systemAccess", {})) + len(l.get("privilegeRights", {})) + len(l.get("audit", {})) for l in seed["policy"]["layers"]])


def main():
    cis2022, cisw11, ms = load("baseline-cis-server2022.json", LOCAL_RES), load("baseline-cis-win11.json", LOCAL_RES), load("gpo-baseline.json")
    server_gpos = [("CIS Member Server Hardening", "{8E3A5B21-4C7D-4F0A-9B1E-2D6F7A8C9E01}", "OU=Servers,DC=corp,DC=example,DC=com"),
                   ("Corporate Security Baseline", "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}", "DC=corp,DC=example,DC=com")]
    # the member server meets the CIS catalog and the Microsoft baseline of the member servers in the same way; a value both name keeps the one of CIS
    ms_os = {"build": 20348, "ubr": 2527, "edition": "ServerStandard", "productType": "ServerNT", "hostname": "SIM-MS01", "domain": "corp.example.com", "domainJoined": True}
    member = build(ms_os, cis2022, "ms", server_gpos)
    merge(member, build(ms_os, load("baseline-microsoft-server2022-ms.json", LOCAL_RES), "ms", server_gpos))
    write("seed-server2022-member.json", with_defender(member, ms_os, "ms", server_gpos, "baseline-microsoft-server2022-ms.json"))
    # the domain controller meets the CIS catalog and the Microsoft baseline of the domain controllers in the same way
    dc_gpos = [("Default Domain Controllers Policy", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "OU=Domain Controllers,DC=corp,DC=example,DC=com"),
               ("Default Domain Policy", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "DC=corp,DC=example,DC=com")]
    dc = build({"build": 20348, "ubr": 2527, "edition": "ServerStandard", "productType": "LanmanNT", "hostname": "SIM-DC01", "domain": "corp.example.com", "domainJoined": True},
               cis2022, "dc", dc_gpos)
    extra = build({}, ms, "dc", dc_gpos)
    for key in ("registry", "systemAccess", "privilegeRights", "audit"):
        for name, value in extra[key].items():
            dc[key].setdefault(name, value)
    # the sources of the Microsoft baseline settings are merged in the same way
    for index, layer in enumerate(dc["policy"]["layers"]):
        for key in ("registry", "systemAccess", "privilegeRights", "audit"):
            for name, value in extra["policy"]["layers"][index].get(key, {}).items():
                layer.setdefault(key, {}).setdefault(name, value)
    for key in ("systemAccess", "privilegeRights"):
        for name, value in extra["policy"].get("localSecurityPolicy", {}).get(key, {}).items():
            dc["policy"].setdefault("localSecurityPolicy", {}).setdefault(key, {}).setdefault(name, value)
    dc["services"].append("WinDefend")
    dc["registry"].update(DEFENDER_PASSIVE)
    write("seed-server2022-dc.json", dc)
    # a Windows 11 25H2 client that is managed by Group Policy and by Intune: values under Policies that no Group Policy sets come from MDM.
    # It meets the CIS catalog and the Microsoft Security Baseline of 25H2 in the same way; a value both name keeps the one of the CIS catalog.
    ws_os = {"build": 26200, "ubr": 7171, "edition": "Enterprise", "productType": "WinNT", "hostname": "SIM-WS01", "domain": "corp.example.com", "domainJoined": True}
    ws_gpos = [("CIS Workstation Hardening", "{4F7C2A90-3B1E-4A6D-8C55-9E0D1F2A3B04}", "OU=Workstations,DC=corp,DC=example,DC=com"),
               ("Corporate Security Baseline", "{1B9D4E62-7A3C-4D58-8F20-C5E6A1B7D302}", "DC=corp,DC=example,DC=com")]
    ws = build(ws_os, cisw11, "ws", ws_gpos, mdm={"enrolled": True, "provider": "MS DM Server"})
    merge(ws, build(ws_os, load("baseline-microsoft-win11-25h2.json", LOCAL_RES), "ws", ws_gpos))
    ws = with_browsers(with_office(ws, ws_os, "ws", ws_gpos, OFFICE_CLICK_TO_RUN), ws_os, "ws", ws_gpos)
    write("seed-windows11.json", with_defender(ws, ws_os, "ws", ws_gpos, "baseline-microsoft-win11-25h2.json"))
    # Windows Server 2025 (build 26100, the build of the documentation spreadsheet of v2602): a domain controller and a member server, each
    # against the Microsoft Security Baseline of its role
    s25 = {"build": 26100, "ubr": 32230, "edition": "ServerDatacenter", "domain": "corp.example.com", "domainJoined": True}
    # and against the CIS benchmark (one catalog for both roles)
    cis2025 = load("baseline-cis-server2025.json", LOCAL_RES)
    for name, role, product, host, gpos in (("seed-server2025-dc.json", "dc", "LanmanNT", "SIM-DC25", dc_gpos),
                                            ("seed-server2025-member.json", "ms", "ServerNT", "SIM-MS25", server_gpos)):
        os25 = dict(s25, productType=product, hostname=host)
        seed = build(os25, load(f"baseline-microsoft-server2025-{role}.json", LOCAL_RES), role, gpos)
        merge(seed, build(os25, cis2025, role, gpos))
        write(name, seed)
    # Windows 11 26H2 (build 26300): a client managed by Group Policy against the Microsoft Security Baseline of 26H2
    write("seed-windows11-26h2.json", build(dict(ws_os, build=26300, ubr=9974, hostname="SIM-WS26"), load("baseline-microsoft-win11-26h2.json", LOCAL_RES),
                                            "ws", ws_gpos))
    # Windows Server 2019 (build 17763): a domain controller and a member server, each against the Microsoft Security Baseline of its role
    s19 = {"build": 17763, "ubr": 8146, "edition": "ServerStandard", "domain": "corp.example.com", "domainJoined": True}
    write("seed-server2019-dc.json", build(dict(s19, productType="LanmanNT", hostname="SIM-DC19"),
                                           load("baseline-microsoft-server2019-dc.json", LOCAL_RES), "dc", dc_gpos))
    write("seed-server2019-member.json", build(dict(s19, productType="ServerNT", hostname="SIM-MS19"),
                                               load("baseline-microsoft-server2019-ms.json", LOCAL_RES), "ms", server_gpos))
    # the package "Windows 10 and Windows Server v20H2" (build 19042): a Windows 10 client, a domain controller and a member server of Windows
    # Server, version 20H2, each against the Microsoft Security Baseline of its system and role
    write("seed-windows10-20h2.json", build(dict(ws_os, build=19042, ubr=2965, hostname="SIM-WS10"), load("baseline-microsoft-win10-20h2.json", LOCAL_RES),
                                            "ws", ws_gpos))
    # Windows 10 22H2 (build 19045): a client managed by Group Policy against the Microsoft Security Baseline of 22H2
    # and against the CIS Windows 10 Enterprise benchmark
    w10_os = dict(ws_os, build=19045, ubr=6456, hostname="SIM-WS1022")
    w10 = build(w10_os, load("baseline-microsoft-win10-22h2.json", LOCAL_RES), "ws", ws_gpos)
    merge(w10, build(w10_os, load("baseline-cis-win10.json", LOCAL_RES), "ws", ws_gpos))
    write("seed-windows10-22h2.json", with_office(w10, w10_os, "ws", ws_gpos, OFFICE_2016_MSI))
    # Windows 10 22H2 against the BSI recommendations SiSyPHuS Win10 (normal and high protection need): a client managed by Group Policy
    write("seed-windows10-bsi.json", build(dict(w10_os, hostname="SIM-WS10BSI"), load("baseline-bsi-win10.json", LOCAL_RES), "ws", ws_gpos))
    # Windows 7 SP1, Windows 8.1 and Windows XP SP3 against the archived CIS benchmarks; on a real computer the data come from the legacy collector (--from-export)
    write("seed-windows7.json", build({"build": 7601, "ubr": 24544, "edition": "Enterprise", "productType": "WinNT", "hostname": "SIM-WS7",
                                       "domain": "corp.example.com", "domainJoined": True}, load("baseline-cis-win7.json", LOCAL_RES), "ws", ws_gpos))
    write("seed-windows81.json", build({"build": 9600, "ubr": 20778, "edition": "Enterprise", "productType": "WinNT", "hostname": "SIM-WS81",
                                        "domain": "corp.example.com", "domainJoined": True}, load("baseline-cis-win81.json", LOCAL_RES), "ws", ws_gpos))
    write("seed-windowsxp.json", build({"build": 2600, "ubr": 5512, "edition": "Professional", "productType": "WinNT", "hostname": "SIM-WSXP",
                                        "domain": "corp.example.com", "domainJoined": True}, load("baseline-cis-winxp.json", LOCAL_RES), "ws", ws_gpos))
    # computers without a domain, each against the CIS Stand-alone benchmark of its system: every value comes from the local Group Policy
    standalone = {"domain": "", "domainJoined": False}
    write("seed-windows10-standalone.json", build(dict(w10_os, hostname="SIM-WS10SA", **standalone), load("baseline-cis-win10-standalone.json", LOCAL_RES),
                                                  "ws", ws_gpos))
    write("seed-server2019-standalone.json", build(dict(s19, productType="ServerNT", hostname="SIM-SA19", **standalone),
                                                   load("baseline-cis-server2019-standalone.json", LOCAL_RES), "ms", server_gpos))
    write("seed-server2022-standalone.json", build(dict(ms_os, hostname="SIM-SA22", **standalone), load("baseline-cis-server2022-standalone.json", LOCAL_RES),
                                                   "ms", server_gpos))
    s20h2 = {"build": 19042, "ubr": 2965, "edition": "ServerDatacenter", "domain": "corp.example.com", "domainJoined": True}
    write("seed-server20h2-dc.json", build(dict(s20h2, productType="LanmanNT", hostname="SIM-DC20H2"),
                                           load("baseline-microsoft-server20h2-dc.json", LOCAL_RES), "dc", dc_gpos))
    write("seed-server20h2-member.json", build(dict(s20h2, productType="ServerNT", hostname="SIM-MS20H2"),
                                               load("baseline-microsoft-server20h2-ms.json", LOCAL_RES), "ms", server_gpos))


def merge(seed, extra):
    """Adds the values and the sources of a second catalog to a seed; a value the seed already has stays."""
    for key in ("registry", "systemAccess", "privilegeRights", "audit"):
        for name, value in extra.get(key, {}).items():
            seed[key].setdefault(name, value)
    for sid, values in extra.get("userRegistry", {}).items():
        for name, value in values.items():
            seed.setdefault("userRegistry", {}).setdefault(sid, {}).setdefault(name, value)
    for index, layer in enumerate(seed["policy"]["layers"]):
        for key in ("registry", "systemAccess", "privilegeRights", "audit"):
            for name, value in extra["policy"]["layers"][index].get(key, {}).items():
                layer.setdefault(key, {}).setdefault(name, value)
    for sid, layers in extra["policy"].get("userLayers", {}).items():
        target = seed["policy"].setdefault("userLayers", {}).setdefault(sid, [{} for _ in layers])
        for index, layer in enumerate(layers):
            for key, values in layer.items():
                if isinstance(values, dict):
                    for name, value in values.items():
                        target[index].setdefault(key, {}).setdefault(name, value)
                else:
                    target[index].setdefault(key, values)
    for key in ("systemAccess", "privilegeRights", "registry"):
        for name, value in extra["policy"].get("localSecurityPolicy", {}).get(key, {}).items():
            seed["policy"].setdefault("localSecurityPolicy", {}).setdefault(key, {}).setdefault(name, value)


if __name__ == "__main__":
    main()
