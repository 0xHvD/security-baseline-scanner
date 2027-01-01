#!/usr/bin/env python3
"""Builds the Microsoft Office catalog of the security-baseline-scanner from the PDF of the CIS Microsoft Office Enterprise Benchmark.

Usage: tools/extract_baseline_office_pdf.py <benchmark pdf or text> <output json> [--catalog-id cis-office] [--id-prefix CISOFF-]
                                            [--text-out <file>]

Example:
  tools/extract_baseline_office_pdf.py cis-benchmarks/CIS_Microsoft_Office_Enterprise_Benchmark_v2.0.1.pdf \\
      src/ADSecurityScanner.Baseline.Core/Resources/baseline-cis-office.json

One catalog serves Office 2016, 2019, 2021, LTSC and Microsoft 365 Apps: they share the registry version 16.0, and the benchmark is written for
the Group Policy templates of that version. The PDF is licensed by CIS and stays outside the repository (cis-benchmarks/ is git-ignored); the
catalog takes over the recommendation number, the title, the profile and the value to check, not the texts of the benchmark.

What is read, per recommendation:
  * the number, the title and "(Automated)" / "(Manual)", and the profile (Level 1 or Level 2), as tools/extract_baseline_cis_pdf.py does;
  * the area: the product of the outline ("Microsoft Excel 2016" -> "Microsoft Excel", "Microsoft Office 2016 (Machine)" -> "Microsoft Office
    (computer)"), and the section below it ("Excel Options > Security > Trust Center"), both from the table of contents;
  * the registry location and value of the "Audit:" section. Most settings are user settings (HKEY_USERS\\[USER SID]\\...), the rest are settings
    of the computer. The value name may contain spaces ("default file format").
  * The Internet Explorer feature controls of section 1.1.4.1 have one value per Office program; the catalog checks the four main ones (Excel,
    Outlook, PowerPoint, Word), one entry each.
A recommendation that cannot be read becomes a manual check ("automated": false) and is reported on stderr.
Standard library only, except pypdf for reading a PDF.
"""
import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("extract_baseline_cis_pdf", HERE / "extract_baseline_cis_pdf.py")
cispdf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cispdf)

SOURCE = "CIS Benchmark"

# the Office programs whose Internet Explorer feature controls are checked (section 1.1.4.1: one value per program)
FEATURE_CONTROL_PROGRAMS = ("excel.exe", "outlook.exe", "powerpnt.exe", "winword.exe")

# the programs whose subkey of ...\\common\\toolbars is checked (2.3.12.1.2: one subkey per program)
TOOLBAR_PROGRAMS = ("excel", "powerpoint", "word")

LOCATION = re.compile(
    r"(HKEY_USERS\\\[USER SID\]|HKU\\\[USER SID\]|HKEY_LOCAL_MACHINE|HKLM)\\(.+?)(?:[:\\]\s*\"Office Application\.exe\"|:(.+?))"
    r"(?=\s+(?:Note:|Example:|Each |HKEY_|HKLM\\)|\s*$)", re.S)

# words of a title that make a deviation weigh more (macros, active content, external content, file blocks, trust decisions)
HIGH = re.compile(r"(?i)macro|vba|activex|add-in|dynamic data exchange|\bdde\b|trust|external content|protected view|file block|"
                  r"block .*files|ole|flash|jscript|signature|encryption|level 1|level 2|object model|attachment|untrusted|internet")
LOW = re.compile(r"(?i)underline|hyperlink|picture|automatic links|autorepublish|default file format|plain format|"
                 r"check default client|customer experience|feedback|send personal information")


def warn(text):
    print(text, file=sys.stderr)


# ---------------------------------------------------------------- outline

TOC = re.compile(r"^(\d+(?:\.\d+)*) (.+?)\s*\.{3,}\s*\d+\s*$")


def outline(text):
    """{number: title} of the headings of the table of contents (not the recommendations)."""
    headings = {}
    for line in text.split("\n"):
        m = TOC.match(line.strip())
        if m and not m.group(2).startswith("Ensure ") and "(Automated)" not in m.group(2) and "(Manual)" not in m.group(2):
            headings.setdefault(m.group(1), m.group(2).strip())
    return headings


def product_name(title):
    """'Microsoft Excel 2016' -> 'Microsoft Excel'; 'Microsoft Office 2016 (Machine)' -> 'Microsoft Office (computer)'."""
    name = re.sub(r"\s+20\d\d\b", "", title).strip()
    return name.replace("(Machine)", "(computer)")


def area_and_section(number, headings):
    """The product of the outline (level 2) and the headings between it and the recommendation, joined by ' > '."""
    parts = number.split(".")
    product = headings.get(".".join(parts[:2]), "Microsoft Office")
    section = [headings[".".join(parts[:i])] for i in range(3, len(parts)) if ".".join(parts[:i]) in headings]
    section = [s.rstrip(".").rstrip() for s in section]
    return product_name(product), " > ".join(section)


# ---------------------------------------------------------------- values

def location(audit):
    """(hive, key, name) of the Audit section; name is None for the feature controls ('"Office Application.exe"')."""
    m = LOCATION.search(audit)
    if not m:
        return None
    hive = "User" if m.group(1).startswith(("HKEY_USERS", "HKU")) else "Machine"
    key = re.sub(r"\s*\\\s*", r"\\", m.group(2).strip()).lower()
    name = m.group(3).strip().rstrip(".") if m.group(3) else None
    return hive, key, name


VALUE = re.compile(r"(?:has the (?:recommended )?value of|with a value(?: of)?)\s+(.+?)(?:[.:]\s+(?=HKEY_|HKLM\\|HKU\\)|\s+(?=HKEY_|HKLM\\|HKU\\))", re.S)


def value(audit, title):
    """(operator, expected) of the Audit section, or None."""
    if re.search(r"should be absent or no registry value defined|will have no registry value \(the key will not exist\)", audit):
        return "notConfigured", 0
    m = VALUE.search(audit)
    words = m.group(1).strip().rstrip(".:").strip() if m else None
    if words is None:
        # 'registry location: HKEY_...': the value is in the title ("Enabled: 4")
        t = re.search(r"'Enabled: (\d+)'", title)
        return ("eq", int(t.group(1))) if t else None
    if re.fullmatch(r"-?\d+", words):
        return "eq", int(words)
    m = re.fullmatch(r"(\d+) or (\d+)", words)
    if m:
        return "oneOf", sorted({int(m.group(1)), int(m.group(2))})
    if re.fullmatch(r"\d+ whitespace characters", words):
        # the template writes blanks; "a null or whitespace check can also determine compliance"
        return "matches", r"^\s*$"
    if words == ";":
        return "eq", ";"
    if re.search(r"[A-Za-z]", words):
        return "eq", words
    return None


def severity(title):
    if LOW.search(title):
        return "Low"
    if HIGH.search(title):
        return "High"
    return "Medium"


# ---------------------------------------------------------------- one recommendation

def build(number, title, sections, headings):
    automated = "(Automated)" in title
    clean_title = re.sub(r"\s*\((?:Automated|Manual)\)\s*$", "", title).strip()
    audit = cispdf.join(sections.get("Audit", []))
    role_profiles = cispdf.profiles(sections.get("Profile Applicability", []))
    profile = role_profiles.get("both") or next(iter(role_profiles.values()), "L1")
    area, section = area_and_section(number, headings)
    common = dict(cisId=number, sourceId=number, profile=profile, appliesTo="Both", group="Registry", area=area, section=section,
                  title=clean_title, applicable=True, severity=severity(clean_title))

    entries = []
    where = location(audit)
    parsed = value(audit, clean_title)
    if number == "1.3.2":
        # Restrict legacy JScript execution: one subkey per program under ...\FeatureControl\FEATURE_RESTRICT_LEGACY_JSCRIPT_PER_SECURITY_ZONE
        key = r"software\policies\microsoft\internet explorer\main\featurecontrol\feature_restrict_legacy_jscript_per_security_zone"
        for program in FEATURE_CONTROL_PROGRAMS:
            entries.append(dict(common, id_suffix=program.split(".")[0], hive="Machine", key=key, name=program, operator="eq", expected=69632))
    elif where is None and (m := re.search(r"with a value of (.+?)\.\s+(HKEY_LOCAL_MACHINE|HKLM)\\(.+)\\(\w+)\s*$", audit)):
        # 'with a value of Block all Flash activation. HKEY_LOCAL_MACHINE\...\COM Compatibility\Comment': the value name is the last part of the path
        entries.append(dict(common, hive="Machine", key=re.sub(r"\s*\\\s*", r"\\", m.group(3)).lower(), name=m.group(4), operator="eq",
                            expected=m.group(1).strip()))
    elif where and "[office application name]" in where[1] and parsed:
        # one subkey per program: ...\\toolbars\\<program>
        hive, key, name = where
        for program in TOOLBAR_PROGRAMS:
            entries.append(dict(common, id_suffix=program, hive=hive, key=key.replace("[office application name]", program), name=name,
                                operator=parsed[0], expected=parsed[1]))
    elif where and where[2] is None:
        hive, key, _ = where
        for program in FEATURE_CONTROL_PROGRAMS:
            entries.append(dict(common, id_suffix=program.split(".")[0], hive=hive, key=key, name=program, operator="eq", expected=1))
    elif where and parsed:
        hive, key, name = where
        entries.append(dict(common, hive=hive, key=key, name=name, operator=parsed[0], expected=parsed[1]))
    else:
        warn(f"{number}: no registry value in '{audit[:200]}' -> manual")
        hive, key, name = where or ("User", "manual", number)
        entries.append(dict(common, hive=hive, key=key, name=name, operator="matches", expected=".*", automated=False))

    for entry in entries:
        if not automated:
            entry["automated"] = False
        if entry["hive"] == "Machine" and entry["key"].startswith("software\\policies\\") is False and "featurecontrol" not in entry["key"]:
            warn(f"{number}: computer setting outside the policy keys: {entry['key']}")
    return entries


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", help="the CIS benchmark PDF, or a text file written by --text-out")
    parser.add_argument("output")
    parser.add_argument("--catalog-id", default="cis-office")
    parser.add_argument("--id-prefix", default="CISOFF-")
    parser.add_argument("--benchmark", help="name of the benchmark; default: from the file name")
    parser.add_argument("--text-out", help="write the text of the PDF to this file")
    args = parser.parse_args()

    text = cispdf.read_text(args.source, args.text_out)
    name = args.benchmark
    if not name:
        m = re.match(r"CIS_(.*?)_(?:Benchmark_)?v(\d[\d.]*)", Path(args.source).stem)
        name = f"CIS {m.group(1).replace('_', ' ')} Benchmark v{m.group(2)}" if m else Path(args.source).stem.replace("_", " ")
    headings = outline(text)

    entries, numbers = [], set()
    for number, title, sections in cispdf.recommendations(cispdf.clean_lines(text)):
        if number in numbers:
            warn(f"{number}: appears twice, the second one is left out")
            continue
        numbers.add(number)
        entries += build(number, title, sections, headings)

    for e in entries:
        suffix = e.pop("id_suffix", None)
        e["id"] = args.id_prefix + e["cisId"] + (f"-{suffix}" if suffix else "")
        if suffix:
            e["title"] = f"{e['title']} ({suffix}.exe)" if e["name"].endswith(".exe") else f"{e['title']} ({suffix})"
        e["benchmark"] = name
        e["source"] = SOURCE
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1][:5]

    order = ["id", "sourceId", "cisId", "profile", "appliesTo", "group", "area", "section", "title", "applicable", "automated", "severity",
             "operator", "expected", "hive", "key", "name", "benchmark", "source"]
    settings = [{k: e[k] for k in order if k in e} for e in entries]
    catalog = {"catalogId": args.catalog_id, "version": 1, "source": SOURCE, "benchmark": name, "scope": "application",
               "application": "microsoft-office", "officeVersions": ["16.0"], "package": Path(args.source).name, "settings": settings}
    Path(args.output).write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    areas, manual = {}, sum(1 for e in settings if e.get("automated") is False)
    for e in settings:
        areas[e["area"]] = areas.get(e["area"], 0) + 1
    hives = {h: sum(1 for e in settings if e["hive"] == h) for h in ("Machine", "User")}
    print(f"wrote {args.output}: {len(numbers)} recommendations, {len(settings)} settings; areas {areas}; hives {hives}; manual {manual}")


if __name__ == "__main__":
    main()
