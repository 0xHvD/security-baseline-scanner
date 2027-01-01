#!/usr/bin/env python3
"""Checks the folder of the baseline sources against tools/baseline-sources.json.

Usage: tools/check_baseline_sources.py <sources folder> [--json]

For every entry it lists the files found (size, SHA-256) and the required files that are missing. A zip file is looked into: the number of
GPO backups (registry.pol, GptTmpl.inf, audit.csv) and the documentation (xlsx, pdf, docx, license files) it contains, so a wrong package shows
at once. The sources are not part of the repository (licenses); the folder lives elsewhere. Exit code 0 when every required file is there,
1 when something required is missing, 2 for a wrong command line. Reads only; standard library only.
"""
import fnmatch
import hashlib
import json
import sys
import zipfile
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent / "baseline-sources.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def matches(folder: Path, pattern: str) -> list[Path]:
    """Files below the folder that match one of the alternatives of the pattern (a|b), without regard to case."""
    if not folder.is_dir():
        return []
    found = []
    for alternative in pattern.split("|"):
        recursive = alternative.startswith("**/")
        candidates = folder.rglob("*") if recursive else folder.iterdir()
        wanted = alternative.lower()
        for path in candidates:
            if not path.is_file():
                continue
            text = path.relative_to(folder).as_posix().lower() if recursive else path.name.lower()
            if fnmatch.fnmatch(text, wanted) or (recursive and fnmatch.fnmatch(text, wanted[3:])):
                found.append(path)
    return sorted(set(found))


def zip_contents(path: Path) -> dict:
    """What a package holds: GPO backups by their files, documentation and license files."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = [n.lower() for n in archive.namelist()]
    except zipfile.BadZipFile:
        return {"error": "not a zip file"}
    return {
        "entries": len(names),
        "registryPol": sum(1 for n in names if n.endswith("/registry.pol") or n == "registry.pol"),
        "gptTmplInf": sum(1 for n in names if n.endswith("gpttmpl.inf")),
        "auditCsv": sum(1 for n in names if n.endswith("audit.csv")),
        "documentation": sorted(n for n in names if n.endswith((".xlsx", ".pdf", ".docx", ".xml")) and "/gpos/" not in n and "{" not in n)[:20],
        "licenseFiles": sorted(n for n in names if any(w in n.rsplit("/", 1)[-1] for w in ("license", "eula", "terms")))
    }


def check(root: Path) -> tuple[list[dict], bool]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    complete = True
    report = []
    for source in manifest["sources"]:
        folder = root / source["folder"]
        entry = {"id": source["id"], "baseline": source["baseline"], "version": source["version"], "folder": source["folder"], "files": [], "missing": []}
        for wanted in source["files"]:
            found = matches(folder, wanted["pattern"])
            if not found and wanted["required"]:
                entry["missing"].append(wanted["what"] + " (" + wanted["pattern"] + ")")
                complete = False
            for path in found:
                item = {"what": wanted["what"], "file": path.relative_to(root).as_posix(), "bytes": path.stat().st_size, "sha256": sha256(path)}
                if path.suffix.lower() == ".zip":
                    item["contents"] = zip_contents(path)
                entry["files"].append(item)
        report.append(entry)
    return report, complete


def main(argv: list[str]) -> int:
    args = [a for a in argv if a != "--json"]
    if len(args) != 1:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    root = Path(args[0]).expanduser()
    if not root.is_dir():
        print(f"[ERROR] '{root}' is not a folder.", file=sys.stderr)
        return 2
    report, complete = check(root)
    if "--json" in argv:
        print(json.dumps({"folder": str(root), "complete": complete, "sources": report}, indent=2))
        return 0 if complete else 1
    for entry in report:
        state = "fehlt" if entry["missing"] else ("ok" if entry["files"] else "-")
        print(f"[{state:5}] {entry['id']:24} {entry['baseline']} {entry['version']}".rstrip())
        for item in entry["files"]:
            print(f"          {item['file']}  {item['bytes']:,} B  sha256 {item['sha256'][:16]}…")
            contents = item.get("contents")
            if contents and "error" not in contents:
                print(f"            GPO-Dateien: registry.pol {contents['registryPol']}, GptTmpl.inf {contents['gptTmplInf']}, audit.csv {contents['auditCsv']};"
                      f" Lizenzdateien: {', '.join(contents['licenseFiles']) or 'keine'}")
            elif contents:
                print(f"            {contents['error']}")
        for missing in entry["missing"]:
            print(f"          fehlt: {missing}")
    print()
    print("Alle Pflichtdateien vorhanden." if complete else "Pflichtdateien fehlen (siehe oben).")
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
