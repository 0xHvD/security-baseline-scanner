# Shared cases of the two schema validators

Two validators check findings files against `../findings.schema.json` (format 4.0) and `../findings-legacy.schema.json` (layouts 3.x and 1.x):

- `tests/ADSecurityScanner.Schema.Tests/FindingsSchemaValidator.cs` in this repository. It checks every file the scanners write in `dotnet test`.
- `adsr_report/model/findings_schema.py` in the `report-renderer` repository. It checks every file the renderer reads, and `python3 -m adsr_report.validate <file>` checks files without rendering.

Both know exactly the keywords the schemas use and refuse any other keyword. Neither needs a package.

The JSON files of this folder are the cases both validators are tested against:

| File | Content |
| --- | --- |
| `validator-cases.json` | `keywords`: a small schema, a value, whether it is valid and the JSON paths of the violations. `refused`: schemas both validators must refuse. `documents`: an example file of this folder, edits by JSON pointer, whether the result follows `findings.schema.json` and the paths of the violations. |
| `ad-advanced-en.json` | A short findings document of the ad-security-scanner in format 4.0, from a version that still had the profiles Basic and Advanced. |
| `baseline-member-de.json` | A short baseline document of the security-baseline-scanner in format 4.0. |

The renderer keeps a byte-for-byte copy of these JSON files in `tests/fixtures/format-4.0/`. After a change here, copy them there, as with the schemas.

To add a keyword to the schemas, extend both validators, add cases for it to `validator-cases.json` and copy the file. A test in each repository fails when a keyword of the validator has no case.
