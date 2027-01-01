# Cases of the schema validator

`tests/ADSecurityScanner.Schema.Tests/FindingsSchemaValidator.cs` checks every file that the scanner writes against
[`../findings.schema.json`](../findings.schema.json) (format 4.0). It knows exactly the keywords the schema uses and refuses any other keyword.

The JSON files of this folder are the cases the validator is tested against:

| File | Content |
| --- | --- |
| `validator-cases.json` | `keywords`: a small schema, a value, whether it is valid and the JSON paths of the violations. `refused`: schemas the validator must refuse. `documents`: an example file of this folder, edits by JSON pointer, whether the result follows `findings.schema.json` and the paths of the violations. |
| `ad-en.json` | A short findings document of the ad-security-scanner. |
| `baseline-member-de.json` | A short baseline document of the security-baseline-scanner. |

The files are the same in both scanners, byte for byte. To add a keyword to the schema, extend the validator and add cases for it to `validator-cases.json`.
