# Localization (English / German)

The scanner runs in English (default) or German. The language is chosen with `--language en|de` or by a question at the start (without a terminal
English is used). `--language en,de` (or `all`) writes one set of files per language from the same assessment; the first language is the one of the console.

| Languages | Findings file |
| --- | --- |
| one | `name.json` |
| several | `name-en.json`, `name-de.json` |

The structural fields (ids, statuses, severities) are the same in every language.

## Where the texts are

| Part | Place |
| --- | --- |
| Texts of the findings file | next to each other in the code of `src/ADSecurityScanner.Baseline.Core/Reporting` (`Loc.IsGerman ? german : english`) |
| Explanations of the settings | `src/ADSecurityScanner.Core/Resources/gpo-baseline-docs.json` and `gpo-baseline-docs-de.json`, same keys |
| Labels of the dashboard | `Rendering/` of both projects (`DashboardRenderer.L(german, english)`) |

`Loc.Use(language)` sets the language of the current asynchronous flow; `Plural` builds singular and plural. A test checks that every explanation has a
complete German text.

## Rules for German texts

- Kennwort (never „Passwort“), Domänencontroller, Anmeldeinformationen, registrybasiert, Kontosperrungsrichtlinie.
- Microsoft Entra ID (no „Azure AD“ names).
- Not translated: object names, registry paths and values, product names and the names of the baseline settings.
