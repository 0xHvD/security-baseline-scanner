# Findings file, format 4.0

Format 4.0 is the one layout of the findings file of every scanner of the Security Scanner. Both scanners write it:

- the ad-security-scanner writes a **findings document**;
- the security-baseline-scanner writes a **baseline document**: one computer against one baseline.

`Rendering/` of each scanner makes the dashboard (HTML and Markdown) from this file only and builds no text about the run.

The schema is [`findings.schema.json`](findings.schema.json).

Code: `src/ADSecurityScanner.Core/Reporting/DisplayStatus.cs` and `FindingsDocument.cs` (shared parts), `JsonFindingsExporter.cs` and
`ReportContent.cs` (AD), `src/ADSecurityScanner.Baseline.Core/Reporting/BaselineJsonExporter.cs`, `BaselineActionPlan.cs` and
`BaselineReportContent.cs` (baseline).

## 1. Overview

Every file has the same top level:

| Part | Content |
| --- | --- |
| `metadata` | format, kind of document, tool, titles, profile, language, times, simulation, anonymization, target |
| `managementSummary` | `{ grade, text }`: the text of the management summary |
| `rating` | score, its name, grade, coverage, counts, failed entries by severity, further values |
| `collection` | `warnings` (what could not be read) and `limitations` (limits of the run as a whole) |
| `reportContent` | every text of the report: cover, leads, method, labels |
| `areas` | the areas of the run with status, score, counts, entries and manual review items |
| `actionPlan` | the open entries in work packages and phases, with the score before and after each package |
| `notes` | notes on groups of entries, not rated |
| `items` | every entry of the run: a check (AD) or a setting (baseline) |
| `scannerData` | the data of one scanner that has no place in the core |

Two values select the rules:

- `metadata.documentKind`: `findings` (entries of kind `check`) or `baseline` (entries of kind `setting`, target kind `host`).
- `metadata.tool.name`: `ad-security-scanner` or `security-baseline-scanner`. It selects the scanner extension: the content of `scannerData`,
  of `items[].check` or `items[].setting`, and the texts of `reportContent` that only this scanner has.

A new scanner adds one entry to `$defs` and to `allOf` of the schema. A later 4.x only adds optional fields.
`metadata.schemaVersion` is `4.0` (the schema accepts `4.<n>`).

All texts are in the language of `metadata.language` (`en` or `de`). One run can write one file per language. Exceptions: the title, the
expected and the actual value of a baseline setting are always English.

## 2. The core

### metadata

`schemaVersion`, `documentKind`, `tool { product, name, version }`, `reportTitle`, `profileTitle`, `profile`, `language`, `startedAt`,
`completedAt`, `simulation`, `anonymized` and `target`.

- `tool.product` is always `Security Scanner`. `tool.version` is `vMAJOR.MINOR.PATCH` from `Directory.Build.props`.
- `profile` is `ad` or `baseline`.
- `target { kind, name, displayName, domain, forest }`: `kind` is `domain` (AD) or `host` (baseline). `displayName` is the finished text to show,
  for example `lab.local` or `SIM-MS01 (corp.example.com)`. With `--anonymize` it is `DOMAIN-1` or `HOST-1 (DOMAIN-1)`.

### rating

| Field | Content |
| --- | --- |
| `score` | 0 to 100, or `null` (see section 7) |
| `scoreLabel` | the name of the score: `Security index` / `Sicherheitsindex` (AD), `Weighted conformity` / `Gewichtete Konformität` (baseline) |
| `grade` | `A` to `F`, or `N/A` when too little could be assessed |
| `coverage` | the share of the entries that could be assessed, in percent |
| `counts` | the entries by display status (below) |
| `failBySeverity` | the entries with display status `fail` by severity (below) |
| `secondary[]` | `{ key, label, value }`: further values next to the score. AD: `criticalFailures`; baseline: `compliancePercent` |

Each scanner computes the rating by its own model: the posture index (AD, `docs/SCORING.md`) or the weighted conformity (baseline: High 3,
Medium 2, Low 1). Format 4.0 changes nothing in either model.

### collection

- `warnings[]`: what could not be read. The report shows them.
- `limitations[]`: `{ key, text, banner?, ids? }`. `text` is the whole note, `banner` a short form for the dashboard banner, `ids` the entries
  the limitation is about. Empty when there are none.

| Scanner | Keys |
| --- | --- |
| AD | `simulation`, `passiveMode`, `partialAssessment` (with `ids`) |
| Baseline | `simulation`, `notElevated`, `policySourcesIncomplete`, `baselineDoesNotFit` |

### reportContent

The scanner writes every text about the run. The core texts are `subject`, `claim`, `closing`, `profile`, `badge`, `mode`, `filePrefix`,
`areasLead`, `planLead`, `planTitle`, `planTeaser`, `manualReviewLead`, `controlsLabel`, `noOpenItems`, `unrated`, `method` and
`statusLabels`.

- `noOpenItems`: the text of an empty list of open entries and of an empty action plan.
- `unrated { label, tip }`: shown in place of severity and CVSS of an entry that is not rated (`notAssessable`, `notApplicable`).
- `method`: `title`, five `steps[]`, the rating `scale[]` (section 4), `notes[]`, `identifiers[]` and `identifierNotes[]`.
- `manualReviewLead`: the whole lead of the chapter on manual review items (section 5).

The dashboard adds only the labels of its layout.

### areas

Each area: `id`, `order`, `title`, `shortTitle`, `summary`, `status`, `score`, `grade`, `counts`, `itemIds`, `openItemIds` and the optional
`manualReview[]`.

- `status` is `fail` when an entry of the area has display status `fail`, `notAssessed` when no entry could be rated, otherwise `pass`.
- `openItemIds` are the entries with display status `fail`, worst first.
- `counts` has the same fields as `rating.counts`.

### items

Each entry: `id`, `kind` (`check` or `setting`), `title`, `area` (the area it is shown under), `areas` (every area it belongs to),
`severity`, `status`, `displayStatus`, `summary`, `description`, `recommendation`, `controls`, and either `check` or `setting`.

- `status` is the status of the scanner (AD: the outcome; baseline: the status of the setting).
- `displayStatus` is what the documents show (section 3). The dashboard colours, filters and counts entries only by it.
- `controls` are the safeguards of the framework named in `reportContent.controlsLabel` (CIS Controls v8.1).

### notes

`{ key, ids?, count?, text }`: notes on groups of entries. They are not rated. May be empty.

- AD: key `collective`, one note per group of two or more not assessable checks of a collective family (PC-GPB-3xx) with the same summary.
- Baseline: the hints on the implementation, keys `default-only`, `local-only`, `mdm-inferred`, `overridden`, `unknown`, in this order and
  only with a count above 0.

## 3. Display status

`items[].displayStatus` has six values. This is also the order of the rating scale:

| Value | Meaning |
| --- | --- |
| `pass` | met |
| `fail` | not met |
| `accepted` | risk accepted |
| `manual` | to be reviewed by hand |
| `notAssessable` | the data could not be read |
| `notApplicable` | the checked component does not exist |

There is no `warn` and no `partial`. An automated check is met or not met. The schema checks the mapping below: a wrong mapping is a schema
violation.

### ad-security-scanner

The assessment of the check (`check.assessment`) decides first, then the outcome (`status`):

| `check.assessment` | `status` | `displayStatus` |
| --- | --- | --- |
| `notPresent` | any | `notApplicable` |
| `notReadable` | any | `notAssessable` |
| `complete` or `partial` | `Pass` | `pass` |
| `complete` or `partial` | `Fail`, `Warning` | `fail` |
| `complete` or `partial` | `Accepted` | `accepted` |
| `complete` or `partial` | `Error`, `NotApplicable` | `notAssessable` |

- A warning is shown as "Not met", with the same text and colour as a fail. `status` keeps `Warning`. The posture index still credits a
  warning with 0.5.
- A partly assessed check is `pass` or `fail` by its outcome. `reportContent.assessmentNotes.partial` ("partially assessable") is shown next
  to its status as a note on the collection, not as a rating. The limitation `partialAssessment` lists these checks.
- The ad-security-scanner writes no entry with `manual`. Its manual review items are texts of the areas (section 5).

### security-baseline-scanner

| `status` | `displayStatus` |
| --- | --- |
| `Compliant`, `DefaultCompliant` | `pass` |
| `Deviates`, `NotConfigured` | `fail` |
| `Accepted` | `accepted` |
| `Manual` | `manual` |
| `NotAssessable` | `notAssessable` |
| `NotApplicable` | `notApplicable` |

A setting that is not configured and whose Windows default does not meet the baseline is not met. It is shown in the fail colour with its
own label ("Not configured").

## 4. Counts, severities and labels

`rating.counts` and `areas[].counts`:

| Field | Content |
| --- | --- |
| `total` | every entry |
| `pass`, `fail`, `accepted`, `manual`, `notAssessable`, `notApplicable` | the entries by display status; their sum is `total` |
| `manualReview` | the manual review items of `areas[].manualReview`; not part of `total` |

`rating.failBySeverity { critical, high, medium, low, info }` counts the entries with display status `fail` by severity. So an AD warning and
a partly assessed AD fail count here, and so does a baseline setting with `NotConfigured`. A baseline setting is only High, Medium or Low:
`critical` and `info` are always 0.

The AD value `rating.secondary[criticalFailures]` is the basis of the cap of the posture index (failed checks with CVSS 9.0 or more). It can
differ from `failBySeverity.critical`. A method note explains why.

Labels:

- `reportContent.method.scale[]` is `{ status, label, text }` per display status, in the order of section 3. A value the scanner never writes is
  left out. Both scanners write all six.
- `reportContent.statusLabels` holds only labels of single statuses of the scanner that differ from the label of their display status.
- The dashboard shows `statusLabels[status]`. Without one, it shows the label of `displayStatus` from the scale.

| Scanner | `statusLabels` |
| --- | --- |
| AD | empty |
| Baseline | `Compliant`, `DefaultCompliant` (for example "Met (Windows default)"), `Deviates` ("Deviation"), `NotConfigured` ("Not configured") |

## 5. Manual review items

What an automated tool cannot decide, the auditor confirms. Every scanner can hand such items to the report:

- `areas[].manualReview[]`: `{ id, title, text? }` in the language of the file. `id` is stable, for example `PG03-MR-01`. `title` is the short
  item, `text` the details.
- `counts.manualReview` counts these items. `counts.manual` counts only entries with display status `manual`.
- The dashboard shows one chapter and one dashboard view "Manual review items" for both kinds, grouped by area. It appears only when there is at
  least one of them. Its lead is `reportContent.manualReviewLead`.

| Scanner | Manual review |
| --- | --- |
| AD | the items of each audit area from `Resources/audit-areas.json`; ids `PGnn-MR-nn`; no entry with `manual` |
| Baseline | no `areas[].manualReview`; settings with status `Manual` are entries with display status `manual` |

The auditor's own rating of a manual review item in the dashboard keeps its values, including "partly met". It belongs to the dashboard and
is not part of `displayStatus` or of the counts.

## 6. Action plan

`actionPlan { scoreNow, note, phases[] }`. Each phase is `{ number, title, when, scoreAfter, packages[] }`. Each package is `{ id, title, goal,
owner?, effort?, fail, objects, scoreBefore, scoreAfter, itemIds }`.

- `scoreNow` is `rating.score`.
- `scoreBefore` and `scoreAfter` are cumulative. `scoreAfter` counts the package and every package before it as fixed.
- `fail` is the number of entries of the package with display status `fail`.
- `note` is the note under the plan; empty when none is needed.
- An empty plan shows `reportContent.noOpenItems`.

### ad-security-scanner

The plan is built by `Reporting/ActionPlan.cs` (`docs/ACTION-PLAN.md`). There are three phases with a time in `when` ("this week", "next weeks",
"this quarter"). A package appears only when it has an open check. Each package has `owner` and `effort` (`quick`, `medium`, `project`). `fail` counts `Fail` and `Warning`. `objects`
is the number of affected objects. The scores are the posture index (`IndexWith`). `note` explains the cap of the index. An AD package has no
`gpo`.

### security-baseline-scanner

The scanner builds the plan (`BaselineActionPlan.cs`). The open settings (Deviates, NotConfigured) are grouped by where they have to be changed:

| Group | Package `id` | Package title |
| --- | --- | --- |
| `gpo` | `gpo:<GUID or name>` | the Group Policy object that sets a wrong value |
| `override` | `override:<GUID or name>` | the Group Policy object that a local value overrides |
| `LocalPolicy` | `LocalPolicy` | the local policy |
| `Mdm` | `Mdm` | MDM |
| `LocalSetting` | `LocalSetting` | local settings without a policy |
| `Default` | `Default` | nothing configured (Windows default) |
| `Unknown` | `Unknown` | source not determinable |
| `area` | `area:<area name>` | a setting without an implementation, by its area |

- Each group is one phase, in this order. An empty phase is left out.
- Within a phase the packages are ordered by the weight of their settings (High 3, Medium 2, Low 1), then their number, then their title.
  Within a package the settings are ordered by severity and then by id.
- `when` is always empty: the baseline plan gives no time. The dashboard shows no time for an empty `when`.
- `fail` and `objects` are both the number of settings of the package. There is no `owner` and no `effort`.
- `scoreBefore` and `scoreAfter` are the weighted conformity with the settings of the package and of every package before it counted as met.
- `note` says how many open settings are in how many packages.
- A package of the groups `gpo` and `override` has `gpo { name, id, link }`: the name of the Group Policy object, its GUID in braces and where
  it is linked (a distinguished name or a site). `id` and `link` are `null` when not known. Every other package has no `gpo`.
- With `--anonymize` the name is `GPO-<n>` (the same number as in the layer of the settings), and `id` and `link` are `null`.

## 7. Score null

`rating.score`, `areas[].score`, `actionPlan.scoreNow`, `phases[].scoreAfter`, `packages[].scoreBefore` and `packages[].scoreAfter` may be
`null`. The dashboard then shows "–" and no course of the score.

- AD: the run scores are `null` when the grade is `N/A` (less than 50 % of the checks assessed). `scannerData.posture.rawIndex` is then `null`
  too. The score of an area is `null` when no check of the area was assessed.
- Baseline: the run scores are `null` when no setting could be assessed. The score of an area is `null` when no setting of the area was
  assessed.

## 8. Scanner extensions

### ad-security-scanner (`$defs/adSecurityScanner`)

- `metadata.profile` `ad`; `target.kind` `domain` with `domain` and `forest`.
- `reportContent.assessmentNotes { partial }` and `reportContent.attackPaths { title, lead, target, broadEntry, none, notRun }`.
- `areas[]`: ids `PG01` to `PG13`, `manualReview[]`.
- `items[].controls`: text like `5.4 Restrict administrator privileges to dedicated administrator accounts`. The structure stays in
  `check.cisControls[] { safeguard, control, title }`.
- `items[].check`: `category`, `riskArea`, `package`, `tier`, `assessment` (`complete`, `partial`, `notReadable`, `notPresent`),
  `riskAndImpact`, `collectionNote`, `details`, `table`, `mitreAttackTechniques`, `cvssScore`, `cvssVector`, `riskScore`, `affectedCount`,
  `postureWeight`, `cisControls`, `tracking { status, owner, due, ticket, note }`, `trend`, `acceptedRisk`, the long texts and references, and
  `data` (for example `attackPaths` and `graph` of AD-1301).
- `items[].recommendation` of a passed check starts with "Keep this state and monitor changes."
- `scannerData`: `passiveMode`, `scope`, `checksRun`, `auditAreaCatalogVersion`, `cisControlsVersion`, `exceptionsFile`, `trackingFile`,
  `historyRuns`, `totalFindings`, `averageRiskScore`, `posture { rawIndex, ceilingApplied, scoringModel, areas, categories }` and `history`.

`History/RunSnapshot.cs` reads findings files for `--history`. It refuses a baseline document.

### security-baseline-scanner (`$defs/baselineSecurityScanner`)

- `metadata.profile` `baseline`; `target.kind` `host` with `domain` (empty for a workgroup).
- `reportContent`: `baselineLabel`, `implementationLead`, `implementationKinds`, `basis`, `roles`, `securityPolicy`, `excludedReasons`.
- `areas[]`: `id` is a slug of the English name (for example `account-policy`), in alphabetical order; `title` and `shortTitle` are the name;
  `grade` is `null`; `byImplementation`.
- `items[]`: one area per setting. `summary` is the reason from the explanation (`why`), `description` its description. `recommendation` says
  what to do for a setting not met; it is empty otherwise. `controls` are safeguard numbers such as `4.1`.
- `items[].setting`: `expected`, `actual`, `cisId`, `profile`, `source`, `explanation`, `implementation`, `note`.
- `scannerData`: `baseline { id, name, source, catalogVersion, level, fitsComputer, excluded }`, `summary` (the counts by status of the
  scanner, `compliancePercent`, `deviatesBySeverity`, `byImplementation`), `host`, `os`, `level`, `elevated`, `policy`, `installedRoles`,
  `exceptionsFile`, `collectors`.
- `scannerData.summary.deviatesBySeverity` counts only `Deviates`. `rating.failBySeverity` counts `NotConfigured` as well.

## 9. Validation

One validator checks files against the schema. It knows exactly the 19 keywords the schema uses and refuses any other keyword. Annotations such as `description`
and `format` are not checked. It needs no package.

- **Scanner:** `tests/ADSecurityScanner.Schema.Tests/FindingsSchemaValidator.cs`. `ScannerOutputSchemaTests` checks in `dotnet test` every
  file the scanners write: AD; AD passive and anonymized; baseline member, Windows 11 and domain controller; a
  baseline anonymized and for another computer. Each in German and English. Three runs cover the statuses the simulations do not have: AD
  passive with an accepted risk (`accepted`, `notAssessable`); the baseline with a catalog of its own that has recommendations that cannot be
  checked automatically and with accepted settings (`manual`, `accepted`); the baseline from a seed without administrator rights and without
  the security policy, the audit policy and the user registry (`notAssessable`, limitation `notElevated`). The test writes the catalog, the seed
  and the exceptions itself. The simulation never gives the outcome `Error` of the ad-security-scanner; it is shown as `notAssessable` (section 3).

A number is an `integer` only when it is written without a fraction and without an exponent (`55.0` is not).

The validator is tested against the cases in [`examples/validator-cases.json`](examples/validator-cases.json); see [`examples/README.md`](examples/README.md).
A test fails when a keyword of the validator has no case.

The schema, the validator and the files of `examples/` are the same in both scanners, byte for byte. Change them in both.
