# Accepted risks (exceptions)

Some findings are a decision, not a defect: a compensating control exists, the business needs the setting, a fix is planned for
the next release. `--exceptions <file.json>` lets you record that decision so that the finding

* is not counted as a deviation (it counts as assessed),
* stays **visible** in the report with the original outcome, the reason, the owner, the approver and the end date,
* **comes back** automatically when the end date has passed.

```bash
dotnet run --project src/ADSecurityScanner.Baseline -- --simulate --exceptions data/sample-exceptions.json --output reports/report.json
```

## File format

```json
{
  "exceptions": [
    { "settingId": "CIS-18.10.8.3", "reason": "...", "owner": "Endpoint team", "expires": "2027-03-31" }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | id of a **check** of the ad-security-scanner. One file can serve both scanners; this one does not use these entries and warns about them. |
| `settingId` | id of a **baseline setting** (`CIS-2.3.11.7`, `GPB-R385`, `CISW11-18.4.7`). The setting is shown as "Accepted risk" and is not counted as deviating or not configured. |
| `reason` | **required**: why the risk is accepted. |
| `owner`, `approvedBy` | who owns the risk and who approved the exception. |
| `expires` | end date `yyyy-MM-dd`. Without it the report warns that the exception has no review date. |

Exactly one of `id` and `settingId` per entry; an id may appear only once; unknown fields are refused.

## What the report says

* Baseline settings show the status **Accepted risk** with the reason in the "Via" column.
* The collection warnings list exceptions that **expired**, that name an **unknown id** and that have **no end date**.

## Good practice

Keep the file in version control, review it with every assessment, give every entry an end date of at most a year and name the
compensating control in the reason. An exception removes a finding from the score, so the approver should be someone who may accept
the risk of the organisation.
