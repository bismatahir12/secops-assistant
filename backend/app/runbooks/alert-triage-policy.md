# Alert Triage Policy

## Severity definitions
- Critical: confirmed compromise or active data loss. Respond immediately, any hour.
- High: strong evidence of an attack in progress. Respond within 1 hour.
- Medium: suspicious activity needing review. Respond within 1 business day.
- Low or info: informational or likely benign. Review weekly and tune the rule.

## False positive handling
An alert is a false positive when the activity is explained by a legitimate cause and no attack pattern is found, for example a user mistyping a password a few times from an internal address. Close it with a note and tune the detection threshold if the same rule fires repeatedly.

## Escalation
Escalate to the security lead for any critical alert, any account takeover, and any suspected data exposure. Record every decision in the alert note so the next analyst has context.
