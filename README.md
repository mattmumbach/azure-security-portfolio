# Azure security portfolio

Hands-on labs in Microsoft Azure security: Microsoft Sentinel, KQL, Entra ID and Azure monitoring.
Each lab is a folder with its own write-up, code and evidence, and every number in a write-up has
an evidence file behind it.

| Lab | What it shows |
|---|---|
| [01 - Sentinel detection-as-code](01-sentinel-detection-as-code/) | AWS CloudTrail, Azure Activity and Entra ID audit logs in Microsoft Sentinel; AWS connected through an OIDC role with no stored keys; three KQL detections with must-catch and must-not-catch tests, run by a script (6 of 6 pass) |

Built by Matt Mumbach (CISSP, GCIA, GPEN, AWS CCP). Related work:
[aws-security-portfolio](https://github.com/mattmumbach/aws-security-portfolio) (AWS posture,
detection and response) and
[ics-ot-security-labs](https://github.com/mattmumbach/ics-ot-security-labs) (OT network detection).

Evidence files are checked by `scripts/redact-audit.sh` before every commit
(`git config core.hooksPath .githooks`).
