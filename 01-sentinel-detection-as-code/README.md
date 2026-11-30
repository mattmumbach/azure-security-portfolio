# 01 - Sentinel detection-as-code: AWS CloudTrail and Azure logs in Microsoft Sentinel

Microsoft Sentinel is Microsoft's cloud SIEM: it collects logs in one place and runs detection rules
over them. In this lab I connected Sentinel to three log sources - AWS CloudTrail (every API call in
my AWS account), the Azure Activity log (every change in my Azure subscription) and Microsoft Entra
ID audit logs (every change in my Azure directory, such as a new group).

I then built three detection rules and stored them as code. Each rule is a KQL query (KQL is the
query language Sentinel uses), a settings file, and two sets of made-up test data: one the rule must
alert on, and one it must stay quiet on. A script runs every test against the live Sentinel
workspace. Before writing each rule, I measured what normal activity looks like in my own
environment.

Built in November 2026 in a free Azure subscription and my AWS lab account, inside Sentinel's 31-day
free trial, and torn down on 30 November 2026 once the write-up and evidence were complete.

## Architecture

```
AWS account                                   Azure tenant
CloudTrail trail (all regions)                Entra ID audit logs       Azure Activity log
   | writes .json.gz files                        | tenant-level              | subscription-level
   v                                              | diagnostic setting        | diagnostic setting
S3 bucket --(new-object notification)--> SQS      v                           v
                                          ^    Log Analytics workspace  +  Microsoft Sentinel
                                          |       tables: AWSCloudTrail, AuditLogs, AzureActivity
   IAM role OIDC_SentinelCloudTrail <-----+--- Sentinel's AWS S3 connector polls the queue,
   (trusts Microsoft's OIDC issuer)            assumes the role, reads each file it points to
                                                          |
                                     rules/<rule>/ query.kql + rule.yaml + tests  (this repo)
```

In words: CloudTrail writes log files to an S3 bucket. Each new file triggers a short message in an
SQS queue (an AWS message queue). Sentinel checks the queue, signs in to AWS through a role, and
reads the file the message points to. On the Azure side, two diagnostic settings (rules that send
logs to a destination) forward the Entra and Azure Activity logs to the same Sentinel workspace.

## How AWS is connected without stored keys

I connected Sentinel to AWS with an OIDC role instead of an access key, so there is no stored secret
that could be stolen and abused. OIDC (OpenID Connect) lets AWS trust sign-ins from an outside
identity system - here, Microsoft's. Each time Sentinel signs in, AWS gives it temporary credentials
that last one hour (the AWS default for this kind of sign-in), which is why Sentinel signs in about
once an hour ([evidence](evidence/baseline-sentinel-signins.tsv)).

The role only accepts sign-ins that Microsoft issued for Sentinel and that carry my workspace's ID,
so another company's Sentinel cannot use it.

I built the AWS side by hand rather than with Microsoft's setup script, and gave it fewer
permissions than Microsoft's suggested AWS policies would:

| Piece | What it allows |
|---|---|
| SQS queue policy | Only the S3 service may send messages to the queue, and only for my log bucket in my account |
| S3 event notification | A message is sent only for new CloudTrail log files (under the trail's `CloudTrail/` folder, ending `.json.gz`), not for CloudTrail's other files |
| Role permissions | Sentinel may read and delete messages in that one queue, and read files in the CloudTrail folder only. It cannot read the rest of the bucket. |

The Entra logs are connected with a diagnostic setting on the Azure tenant (the directory), and the
Azure Activity log with one on the subscription (the billing container), because that is where each
log belongs.

## The three detections

Each rule is a folder in [`rules/`](rules/) with four files: `query.kql` (the detection itself),
`rule.yaml` (its severity, the MITRE ATT&CK technique it covers, how often it runs, what its tests
expect, the normal activity it was built on, and its known limits), and two test files,
`tests/bad.kql` and `tests/good.kql`.

| Rule | What it alerts on | Severity, MITRE technique | Matches in my real data, 7 days |
|---|---|---|---|
| [`sentinel-aws-role-misuse`](rules/sentinel-aws-role-misuse/) | Someone signing in to Sentinel's AWS role with a tool other than Microsoft's, or a sign-in to that role that failed | Medium, T1078.004 (use of a stolen cloud account) | 0 ([evidence](evidence/real-data-sentinel-aws-role-misuse.tsv)) |
| [`monitoring-pipeline-tampering`](rules/monitoring-pipeline-tampering/) | A Sentinel data connector or an Azure diagnostic setting changed or deleted - an attacker's way of stopping logs from reaching the security team | Medium, T1562.008 (disabling cloud logging) | 3, all my own setup changes ([evidence](evidence/real-data-monitoring-pipeline-tampering.tsv)) |
| [`cloudtrail-logging-tampering`](rules/cloudtrail-logging-tampering/) | Anyone stopping CloudTrail, deleting the trail, sending its logs somewhere else, or reducing what it records - whether the attempt worked or not | High, T1562.008 (disabling cloud logging) | 0 ([evidence](evidence/real-data-cloudtrail-logging-tampering.tsv)) |

Why the rules are built the way they are:

- **Each rule starts from measured normal activity.** Sentinel signed in to its AWS role 85 times
  between 25 and 28 November, always with the same tool, and never failed
  ([evidence](evidence/baseline-sentinel-signins.tsv)). In some hours it signed in twice in the same
  second. So a rule that alerted on "more than one sign-in per hour" would have alerted on normal
  behaviour. The rule looks for a different tool or a failed sign-in instead.
- **Changes to monitoring always alert.** The monitoring-tampering rule does not exclude my own
  admin account, because if that account were compromised, the attacker's changes would look
  exactly like mine. On real data, the rule matched 3 times, and all 3 were my own setup changes.
  That's the trade-off of not excluding admins: legitimate changes alert too, and each one gets
  checked against planned work.
- **Failed attempts alert too.** The CloudTrail rule alerts on a failed attempt to delete the trail,
  because a failed attempt still means someone tried.
- **Each rule checks a longer period than the gap between runs.** Each rule runs every hour but
  looks back two hours, because events arrive in Sentinel after they occur: about 7 minutes later,
  in one measurement ([evidence](evidence/delay-sample.tsv)). Looking back two hours means
  late-arriving events are not missed.

## How the rules are tested

Each test file contains a few made-up log rows. It gives them the same table name as the real logs
(for example `AWSCloudTrail`), so when the test file is placed in front of the rule's query, the
rule reads the made-up rows instead of the real ones. The rule's query itself is not changed for
testing. One test file per rule holds rows the rule must alert on, and the other holds normal rows
it must ignore; `rule.yaml` says how many rows each test should return.

[`scripts/test-rules.sh`](../scripts/test-rules.sh) runs every test against the Sentinel workspace
(it only reads; it changes nothing) and reports a failure if any count is wrong. Result: 6 tests,
6 passed ([evidence](evidence/test-run-2026-11-28.txt)).

**The tests found a real bug.** The first version of the CloudTrail rule caught someone narrowing
the trail's logging (`PutEventSelectors`), but showed a blank trail name, because that API call
stores the trail's name under a different key (`trailName` instead of `name`). The must-catch test
exposed the blank; reading both keys with `coalesce()` fixed it.

## What I measured

| Measurement | Result | Evidence |
|---|---|---|
| Time for an AWS event to reach Sentinel | 6 minutes 54 seconds, measured once | [delay-sample.tsv](evidence/delay-sample.tsv) |
| Sentinel's sign-ins to its AWS role | 85 in about 3 days, none failed, always the same tool | [baseline-sentinel-signins.tsv](evidence/baseline-sentinel-signins.tsv) |
| Who made the API calls in the AWS account over 24 hours | AWS Config (an AWS inventory service) 1,940; other AWS services calling directly 1,838; Security Hub 301; me 2 | [who-calls-24h.tsv](evidence/who-calls-24h.tsv) |
| Log data received per day | At most 5.6 MB, against the trial's allowance of 10 GB a day | [ingestion-by-day.tsv](evidence/ingestion-by-day.tsv) |

The "who" result changed how I read the data. In a quiet account, almost all CloudTrail activity
comes from AWS's own services, not from people. The first rows I saw in Sentinel were AWS Config,
not my own console session as I had assumed.

## Not built in the lab, and how I would do it in production

- **Entra sign-in logs.** Collecting them needs a paid Microsoft Entra ID P1 or P2 licence, and this
  tenant is on the free tier, so only the audit logs are connected. In production I would add the
  sign-in log categories (`SignInLogs` and `NonInteractiveUserSignInLogs`) to the same tenant
  diagnostic setting, and build detections such as sign-ins from two distant places too close
  together, and password guessing across many accounts.
- **The rules switched on.** The rules exist as files and tests; they are not yet running as live
  rules in Sentinel. In production they would be deployed from the repository (Sentinel's
  Repositories feature supports GitHub and Azure DevOps), and alerts would go to the on-call
  analyst.
- **Automatic testing.** The test script is the step an automated pipeline would run on every
  change, blocking any change that breaks a test.
- **What the rules do not cover.** Someone creating a second trail of their own (`CreateTrail`) is
  not covered. Entra's diagnostic settings belong to the tenant, so changes to them do not appear in
  the Azure Activity log and the monitoring-tampering rule cannot see them. If someone deletes the
  diagnostic setting that sends the Azure Activity log, the log may stop before the record of that
  deletion gets through; I have not tested that.

## What was AI-assisted

I built this lab with an AI assistant. It drafted the KQL queries, the test files, the two scripts
and the first draft of this write-up. I chose the three detections, built the AWS connection and the
Azure configuration, ran every query and test against my own environment, measured the normal
activity and the delay, worked through the decisions above, and reviewed everything published here.

## What I got wrong along the way

- I expected the first CloudTrail rows to come from my console session; the data showed AWS Config.
- The first CloudTrail rule left the trail name blank for one kind of event; its own test caught it.
- The first evidence export included real IP addresses. This was caught before anything was
  committed, and [`scripts/collect-evidence.sh`](../scripts/collect-evidence.sh) now masks IP
  addresses.

## Open question

When I first connected the AWS connector, messages were already waiting in the queue, and Sentinel
removed them, but no events from before the connection appear in Sentinel. Microsoft's
documentation does not say whether the connector skips files that were waiting before it was
connected, and I have not tested it.

## Teardown

The lab was removed on 30 November 2026, with a read-only check before and after each step
([evidence](evidence/teardown-2026-11-30.txt)). In AWS: the S3 event notification, the SQS queue,
the role's permissions, the role, and the OIDC identity provider, in that order, so nothing was left
trusting Microsoft once the role was gone. In Azure: both diagnostic settings, the test group, and
the resource group, which removed the Sentinel workspace and all the log data in it.

What was kept on purpose: the AWS trail and GuardDuty (they belong to my AWS portfolio, not this
lab). What was left behind: the 61 disabled detection rules that the Amazon Web Services solution
created in Microsoft Defender. They are switched off and the table they would read no longer exists,
so they do nothing.

## Files

| Path | What it is |
|---|---|
| [`rules/`](rules/) | The three detections, each with its query, settings and tests |
| [`evidence/`](evidence/) | The test run, the measurements and the teardown record, with account IDs, other IDs, email addresses and IP addresses masked |
| [`../scripts/test-rules.sh`](../scripts/test-rules.sh) | Runs every rule's tests |
| [`../scripts/collect-evidence.sh`](../scripts/collect-evidence.sh) | Regenerates the evidence files |
