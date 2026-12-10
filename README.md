# Vulnerability Domain Radar

Researchers sometimes register a dedicated domain before publishing a vulnerability advisory. This project looks for those names in new domain registrations and public certificate logs. It records when each candidate first appeared, checks what the front page says, and watches for a later disclosure. A domain name alone cannot establish that a vulnerability exists, which versions are affected, or how severe it is.

## Recorded results

| Case | What the radar observed | What it establishes |
| --- | --- | --- |
| Microsoft IIS2Bleed | The radar recorded `iis2bleed.com` on November 26, 2026. Microsoft released its [HTTP.sys security update](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) on December 8. | The domain signal preceded the patch by 12 calendar days. Its score was 0.60, below the 0.70 notification threshold. The database contains no sent alert or automatic CVE match for this row. The subsequent disclosure identified CVE-2026-145705. The early observation concerned the domain name. It did not establish the vulnerability or its CVE at the time. |
| Linux NFS2ROOT | The page at `nfs2shell.com` named [CVE-2026-99362](https://nvd.nist.gov/vuln/detail/CVE-2026-99362). The radar matched that ID to NVD about 7.4 days after NVD publication. | A successful correlation after publication. It contributes no early-warning lead time. |
| CODESYS PLC2Shell | The December 3 feed contained `plc2shell.com`. The saved page named [CVE-2026-127148](https://www.cve.org/CVERecord?id=CVE-2026-127148), which the radar stored. | A confirmed correlation about 2.6 days after NVD publication. The page covers several CVEs. This row counts only the one recorded match. |
| vBulletin2Shell | The December 3 feed contained `vbulletin2shell.com`. Its page and the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-137330) identify CVE-2026-137330. | A confirmed correlation about 6 hours and 43 minutes after NVD publication. |

The dates above use UTC. For daily feeds, midnight marks the feed date. It does not establish the time the scanner ran. The December 10 AWS SQLite snapshot contains three automatic CVE matches. IIS2Bleed is a fourth case linked retrospectively using the saved name and the published advisory.

IIS2Bleed and NemesIIS were separate disclosures. The Microsoft result above applies only to IIS2Bleed. These examples come from earlier radar runs and do not measure the accuracy of the OpenAI classifier introduced in this revision.

A separate hosted, registration-feed-only run for December 9, 2026 processed 696,322 domain names. It selected 15 candidates, classified all 15, and returned zero verified CVE matches. After switching the hosted service to the direct OpenAI API, a replay of the December 8 feed processed 375,226 names and classified all 13 candidates with no errors. It returned zero verified matches. Neither daily-feed run included certificate logs. Candidate counts measure review volume and cannot be used as counts of vulnerabilities found.

## How a signal becomes a match

1. **Collect names.** The classic CT reader follows public certificate logs. The tiled reader consumes static CT log tiles and saves its position. The daily registration reader combines smet.cz and WhoisDS. SQLite keeps one candidate per brand label, so names under several suffixes can share a record.
2. **Filter cheaply.** Name patterns such as `<product>2shell` and `<product>bleed` identify candidates for review. The CT path uses a product vocabulary for noisy patterns. A cheap match is enough to enter the review queue.
3. **Read public context.** The enrichment step resolves DNS and requests the front page. It records clues such as a page title, a short text extract and CVE IDs. It does not test hosts for vulnerabilities.
4. **Ask OpenAI.** The Python classifier sends the domain, matched rules, source and available page snapshot to the OpenAI Responses API. It treats page text as untrusted. A strict JSON schema captures product, vulnerability class, estimated severity, disclosure stage, confidence and rationale. Requests use `store=False`. Only run this step on data you are permitted to send to OpenAI.
5. **Prioritize and watch.** Negative verdicts are capped at 0.3 and historical disclosures at 0.4. The standard alert threshold is 0.7. The watchlist includes eligible candidates scoring at least 0.5 from the last 60 days. Watch events include the first certificate, a page becoming live and the appearance of a CVE ID. Changed pages are reassessed. Alerts go to stdout and optionally to Slack or SNS.
6. **Correlate with public records.** The matcher first looks up CVE IDs found on the page. Otherwise it searches NVD for the label and checks descriptions and reference URLs. It stores the CVE ID, NVD publication time and CVSS when available, and revisits matches with missing scores. Review the advisory before publishing a result, especially when a page mentions several CVEs.

The stored lead time is NVD publication time minus the first observation. A positive value means the domain appeared earlier. Publication in NVD, vendor patch release, and the first public technical write-up can have different timestamps. The model's severity estimate is separate from a published CVSS score.

## Run locally

Use Python 3.11 or newer and `uv`. From the repository root:

```bash
uv sync --frozen
uv run pytest -q
uv run radar check react2shell.com
```

The last command only runs the local name filter. It needs no credentials or network access. To run the model, supply `OPENAI_API_KEY` through your shell's secret manager. The default model is `gpt-4o-mini`. API usage is billed to the associated OpenAI project. A ChatGPT browser session is not used.

The following sequence keeps the example in its own SQLite file. Choose a completed UTC day for a daily feed. The enrichment step contacts candidate domains and the classification step makes paid API requests.

```bash
uv run radar --db review.db ingest-nrd --date 2026-12-09
uv run radar --db review.db enrich --limit 10
uv run radar --db review.db classify --limit 10
uv run radar --db review.db list --min-score 0.5 --json
uv run radar --db review.db correlate
```

Use `ingest-ct --max-logs 10` for classic logs, `ingest-tiled --budget 240` for tiled logs, and `watch` to check eligible candidates again. Run `alert --min-score 0.7` to send pending notifications. The combined `run --nrd` command includes ingestion, enrichment, model review, watch checks, notifications and correlation. Use `uv run radar --help` or a subcommand's `--help` for its switches.

## Configuration

| Setting | Purpose |
| --- | --- |
| `OPENAI_API_KEY` | Credential for direct requests to OpenAI. Keep it outside Git. |
| `RADAR_MODEL` | Optional OpenAI model ID. Choose one supporting strict structured output. |
| `NVD_API_KEY` | Optional NVD credential for correlation. |
| `SLACK_WEBHOOK_URL`, `RADAR_SNS_TOPIC_ARN` | Optional notification destinations. |
| `RADAR_TILED_OPERATORS`, `RADAR_TILED_BUDGET` | Tiled log operators and Lambda time budget in seconds. Defaults are Let's Encrypt and 240 seconds. |
| `RADAR_CONTACT_EMAIL` | Operator contact in the HTTP user agent. Some CT operators require one. |
| `RADAR_BUCKET`, `RADAR_STATE_KEY` | Lambda state bucket and SQLite object key, normally supplied by the stack. |
| `RADAR_DAILY_HOUR`, `RADAR_ALERT_MIN_SCORE` | UTC hour for daily work and Lambda alert threshold. Defaults are 6 and 0.7. |
| `RADAR_ENRICH_LIMIT`, `RADAR_CLASSIFY_LIMIT` | Per-invocation limits for enrichment and model review. Defaults are 150 and 100. |
| `RADAR_OPENAI_PARAM` | Name of the SSM SecureString holding the OpenAI key for Lambda. |

The Python runtime always calls the official OpenAI endpoint. A refusal is recorded with a zero score. Failed or incomplete initial classifications remain eligible for retry. The separate hosted daily-feed service has its own deployment, credentials and database.

## Deploy the Python radar on AWS

The [CloudFormation template](deploy/template.yaml) provisions a Python 3.12 ARM64 Lambda, a versioned encrypted S3 state bucket, an SNS topic and an EventBridge schedule. Lambda downloads SQLite at startup and uploads it at the end. The scheduler invokes the function at five minutes past each UTC hour. At the configured daily hour it adds registration ingestion, watch checks and NVD correlation. The handler reserves 75 seconds for shutdown and state upload. Avoid overlapping manual runs against the same S3 state object.

1. Configure an AWS profile and region. Store your OpenAI key as an SSM SecureString named `/vuln-domain-radar/openai-api-key` in the deployment region. For a different parameter name, pass `OpenAIParamName` to the deployment script.
2. Run the script below from a machine with the AWS CLI, Bash, zip and uv. It builds ARM64 dependencies, uploads a content-addressed archive and updates the stack. Deployment creates billable AWS resources. If migrating an existing stack, reset any old provider-specific `ModelId` override to the chosen OpenAI model.
3. Confirm the SNS subscription if email alerts are enabled. Check the Lambda logs for classification errors and inspect the saved database for results.

```bash
AWS_PROFILE=my-profile AWS_REGION=us-east-1 deploy/deploy.sh \
  ModelId=gpt-4o-mini AlertEmail=team@example.com
```

To verify credentials and the model from the deployed Lambda, invoke a single synthetic classification. This makes one billable request without opening the state database or sending an alert.

```bash
aws lambda invoke --profile my-profile --region us-east-1 \
  --function-name vuln-domain-radar --cli-binary-format raw-in-base64-out \
  --payload '{"check_model":true}' model-check.json
cat model-check.json
```

## Coverage and limitations

Disclosures without a distinctive domain or certificate can be missed entirely. The CT vocabulary can miss new product names. Busy classic logs may advance faster than the reader, and the default tiled set excludes operators that require large downloads. Free registration feeds have uneven coverage across suffixes. Parked sites, training exercises and unrelated businesses can match naming rules. A high model score is a reason for human review. It cannot substitute for a vendor advisory or establish exploitability.

## Source map and acknowledgments

| Files | Responsibility |
| --- | --- |
| [sources](src/radar/sources), [filters.py](src/radar/filters.py), [ct_vocab.py](src/radar/ct_vocab.py) | Ingest names and select candidates. |
| [enrich.py](src/radar/enrich.py), [classify.py](src/radar/classify.py) | Gather public context and produce a structured verdict. |
| [pipeline.py](src/radar/pipeline.py), [store.py](src/radar/store.py) | Coordinate work, persist observations and track watch events. |
| [notify.py](src/radar/notify.py), [cve.py](src/radar/cve.py) | Deliver notifications and correlate with published CVEs. |
| [cli.py](src/radar/cli.py), [aws_lambda.py](src/radar/aws_lambda.py), [tests](tests) | Local commands, scheduled execution and regression tests. |

Registration data comes from [smet.cz](https://smet.cz/nrd/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) and the [WhoisDS daily feed](https://www.whoisds.com/newly-registered-domains). Certificate data comes from public CT logs. This product uses the [NVD API](https://nvd.nist.gov/developers) and is neither endorsed nor certified by NVD.

Codex contributed the direct OpenAI integration, its tests and this English documentation. See the [MIT license](LICENSE) and Git history for project licensing and contributions.
