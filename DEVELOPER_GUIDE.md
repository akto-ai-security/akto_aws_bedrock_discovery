# Developer Guide

This guide is for AKTO engineers changing this project. Read [README.md](README.md)
first for how the pieces fit together.

## Golden rules

1. **Clients pick up code automatically.** Each client stack has an updater that installs
   whatever `unified_bedrock/versions.json` → `stable` names, within 15 minutes. Moving
   `stable` is effectively a deploy to every client. Always go through `canary` first.
2. **A published version folder is never overwritten.** `unified_bedrock/v4.5/` is
   referenced by clients' stacks (`LambdaCodeVersion`) and by the updater. A fix is a new
   version.
3. **Code changes don't need a template change.** The updater swaps code only. Ship a new
   template only when resources, permissions, parameters or env vars change, and remember
   that existing clients must then run a stack update themselves.
4. **One zip, three handlers.** `index.handler`, `gatewayAttacher.handler` and
   `interceptor.handler` share modules. The interceptor must stay AWS-SDK-free and import
   only `interceptorConfig.js`, not `config.js`.
5. **The interceptor must fail open.** Any error path in it must return the traffic
   unchanged.

## Local setup

```bash
cd lambda-function
npm ci
node test/run-all.js     # all suites; non-zero exit on any failure
node test/quarantine.test.js   # a single suite
```

The tests need no framework and no AWS credentials. They stub S3, the Bedrock and IAM
APIs and `fetch`, then drive the real handlers.

| Suite | Protects |
|---|---|
| `checkpoint.test.js` | Progress is recorded even when nothing is sent; the watermark never moves back; one bad file can't stall the backlog |
| `quarantine.test.js` | A permanently refused message is set aside after retries without duplicates; a transient failure still holds the checkpoint |
| `sending.test.js` | One message per POST, bounded by bytes and count, deadline-aware; the 64KB trace cap truncates before dropping steps |
| `identity.test.js`, `identityActor.test.js` | The role or session resolves the agent; unowned traffic becomes a named service agent; no `GetAgent` when the manifest already knows |
| `extraction.test.js` | Only the final exchange is emitted; a tool result is not a user question |
| `openAi.test.js` | Chat Completions and Responses, stream completion, tool inventory, follow-up traces and native routing |
| `formatDiagnostics.test.js` | Bedrock diagnostics stay bounded and optional. Failures leave normal deliveries and checkpoints intact |
| `message-format.test.js` | `tag.source` and `tag['bot-name']` are always set (AKTO drops messages without them) |
| `pipeline.test.js` | The run budget prevents overlapping invocations; S3 can't starve AgentCore |
| `scale.test.js` | A 2-million-object bucket lists only the lookback window; files are read in LastModified order across hour folders; same-second files at a checkpoint are not skipped; overlapping runs and Lambda retries are refused; AgentCore events are processed in chunks; sending is concurrent |

Sample payloads live in `test/payloads/`. To write a new scenario, use `test/harness.js`:

```js
const { load, logEntry, mkFiles, quiet, invoke } = require('./harness');
const state = { manifest: null, files: mkFiles(5) };
state.entriesFor = () => [logEntry({ i: 0, answer: 'a reply long enough' })];
state.failPlan = (requestIds) => requestIds.includes('req-3') ? { status: 500, body: '…' } : null;
const restore = quiet();
const { handler } = load(state, { RUN_BUDGET_MS: '1500' });
const res = await invoke(handler);
restore();
```

Two gotchas: `failPlan` is keyed by requestId, not POST index (otherwise a retry
succeeds and the test lies), and `mkFiles()` is relative to `Date.now()`, so don't
regenerate it between runs of one scenario.

## Unified v4.8 candidate

The S3 processor tries the existing Converse and Claude decoders first. For
OpenAI-compatible records it selects choice zero for Chat Completions, and
prefers the final snapshot over repeated Responses deltas. A completed
function request creates tool inventory. A later answer can link the tool
by ID when its own input history includes the question and the call.
An input containing only a previous response ID and tool results increments
`missingUserText` when the model returns an answer without a question.

[Bedrock invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html)
covers `bedrock-runtime`. Verify each client and model against a delivered
record before claiming coverage. The fixtures exercise synthetic compatibility
operations `ChatCompletions` and `Responses`. Native invocations keep their
original paths, even when the body follows an OpenAI format. Identity comes
from existing Bedrock caller resolution.

### Format diagnostics

Check `RUN SUMMARY.s3.traffic` for the `chatCompletions`, `responses`,
`conversationsExtracted`, `toolRequestsExtracted` and `unsupportedFormats`
counters. Format counts include intermediate and incomplete calls.
When eligible unknown formats occur, `RUN SUMMARY.formatDiagnostics` groups
them by allowlisted operation, model family and response structure.

Leave `BEDROCK_FORMAT_DIAGNOSTICS` unset until the authenticated receiver
is available. The default keeps these counts local. Set it to `true` on the
Unified processor to permit one HTTPS POST per run to the sibling route
`/api/bedrock/diagnostics` on the configured ingestion origin. A code-only
update does not set this environment variable. Never put Slack credentials
in the Lambda.

Example request for a synthetic unknown event sequence

```json
{
  "schemaVersion": 1,
  "version": "v4.8",
  "unsupported": [
    { "operation": "InvokeModelWithResponseStream", "family": "claude", "shape": "events", "count": 3 }
  ],
  "overflow": 0
}
```

The first 12 distinct groups are retained. Additional ungrouped records
increment `overflow`. The processor skips the request near its deadline,
rejects redirects and limits the attempt to 1.5 seconds. A failed attempt
is recorded locally without retrying traffic. An `accepted` result describes
the ingestion HTTP response only. Slack delivery and deduplication belong
to the receiver.

## Making a change

1. Branch from the latest feature branch (currently `feature/bedrock_unified_latest`).
2. Change the code, adding new settings and env vars to `config.js` (or
   `interceptorConfig.js` for the interceptor).
3. Add or extend a test that fails without your change. Run `node test/run-all.js`.
4. If you changed the template:
   - also update the IAM policy for any new AWS call. A missing permission only shows up
     at runtime, as `AccessDenied` in the Lambda logs.
   - `aws cloudformation validate-template --template-body file://cloudformation/templates/client-aws-cf-template.yaml`
   - keep `CLIENT_DEPLOYMENT.md` (parameters, permissions) in step.
5. Test on our own account (next section) before releasing.

## Testing in our own AWS account

**Code only.** Build a test zip and push it straight to our dev Lambda. This bypasses
S3 and the updater:

```bash
cd lambda-function
VERSION=v4.6-dev npm run deploy    # packages, then update-function-code on akto-bedrock-log-processor-unified-<acct>
aws lambda invoke --function-name akto-bedrock-log-processor-unified-<acct> out.json && cat out.json
aws logs tail /aws/lambda/akto-bedrock-log-processor-unified-<acct> --follow
```

Only one processor run works at a time: a run that starts while another holds
`akto/markers/bedrock-logs/run-lock.json` exits with `Skipping this run` in its log. If
a manual invoke is skipped, wait for the scheduled run to finish (at most ~10 minutes).

`npm run deploy` updates only the discovery Lambda. For attacher or interceptor changes,
run `aws lambda update-function-code --zip-file fileb://../akto-bedrock-processor.zip` on
those functions too.

Our dev stack's updater will put the channel build back within 15 minutes. For a longer
test, disable `akto-bedrock-updater-schedule-<acct>-<region>` and re-enable it afterwards.

**Template changes.** Deploy the template to our own account:

```bash
cd cloudformation
# edit parameters/dev-parameters.json (real bucket, endpoint, key, a published LambdaCodeVersion)
./scripts/deploy.sh dev
```

What to check:
- the discovery run completes without errors
- the manifests under `akto/markers/` advance
- traffic appears in AKTO
- for gateway changes: the attacher logs and a real `tools/call` that is allowed and one
  that is blocked (start with `INTERCEPTOR_DRY_RUN=true` on the attacher to see decisions
  without touching gateways)

## Releasing

Everything is in `cloudformation/scripts/release.sh`. It needs AWS credentials for the
account that owns `lambda-code-akto-<region>`.

```bash
cd cloudformation/scripts

# 1. Publish: runs the tests, builds with VERSION stamped, uploads the zip + client
#    template to unified_bedrock/v4.6/. Refuses if v4.6 already exists. Affects nobody.
./release.sh publish v4.6

# 2. Canary: our own test account runs UPDATE_CHANNEL=canary and picks it up within 15 min.
./release.sh promote canary v4.6
#    Check its updater log ("... -> v4.6"), the akto:code-version tag, and a clean run.

# 3. Stable: every client moves to v4.6 within 15 minutes.
./release.sh promote stable v4.6

# 4. Commit cloudformation/versions.json so the repo matches S3.
```

Regions default to `us-east-1`. For more regions, run
`REGIONS="us-east-1 eu-west-1" ./release.sh ...`. Every region where a client runs needs
the zip **and** `versions.json`.

**Rollback:** `./release.sh promote stable v4.5`. The updater moves everyone back on its
next check, so no client action is needed.

**If the template changed:** publish uploads it alongside the zip. Share the new
template URL with clients that need the new resources. Existing stacks keep running the
old template with new code, so new code must not depend on a new env var or permission
without a safe fallback.

## Runtime settings

These are optional environment variables on the processor Lambda. They are read on
every run, so a change takes effect on the next run without a template update or a
redeploy, and the updater never overwrites them.

| Variable | Default | Effect |
|---|---|---|
| `LOOKBACK_DAYS` | `1` | How far back a pipeline reads when it has no checkpoint (a new deployment) |
| `MAX_CATCHUP_DAYS` | `3` | The oldest checkpoint that is resumed in full; older ones restart from this many days ago |
| `SEND_CONCURRENCY` | `10` | AKTO requests in flight at once (`1` = sequential) |
| `FILE_CONCURRENCY` | `4` | S3 log files downloaded and parsed at once |
| `SEND_BATCH_SIZE` | `1` | Messages per AKTO request (the ingest broker rejects bodies over 1MB) |
| `RUN_BUDGET_MS` | 80% of the schedule | Wall-clock work per run |

## Useful tools

- `cloudformation/scripts/detach-interceptors.js` removes named interceptor ARNs from
  gateways. It is a dry run unless `--apply` is passed, and backs up each gateway's
  config to `./gateway-backups/` (git-ignored) first.
- `lambda-function/VERSION` is written by `scripts/stamp-version.js` at package time and
  is git-ignored. It is the version each message reports to AKTO.
