# Furcate hosted gateway, controller and worker

Run as a regular user on an existing computer. Use one binary for three separate roles. The gateway routes inference and private compute. A controller assigns typed work and keeps the ledger. A worker runs approved tasks, including local service recovery when explicitly configured. The gateway alone has no host control. None of the roles runs caller-supplied shell commands, loads model weights or splits tensors across machines. Existing Tenzro servers can stay on their own machines.

See [Agent sessions](AGENTS-GUIDE.md) to coordinate existing nodes with a shared MiniCPM service. This optional mode uses the controller ledger and worker transport. The operator client runs with `-session`.

## Which process belongs where?

| Role | Start with | Credential boundary |
|---|---|---|
| Gateway | `furcate-hosted -config gateway.json` | Keeps provider credentials. Place one per trust domain near the model or behind an authenticated tunnel. |
| Controller | `furcate-hosted -controller controller.json` | Holds the task ledger and principal keys. Separate the agent, worker and reviewer roles. |
| Worker | `furcate-hosted -worker east.json` | Receives its own worker key and only the local permissions required for its tasks. |
| Monitor | [Observer credential](#read-only-monitoring) | Reads capacity or one agent's progress without permission to run work. |

For a first run, [build and test](#build-and-test) on one machine. For a Spark already running Tenzro, keep that installation and start the gateway against its existing endpoint. Add a worker only if the Spark should accept tasks. Use numeric loopback at each end of an authenticated tunnel when the controller and worker are on different machines. Each worker needs its own local controller address.

Use [fast or reasoning mode](#fast-and-reasoning-modes) for inference and [Tenzro settlement](#tenzro-settlement) only with an authorized payer. Use the same channel and route for a session. An uncertain outcome requires reconciliation before resubmission.

## Count capacity once

Use one gateway per trust domain and one machine limit per physical host.
Give all providers sharing that hardware the same `machine_id` and
`machine_slots`. The gateway counts their slots against one ceiling,
including a Praecise advisor alongside another provider. Reserve capacity
separately across independent gateways. A second alias grants no extra RAM.

The gateway rejects repeated backend sockets after normalizing host case,
numeric addresses and ports. It compares local Praecise plans by file
contents at startup, so a link or byte-for-byte copy cannot launch another
controller. Distinct DNS names and edited plans can still describe the
same device. Check the operator inventory and reserve each intentional
replica once. Keep the existing provider when it already serves the weights.

Furcate owns site admission and shared limits. Praecise owns inference
placement inside the approved pool. A management console can read scoped
measurements. Worker principals, model aliases and observer credentials
do not create site admissions.

## Connect a local Tenzro server

Create two separate credentials. Store a randomly generated bridge token in an owner-only file and provision an authorized Tenzro identity through your normal operator process. Do not copy tokens into JSON or command lines. On Linux or macOS you can generate the bridge token with `(umask 077; openssl rand -hex 32 > bridge.token)` in a new private directory. On Windows use the same file format under your user profile with permissions restricted to your account.

Save this as `gateway.json`. The two-agent smoke test uses this example with temporary credentials and a synthetic local catalog. File paths are relative to the process working directory. Use an existing upstream key file or an authorized bearer token. Both token files must contain at least 32 non-whitespace characters.

```json
{
  "listen": "127.0.0.1:17865",
  "model": "local",
  "token_file": "bridge.token",
  "backends": [
    {
      "url": "http://127.0.0.1:8545",
      "tenzro_model": "minicpm5-15b-a2.5b",
      "slots": 1,
      "auth": "tenzro-key",
      "token_file": "upstream.token"
    }
  ]
}
```

* `auth` selects `tenzro-key` (X-Tenzro-Api-Key) or `bearer` (Authorization). For an existing local DPoP sign-in, use `"auth":"tenzro-session"`, specify `"tenzro_cli"` as the absolute path of a trusted CLI and remove the backend token_file. The gateway reads the current user's ~/.tenzro/config.json and asks that CLI for a fresh proof for each inference request. The unexpired session must be bound to the exact loopback origin. Keep the identity and CLI on the model machine. Tunnel the gateway port to a remote caller. Sign in or renew separately.
* `tenzro_model` selects an exact model_id or record id. Only online text input/output models match. Ambiguity blocks the entire backend. The server-specific id is sent upstream. To use a standard OpenAI-compatible endpoint, omit tenzro_model and use a model name the server accepts.
* Check the configuration with `furcate-hosted -config gateway.json -check`. One GET /v1/models per Tenzro backend resolves its model at startup. This verifies discovery only. Restart after credential changes. Enable refresh below for changing catalogs. Do not interpret discovery as permission to infer.
* Start with `furcate-hosted -config gateway.json`. Set FURCATE_ADVISOR_ADDR=127.0.0.1:17865, FURCATE_ADVISOR_MODEL=local and FURCATE_ADVISOR_TOKEN_FILE to the absolute path of bridge.token for the Enterprise site process. The advisor sends telemetry in prompts, so add only endpoints approved for those data.

## Use the LAN

Place the bridge on the caller's machine. Add backend entries for the same model with HTTPS origins, trusted certificates and per-server tokens. For a loopback-only Tenzro service, use an authorized SSH tunnel, for example `ssh -N -L 127.0.0.1:18545:127.0.0.1:8545 user@host`, then configure http://127.0.0.1:18545. Connections to non-loopback HTTP destinations are refused. No automatic LAN discovery, background polling, proxy inheritance, redirects or cross-backend replay.

Authenticate each local request with the appropriate gateway bearer. See [read-only monitoring](#read-only-monitoring) for dashboard access. GET /v1/models lists the alias. GET /v1/capabilities shows architecture and available slots, which describe local scheduling capacity, not GPU health. POST /v1/chat/completions supports text messages, max_tokens from 1 to 4096 within the upstream limit, temperature, stream=false and chat_template_kwargs.enable_thinking. Requests and replies are capped at 2 MiB. A full pool returns 503. A failed upstream returns 502. Transport, quota, identity, malformed reply and server failures cool down the affected worker for 10 seconds. Other workers can handle subsequent requests.

## Praecise Cluster

[Cluster Community and the commercial advisor](https://github.com/Praecise/praecise-engine/blob/main/docs/editions.md)
use the version 1 text protocol. The example below uses Community. For a managed
pool, select the approved `praecise-cluster-managed` binary and provision
`PLAN.policy.json` beside `PLAN` on the gateway host. Keep the same machine
limits and worker allowlist. Check the managed plan before gateway startup.
A missing or mismatched policy should stop dispatch. Never automatically
switch editions after a refusal.

Use this optional backend for a local GGUF instruct model or a separately
approved group of inference workers. The gateway authenticates the
request, checks site admission and reserves a shared machine slot.
[Praecise Cluster](https://github.com/Praecise/praecise-engine/tree/main/praecise-cluster)
selects an eligible worker and Praecise Engine runs inference. Existing
HTTP providers continue to work independently. If a model is already
served by another provider, keep that binding unless you have budgeted
a second copy of the weights.

Install a matching controller and worker. Prepare the operator-owned
[plan and profiles](https://github.com/Praecise/praecise-engine/blob/main/praecise-cluster/README.md).
Use a distinct public alias and a separate plan for this backend. The example
uses the local slot of the Engine guide. Replace paths and limits for the site.

```json
{
  "listen":"127.0.0.1:9111", "model":"advisor", "token_file":"gateway.token",
  "observer_token_file":"observer.token",
  "backends":[{
    "machine_id":"workstation", "machine_slots":1, "slots":1,
    "praecise":{
      "binary":"/opt/inference/praecise-cluster", "plan":"/opt/inference/plan.json",
      "alias":"advisor", "model":"demo", "allowed_nodes":["local"],
      "max_output_tokens":384, "deadline_ms":15000,
      "require_signed":false, "allow_remote":false
    }
  }]
}
```

Use distinct gateway and observer tokens as described above. Keep the
binary, plan and credentials writable only by trusted operators. Run
`furcate-hosted -config gateway.json -check`. The controller quotes a
synthetic one-token request without loading a model. This verifies plan
admission. To check worker readiness, start the gateway without `-check`.
The first admitted completion loads the model. Repeated requests reuse
the controller until shutdown or a transport failure.

Send one user message to the authenticated `POST /v1/chat/completions`
route. Use Fast, no streaming, and omit temperature or set it to zero.
Reasoning mode, settlement and multi-turn history are unsupported on this
backend. The gateway returns only the public alias and assistant answer.
`GET /v1/compute` reports the configured policy and, after success, the
last backend type, estimated and measured milliseconds and signature
status. These values describe one successful request. An available
entry means the backend is configured. Test worker readiness separately
with the [local integration check](https://github.com/Praecise/praecise-engine/blob/main/docs/site-inference.md#local-integration-check).

A backend occupies one gateway slot. Give every provider sharing the same
hardware the same machine ID and ceiling. The site operator must also
reserve the corresponding resources on each remote host. The pipe adapter
does not acquire remote GPU leases or enrol machines. To authorize SSH,
pin worker keys in the plan, configure `PRAECISE_REMOTE_ALLOW` for the
gateway, and enable both `allow_remote` and `require_signed`. A direct
gateway client must additionally send `"praecise_remote":true` for that
request. The default is local only. An unavailable route fails without
switching providers. The maximum gateway deadline is 75 seconds.

## Build and test

From the `hosted` directory, use Go 1.27.5 for release builds (the module requires at least 1.26) and Python 3. The smoke test starts temporary loopback replicas, a controller and two workers, checks that both workers contributed, then stops the processes. It needs no model account or wallet.

**Linux and macOS**

```sh
go test ./...
go vet ./...
go build -o furcate-hosted .
python3 smoke.py ./furcate-hosted
```

**Windows PowerShell**

```powershell
go test ./...
go vet ./...
go build -o furcate-hosted.exe .
py -3 smoke.py .\furcate-hosted.exe
```

Look for `PASS controller and two workers` and `PASS operator and two agents with a simulated catalog planner`. If Python is installed without the Windows launcher, use `python` in place of `py -3`. In subsequent commands, invoke the local binary as `./furcate-hosted` or `.\furcate-hosted.exe` unless it is on PATH.

Run `go test -race ./...` on a supported development host. On a Mac with shasum installed, `sh build.sh` builds unsigned amd64 and arm64 binaries for all three systems. Run `(cd dist && shasum -a 256 -c SHA256SUMS)` to check the output against the local manifest.

## Private Tenzro and Ipnops routing

Use one instance per trust domain. All callers share the configured upstream identities. Restrict credentials to those models, pools and budgets. Use separate processes and keys for different tenants. A multi-model configuration looks like this.

```json
{
  "listen":"127.0.0.1:17865",
  "model":"local",
  "token_file":"bridge.token",
  "backends":[
    {
      "url":"http://127.0.0.1:8545",
      "auth":"tenzro-key",
      "token_file":"tenzro.token",
      "tenzro_models":{"local":"minicpm5-15b-a2.5b","muse":"muse-glimmer-1.5-30b"},
      "slots":1
    },
    {
      "url":"https://compute.example.invalid",
      "token_file":"ipnops.token",
      "ipnops_models":{"studio":"project-chat"},
      "ipnops_pool":"pool_example",
      "kinds":["tenzro.chat","tenzro.embed"],
      "worker_inventory":true,
      "slots":2
    }
  ]
}
```

Replace the example hostname and identifiers. Use an Ipnops project bearer key. Project chat models come from /endpoint/models, text calls go to /endpoint/chat/completions. A pool can be configured without ipnops_models. Set worker_inventory only with worker-list permission.

GET /v1/compute reads fresh capacity on demand. Backend numbers are zero-based configuration positions. Tenzro load is matched by endpoint and model against local providers on the first tenzro_listProviders page. No gossip URLs are followed. Ipnops /kinds is filtered to the configured pool and kinds. Optional /pools/{id}/workers returns resources and ready models for those kinds from live workers, excluding revoked or draining machines. Hostnames, account details and signed output links stay upstream.

GET /v1/models lists approved aliases. Configure the same alias only on interchangeable replicas. The router picks the lowest occupied fraction, rotating ties. Slots are shared across aliases on each backend. Provider load is advisory and does not change local limits. By default a catalog failure blocks startup and mappings stay fixed until restart.

### Recovering private model routes

Set `"catalog_refresh_seconds":60` at the gateway root to recheck Tenzro and Ipnops catalogs on demand. The range is 5 to 3600 seconds. Zero disables refresh. An authenticated inventory read or chat for the relevant alias triggers a due check. No background loop runs. A refresh batch has a five-second deadline. While a mapping is expired, only an interchangeable healthy backend can take new work. Missing or ambiguous targets remove that backend's mappings until a later successful check. Existing requests keep their original binding. An unavailable configured alias returns 503. Check `unavailable_catalogs` on GET /v1/capabilities.

With refresh enabled, set `"allow_partial_start":true` to tolerate a failed catalog when at least one other model is mapped. Static OpenAI routes count as mapped without a health check. `-check` still requires every catalog. Configuration errors remain fatal. A catalog check never replays inference, jobs or payments.

When several backend URLs serve the same hardware, set matching `"machine_id":"rack7"` and `"machine_slots":2` on each backend. The gateway applies both the shared ceiling and each backend's own slots. The machine ID stays local. The limit covers chat across this gateway process. Separate gateway instances, Ipnops jobs and direct traffic require independent capacity controls. Do not sum providers’ hardware reports as unique machines.

## Optional Ipnops jobs

Job submission is disabled by default. Add `"job_route":"studio"` and `"max_job_seconds":60` to an Ipnops backend with an explicit private pool and approved kinds. A primary gateway credential can request work under the configured upstream identity. An observer credential permits job status reads only. Enforce scope and budget upstream too.

POST /v1/jobs/studio accepts kind, idempotency_key, max_seconds, params and inputs. Use a unique key across the upstream account, 1–100 letters, digits, underscores or hyphens. Ipnops validates job parameters and machine eligibility. On ambiguous failure check upstream before reusing the same key. No automatic retries. GET /v1/jobs/studio/{id} returns job state. To authorize cancellation separately set `"allow_job_cancel":true`. POST /v1/jobs/studio/{id}/cancel checks the current pool, kind and id first. Any caller with the gateway key can then cancel matching jobs, including those submitted elsewhere under that account. Results remain at Ipnops. This uses the Ipnops queue independently of the Enterprise job book.

## Fast and reasoning modes

On POST /v1/chat/completions set `"mode":"fast"` or `"mode":"reasoning"`. An optional `reasoning_effort` of low, medium, high or xhigh implies reasoning. A conflicting enable_thinking or fast setting is rejected. With neither option, the existing chat_template_kwargs.enable_thinking setting applies, defaulting to false. These are generation requests. Models with intrinsic reasoning may ignore the toggle. Only final text is returned. Set a sufficient max_tokens within the discovered model limit. The gateway caps it at 4096.

## Tenzro settlement

This is optional and separate from account sign-in. Configure a unique `"settlement_route":"lab"` on a Tenzro backend. Without a settlement object, requests continue through the OpenAI-compatible endpoint. With settlement, the gateway sends one tenzro_chat JSON-RPC call to the named backend. A busy or mismatched route fails without fallback. A system message must appear first and only once.

Add one of the following objects to the **chat request**, replacing the placeholder with a valid signed object from the caller's Tenzro wallet. Never put a private key, reusable voucher, or wallet secret into a worker plan or gateway configuration.

| Mode | Request field | Meaning |
|---|---|---|
| Per request | `"settlement":{"route":"lab","mode":"per_request","payment":{...}}` | Provide Tenzro's payer, unique payment_id and signed authorization covering a ceiling and payee. |
| Session | `"settlement":{"route":"lab","mode":"session","channel_voucher":{...}}` | Open and fund an escrow channel separately. Supply the next signed cumulative voucher for each turn. Serialize advances per escrow. Tenzro accepts the channel payment and can redeem the highest voucher on close. |

Furcate passes through the signed JSON. Tenzro validates authorization and replay. Furcate never opens, signs, funds, closes, claims or refunds a channel. Keep one channel on one route. Check the returned settlement status. Ledger pending requires reconciliation using tx_hash. Channel settled indicates an accepted voucher, with reference and amount_wei. It does not confirm final redemption. not_applicable means no settlement was applied. A lost response can still mean a debit. Reconcile with Tenzro before resubmitting. The typed worker never submits payment material. Use the authenticated gateway directly for wallet-authorized requests.

## Coordinate agents

Choose the interface that matches the work.

| Goal | Interface | Who holds authority |
|---|---|---|
| Ask workers to exchange findings and run approved checks | [Session client](AGENTS-GUIDE.md#operate-a-session) | Dedicated team principal and participating workers |
| Submit a specific task with fixed parameters and dependencies | Task API below | Regular agent and any required reviewer |
| Inspect progress without starting work | [Read-only monitoring](#read-only-monitoring) | Observer attached to one principal |

A team principal cannot submit ordinary tasks. The examples below use a regular task principal.

Keep each file below in a private working directory. Generate a different random token per principal. Only distribute that principal's own token. Use synchronized clocks. Bind the controller to loopback and use an authenticated tunnel or an HTTPS reverse proxy with client access controls to reach it remotely. The example runs on one host. Replace the listener and paths as appropriate.

Save as controller.json and run `furcate-hosted -controller controller.json`.

```json
{
  "site":"lab","listen":"127.0.0.1:17866","database":"lab.db",
  "principals":[
    {"name":"planner","role":"agent","max_active":8,"token_budget":32768,"token_file":"plan.token","skills":["sum","infer","probe","restore"],"targets":["local","catalog"]},
    {"name":"east","role":"worker","token_file":"east.token","skills":["sum","infer","probe","restore"],"targets":["local","catalog"]},
    {"name":"west","role":"worker","token_file":"west.token","skills":["sum"]},
    {"name":"ops","role":"approver","token_file":"ops.token","skills":["restore","infer"],"targets":["catalog","local"]}
  ]
}
```

Save as east.json and run `furcate-hosted -worker east.json`. Remove models, gateway and gateway_token_file to disable inference. The health endpoint must be numeric loopback. Omitting unit enables probing without startup privileges.

```json
{
  "site":"lab","name":"east","token_file":"east.token",
  "controllers":["http://127.0.0.1:17866"],"sum":true,
  "models":["local"],"gateway":"http://127.0.0.1:17865","gateway_token_file":"bridge.token",
  "services":{"catalog":{"health":"http://127.0.0.1:9040/health"}}
}
```

For west.json keep only site, controllers and sum. Set name to west and token_file to west.token. Run it with the same worker flag. Workers make outbound long-poll requests and rotate controllers on transport failure. An idle request waits up to nine seconds.

POST /v1/tasks with the planner bearer, a unique id and a Unix deadline within 24 hours. Examples use Python dictionaries, with `end = int(time.time()) + 300`. Submit in order.

```python
{"id":"reduce","agents":["east","west"],"kind":"sum","values":[1,2,3,4],"deadline":end}
{"id":"review","after":"reduce","agents":["east"],"kind":"infer","target":"local","prompts":["List two checks for a saturated service."],"mode":"reasoning","reasoning_effort":"low","max_tokens":768,"deadline":end}
{"id":"inspect","agents":["east"],"kind":"probe","target":"catalog","deadline":end}
{"id":"recover","after":"inspect","on_probe_failure":True,"agents":["east"],"kind":"restore","target":"catalog","deadline":end}
```

* GET /v1/tasks/{id} returns state, event history and receipts to the author and scoped reviewers. A repeated identical submission returns the existing task while retained. A conflicting id returns 409. Choose new ids forever. Prompts and outputs are stored in the ledger. Protect the volume and backups accordingly.
* A plan names up to 16 workers. Each starts with one shard. After 12 seconds other named workers may take unclaimed work, including prompts. Use only interchangeable workers within the same trust domain. A sum is recomputed by the controller. An infer task has one prompt per shard, each bounded to 4096 bytes of input and 4096 bytes of output. Default output budgets are 384 tokens for fast and 1024 for reasoning. Model output never becomes a command.
* An after dependency gates execution without forwarding previous output. The same author must own both tasks. Depth is limited to 16. A failed or cancelled dependency cancels descendants. A conditional restore requires a failed probe receipt on the same worker and target. Timeout alone cannot trigger it.
* POST /v1/tasks/{id}/approve with the separate ops bearer releases a restore. A worker must independently map the service name to a local unit. Linux uses systemd user services ending in .service, macOS uses the user's launchd GUI label, Windows uses the SCM service name and current account permissions. Use a disposable service for validation. A healthy endpoint requires no action. Only a proven stopped service is eligible. Failed health checks trigger a stop and verification attempt. Service manager races, process loss or timeouts can leave the outcome uncertain. Do not use for critical services.
* POST /v1/tasks/{id}/cancel fences outstanding pure work and cancels pending tasks. Running inference and recovery return 409 because external effects may already be underway. Workers authenticate assignment receipts with a shared-key MAC. This proves key possession only. Pure work has up to three 30-second attempts. Lost inference or restoration leases become uncertain and require investigation. Inference leases last up to 100 seconds. A reviewer can POST /v1/tasks/{id}/resolve with `{"reference":"ticket-42"}` after inspecting the real effect and waiting for outstanding leases. This records failure and releases the restore lock. It never certifies success or automatically retries.
* The optional max_active limits concurrent plans for an agent. token_budget reserves maximum output tokens across every prompt of every retained plan, including failed, cancelled and uncertain tasks. An exhausted budget returns 429. Zero or omitted disables each limit. These are output caps, separate from wallet or input costs.
* Inference and recovery workers require a single-use confirmation committed by the controller before acting. A policy change loaded before confirmation can prevent execution. Upgrade controllers and workers together. Older workers cannot provide this check.
* Policy is read at process start. Restart all controllers with the same policy for changes. Work already granted can run until its deadline. Keep the worker's local allowlist narrow.

## Controller storage and failover

A database path uses exclusive local bbolt storage. For multiple controllers **replace** database with `"etcd":["https://a.example:2379","https://b.example:2379","https://c.example:2379"],"etcd_token_file":"etcd.token"`. Restrict access to /furcate/v1/lab/tasks for this site and provide a valid etcd authorization token. Use separate failure domains and identical policy, site and credentials on each controller. HTTP is accepted only for loopback. Use private isolated systems even for loopback etcd. Workers list all controller origins in preference order.

The task ledger is a single bounded record. Updates compare the committed modification revision. Loss of quorum fails closed. Admission reserves room for results and returns 507 when full. Total stored size is at most 768 KiB per site, suitable for small deployments. Terminal tasks age out on access one day after the deadline, except unresolved cases. Export receipts separately for long-term auditing. This ledger covers hosted tasks only. Enterprise orders, enrollment, placement and the Ipnops queue remain separate.

Run `python3 quorum.py ./furcate-hosted /path/to/etcd` on an isolated development machine with etcdctl next to etcd. The test starts three temporary loopback replicas and two controllers, stops a controller and the elected leader, checks workers and minority refusal, then restores quorum and verifies recovery. It never connects to a configured production cluster.

## Read-only monitoring

For a team, use `GET /v1/sessions/{id}` with the observer for that team.
The session summary omits conversation text and numeric sums. Give the
operator a separate primary credential for follow-ups and cancellation.

Set an optional `observer_token_file` alongside the gateway's `token_file` and another on each controller principal with role `agent` that needs a dashboard. Generate independent random credentials using the same file rules as for primary keys. Never share them between roles, gateways or tenants. Reload every replica after rotation. Keep the primary files off dashboards. Omit the observer setting to disable access.

The gateway observer may read capabilities, model aliases, capacity and job status for its trust domain. A controller observer sees only its agent's progress, placement, receipt outcomes and completed totals. It cannot read prompts, values, generated text, receipt authenticators or logs. Neither observer can submit work, cancel, approve or use inference. A successful observer read sets the response header `X-Furcate-Access: observe`. A dashboard must reject data without this marker. Preserve it across the authenticated tunnel.

To put text workers behind an inference policy proxy, point each worker's gateway at the proxy on numeric loopback. Provision each worker with its own proxy key. Give only the proxy the gateway's primary key and isolate the gateway listener from worker accounts. Keep settlement credentials outside worker and dashboard traffic.


### Revoking a local credential

Remove or atomically replace the affected token file on every controller or gateway replica. Gateway callers, controller principals and observers must still match the key loaded at startup. A missing, changed or unreadable key denies access. Restart with the updated configuration to admit the replacement. Use distinct files for observers and operators. Revoke each separately.

Controllers recheck the author and any required reviewer before granting a lease and again at confirmation. A worker also needs its current credential to confirm or report. Revoking a key cannot recall a confirmed external effect. Inspect uncertain outcomes before authorizing more work. This file check does not distribute key updates, revoke upstream sessions or remove existing orders. Cancel queued orders before reusing a principal name.

## Workers that change networks

Keep the controller's usual `listen` on numeric loopback. For workers on a private tailnet, add an optional listener to the controller configuration.

```json
{
  "worker_listener": {
    "listen": "100.64.10.1:17868",
    "ca_file": "cluster-ca.pem",
    "cert_file": "hub.pem",
    "key_file": "hub.key"
  }
}
```

Set the worker's controller list and TLS files together.

```json
{
  "controllers": ["https://100.64.10.1:17868"],
  "cluster_tls": {
    "ca_file": "cluster-ca.pem",
    "cert_file": "east.pem",
    "key_file": "east.key"
  }
}
```

Use a dedicated private CA. Give the controller a server certificate with its stable tailnet address as an IP SAN. Give each worker a separate client certificate with exactly one DNS SAN equal to its worker name, such as `east`. Keep private keys local to the corresponding machines and outside source control. The worker also needs its own matching controller bearer. Revoke a lost device by removing its bearer file at the controller, then rotate its certificate and token before readmission. Monitor certificate expiration and restart the affected services after renewal.

The extra socket accepts TLS 1.3 worker claims, confirmations and receipts only. Keep the primary API and gateway on loopback. Limit tailnet access to enrolled devices. Workers reconnect outbound after network changes. Their addresses can change independently of the configured controller address. If the controller is offline, work pauses. Inspect uncertain effects before issuing another order. There is no fallback to a LAN address or plaintext.

## Respect the native scheduler

When a native Furcate node shares a host with a gateway or worker, set `"node_health":"http://127.0.0.1:7616/healthz"` in **both** role files. The check is optional on a standalone hosted installation. Only a numeric loopback URL with the exact path is allowed. The endpoint must return `state` equal to `active` and `accepts_work` equal to true. Unreachable or malformed health responses close admission.

A closed gateway advertises zero free slots and no selectable aliases. Inventory, job status and authorized cancellation remain available. A closed worker waits 30 seconds between local checks and takes no new work. It checks again after a waiting claim returns. Existing effects can still finish. This setting never clears a native cordon or changes a thermal threshold. Inspect the node before returning it to service.
