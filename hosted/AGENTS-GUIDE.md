# Coordinate nodes with one MiniCPM service

Use the hosted worker already on each participating machine. A single planner worker calls a local gateway on the model host. For example, a Mac mini can serve MiniCPM to the other nodes over the existing Furcate task channel. Only the gateway needs the provider credential. No participant needs another model copy or a new inbound port.

A session is a bounded conversation with a shared planner. The planner proposes one action on behalf of the active node. That worker can send a message, probe an approved local service, sum up to 32 integers or accept an answer. A delegation transfers the next turn. Both the sender and recipient must allow the peer and return authenticated receipts. The controller checks the result before continuing. Delegating back returns findings to a previous node. There is no shell, arbitrary URL, file access, service restart, paid settlement or permission to change cluster policy in this protocol.

## Where each role runs

| Host | Role in this example | Network access |
|---|---|---|
| Control host | Stores the ledger and serves the operator API on loopback port 17866 | Accepts worker requests over the [private worker listener](README.md#workers-that-change-networks) or an authenticated tunnel |
| Model host `mini` | Runs the planner worker, gateway and one approved MiniCPM service | Worker contacts the controller. Gateway and model stay on loopback. |
| Members `east` and `west` | Exchange a delegated request and a result through the controller | Each worker contacts the controller and its own health endpoints |
| Operator | Runs `furcate-hosted -session` | Uses controller loopback locally or through an authenticated tunnel |

A worker can move between LANs while retaining its private network identity. Verify the controller's stable overlay address, certificate and worker credentials after the move. If the planner goes offline, the session cannot make progress until it reconnects within its deadline. No other model takes over.

## Before enabling

1. Keep sessions disabled until the chosen MiniCPM service exists, its model ID is approved, and native admission is open. Leave maintenance holds and reserve roles intact. This guide uses illustrative IDs, ports and paths.
2. Upgrade the gateway, workers and every controller replica together before configuring a team. Back up the private ledger first. Do not mix controller versions on the same ledger. A rollback to a version unaware of sessions requires draining sessions and restoring the matching backup.
3. Use [the existing gateway](README.md) on the model host. Set its alias to `planner`, use one slot and set `node_health` on both the gateway and each participating worker. Keep the controller and gateway on loopback. For separated networks use the worker listener with a stable overlay address, TLS client certificates and individual worker credentials as described in the [hosted guide](README.md). Never expose a model port or controller administrative routes on the public network.
4. Use a unique random token file per principal, a separate gateway token and a separate observer token. Keep the database, backups, prompts and credentials private. Never put secrets in session messages.

Run `furcate-hosted -config gateway.json -check` to validate discovery without sending a generation request. Set the exact same model ID on the team and planner worker. A catalog planner requires a matching online text catalog record, including its model_id and configured target. An alias alone cannot authorize inference. A local [Praecise Cluster](README.md#praecise-cluster) advisor can also provide the pinned model when it requires signed results and disallows remote execution. Give its alias at least 384 output tokens. Use one planner backend per alias. Planning always uses Fast mode, a single prompt, zero temperature and no settlement. These restrictions apply only to the planner.

## Assign a team

Add a dedicated principal to the existing controller's principals array. Set limits appropriate to the site. Here a successful service check on west is required for every answer. Omit required_probes for conversational use without mandatory checks.

```json
{
  "name":"operations","role":"agent","token_file":"ops.key","observer_token_file":"ops.observe",
  "max_active":1,"token_budget":3072,
  "skills":["turn","infer","probe","sum"],"targets":["planner","app"],
  "team":{
    "planner":"mini","alias":"planner","model":"minicpm5-15b-a2.5b",
    "members":["east","west"],"services":["app"],"turns":8,
    "required_probes":[{"worker":"west","service":"app"}]
  }
}
```

The following entries belong in the same controller `principals` array as `operations`. Merge permissions into the existing worker entries. Never duplicate a name or reuse a credential across principals. The reviewer can reconcile an uncertain inference on the planner alias. Keep that key separate from the operator.

```json
[
  {"name":"mini","role":"worker","token_file":"mini.key","skills":["plan","infer"],"targets":["planner"]},
  {"name":"east","role":"worker","token_file":"east.key","skills":["turn","sum","probe"],"targets":["app"]},
  {"name":"west","role":"worker","token_file":"west.key","skills":["turn","sum","probe"],"targets":["app"]},
  {"name":"review","role":"approver","token_file":"review.key","skills":["infer"],"targets":["planner"]}
]
```

On each worker, keep the existing `site`, `name`, `token_file` and `controllers` fields and the applicable transport settings. See [the base worker example](README.md#coordinate-agents). The following fragments describe additional fields. Match each worker's credential to its controller entry. Use separate principal names for normal orders and team operations.

On mini, add these fields to its worker configuration. The planner can also participate if explicitly granted member status, peers, membership and the turn skill.

```json
{
  "node_health":"http://127.0.0.1:7616/healthz",
  "gateway":"http://127.0.0.1:17865","gateway_token_file":"bridge.token",
  "models":["planner"],
  "teams":{"operations":{"alias":"planner","model":"minicpm5-15b-a2.5b"}}
}
```

On east, add the following fields. On west change the peer to east. Set each service to the intended loopback health endpoint. An absent permission at either end blocks work.

```json
{
  "node_health":"http://127.0.0.1:7616/healthz",
  "teams":{"operations":{"member":true,"peers":["west"]}},
  "sum":true,"services":{"app":{"health":"http://127.0.0.1:8080/health"}}
}
```

## Operate a session

Use the operator machine with an authenticated tunnel to the controller or run locally there. Save `{"controller":"http://127.0.0.1:17866","token_file":"ops.key"}` as client.json, adjusting the controller port. Run the same binary on macOS, Linux or Windows. Choose one of the following examples. Use a fresh ID for each new request and keep the original deadline when retrying the same request.

### macOS and Linux

```sh
deadline=$(($(date +%s) + 900))
echo 'Ask west to check app health and report back to east.' |
  furcate-hosted -session client.json start check_01 east "$deadline"
furcate-hosted -session client.json status check_01
```

### Windows PowerShell

```powershell
$deadline = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 900
'Ask west to check app health and report back to east.' |
  .\furcate-hosted.exe -session client.json start check_01 east $deadline
.\furcate-hosted.exe -session client.json status check_01
```

## Verify a handoff

Inspect the `events` array from the status command. For a round trip starting on east, look for this sequence. A planner may choose other allowed actions.

| Worker | Action | Evidence |
|---|---|---|
| east | start | The lead accepted the goal. |
| east | delegate | The sender approved a message to west. |
| west | receive | The recipient acknowledged the message from east. |
| west | probe | The local worker checked `app`. Verify `result` is `ok`. |
| west | delegate | The recipient sent findings back to east. |
| east | receive | The lead acknowledged the return. |
| east | finish | The lead accepted the answer. |

A send receipt alone does not prove delivery. The example policy requires the west probe for completion. It does not force the planner to send the answer back to east. Check both receipt pairs if the round trip matters.

Use a new opaque ID per session. A retry of the identical start returns its existing state. The goal and each message have a 384-byte limit. The controller persists events in its ledger. Only the latest context that fits a 4096-byte prompt goes to the shared planner. Treat all generated text as untrusted. A completed answer records node acceptance. Check tool outcomes for evidence. Only a successful receipt for the specified worker and service after the latest operator message can satisfy a required probe.

After completion, use the actual returned step number to send a follow-up. For example, if the step was 11, run the following command.

```sh
echo 'Check again and summarize the result.' | furcate-hosted -session client.json reply check_01 11
```

To stop a running session instead, use `furcate-hosted -session client.json cancel check_01`. Check status after cancellation.

## Resolve a stalled session

| State or response | Operator action |
|---|---|
| `running` | Check the pending worker, private route, health gate and remaining deadline. Keep maintenance holds in place. |
| `stopping` | Wait for the in-flight inference outcome. Cancellation blocks a new step. |
| `denied` | Check team policy, peer permissions, planner response format and any missing required probes. |
| `failed` | Check the deadline and worker receipts. A failed local action or a reconciled inference ends the session. |
| `limited`, HTTP 429 or 507 | Check the turn limit, active work, retained token reservations and [ledger capacity](README.md#controller-storage-and-failover). |
| HTTP 409 | Read status before resubmitting. Check ID reuse, the current step, deadline, available turns and unresolved inference. |
| `uncertain` | Stop new work for this team. Have a separate reviewer inspect the provider and reconcile the task below. |

Use the operator's `last_task` value for the uncertain inference. After inspecting the actual outcome and waiting for outstanding leases to expire, the reviewer can submit `POST /v1/tasks/{last_task}/resolve` with a reference such as `{"reference":"ticket-42"}`. Use the approver credential authorized for inference on that alias. Reconciliation records failure and never replays the request.

## Limits and retention

The controller supports up to eight members, twelve model calls and a deadline up to 30 minutes from submission. Replies share those limits. Retained inference reservations count against the author's budget. Normal records expire 24 hours after the deadline on subsequent activity. Unresolved uncertainty remains for review.

The operator client calls POST /v1/sessions, GET /v1/sessions/{id}, POST /v1/sessions/{id}/reply and POST /v1/sessions/{id}/cancel. Give monitoring software only the dedicated observer token. Its session view excludes goals, messages, private answers, numeric results and signatures. Use the existing Shield-protected Stacks network mapping for on-demand visibility.

## Verify without a model

From the `hosted` directory, use the Go version pinned in `go.mod` and a temporary output path. The following example is for macOS or Linux.

```sh
go test ./... && go vet ./...
workdir=$(mktemp -d)
go build -mod=readonly -trimpath -buildvcs=false -o "$workdir/furcate-hosted" .
python3 smoke.py "$workdir/furcate-hosted"
```

On Windows use the [PowerShell build instructions](README.md#build-and-test). Look for `PASS operator and two agents with a simulated catalog planner` in the output. The smoke test starts temporary processes and a synthetic provider on loopback. It checks an acknowledged handoff, a mandatory probe and the return message. It does not validate real model quality or authorize a rollout.
