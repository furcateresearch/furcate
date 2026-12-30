# Coordinate nodes with one MiniCPM service

Use the hosted worker already on each participating machine. A single planner worker calls a local gateway on the model host. For example, a Mac mini can serve MiniCPM to the other nodes over the existing Furcate task channel. Only the gateway needs the provider credential. No participant needs another model copy or a new inbound port.

A session is a bounded conversation with a shared planner. The planner proposes one action on behalf of the active node. That worker can send a message, probe an approved local service, sum up to 32 integers or accept an answer. A delegation transfers the next turn. Both the sender and recipient must allow the peer and return authenticated receipts. The controller checks the result before continuing. Delegating back returns findings to a previous node. There is no shell, arbitrary URL, file access, service restart, paid settlement or permission to change cluster policy in this protocol.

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

Grant the controller's existing worker principal for mini skills `plan` and `infer` and target `planner`. Give east and west the `turn` skill and only the permitted tool skills and service targets. Use different principal names for normal orders and team operations.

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

Use the operator machine with an authenticated tunnel to the controller or run locally there. Save `{"controller":"http://127.0.0.1:9100","token_file":"ops.key"}` as client.json, adjusting the controller port. Run the same binary on macOS, Linux or Windows. PowerShell users can calculate the deadline with `[DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 900`.

```sh
deadline=$(($(date +%s) + 900))
echo 'Ask west to check app health and report back to east.' |
  furcate-hosted -session client.json start check_01 east "$deadline"
furcate-hosted -session client.json status check_01
```

Use a new opaque ID per session. A retry of the identical start returns its existing state. The goal and each message have a 384-byte limit. The controller persists events in its ledger. Only the latest context that fits a 4096-byte prompt goes to the shared planner. Treat all generated text as untrusted. A completed answer records node acceptance. Check tool outcomes for evidence. Only a successful receipt for the specified worker and service after the latest operator message can satisfy a required probe.

After completion, use the actual returned step number to send a follow-up. For example, if the step was 11, run the following command.

```sh
echo 'Check again and summarize the result.' | furcate-hosted -session client.json reply check_01 11
furcate-hosted -session client.json cancel check_01
```

Cancellation during inference waits for the outstanding result and prevents further actions. If the state is uncertain, an authorized reviewer must inspect the provider and reconcile last_task using the existing task resolution endpoint. No automatic retry occurs. A reconciled session ends as failed. Use a new ID for new work. Denied indicates a policy or decision failure. Limited indicates the turn, quota or storage limit. The controller supports up to eight members, twelve model calls and a deadline up to 30 minutes from submission. Replies share those limits. Retained inference reservations count against the author's budget. Normal records expire 24 hours after the deadline on subsequent activity. Unresolved uncertainty remains for review.

The operator client calls POST /v1/sessions, GET /v1/sessions/{id}, POST /v1/sessions/{id}/reply and POST /v1/sessions/{id}/cancel. Give monitoring software only the dedicated observer token. Its session view excludes goals, messages, private answers, numeric results and signatures. Use the existing Shield-protected Stacks network mapping for on-demand visibility.

## Verify without a model

Run `go test ./...` in hosted and `python3 smoke.py /path/to/furcate-hosted` after building. The smoke test starts temporary processes and a synthetic provider on loopback. It checks an acknowledged handoff, a mandatory probe and the return message. It does not validate real model quality or authorize a rollout.
