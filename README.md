# Furcate

Praecise LTD owns and develops Furcate. It maintains the open-source core and the Linux kernel integration for FurcateOS, the distribution for distributed computing. Furcate’s vision of owner-operated infrastructure informs [Public Protocol for Mobile](https://publicprotocol.org/mobile/). Public Protocol leads the project with Praecise and Rivier as development partners.

Rivier is an independent company and licensing partner of Praecise. Rivier owns and maintains its [Furcate Enterprise](https://furcate.rivier.ai/) distribution.

Furcate is an open-source operating system for running a private AI fleet or neocloud. Install the Linux system on dedicated machines, or run the hosted gateway, controller and workers on computers you already use. Local workloads can run without a cloud account.

This repository contains the Apache-2.0 edition. A site can range from a single computer to a rack of servers with small devices attached for sensing and actuation.

## Machine policy and inference

[Agent sessions](hosted/AGENTS-GUIDE.md) let workers exchange messages and
delegate approved checks through one shared MiniCPM planner. Each node
enforces its own permissions. The operator can inspect receipts, follow up
or cancel without exposing a remote shell.

Start with the [offline two-worker test](hosted/AGENTS-GUIDE.md#verify-without-a-model).
For a live session, [assign the planner and members](hosted/AGENTS-GUIDE.md#assign-a-team)
and [verify a round trip](hosted/AGENTS-GUIDE.md#verify-a-handoff).
If the model host changes networks, use the [private worker transport](hosted/README.md#workers-that-change-networks).
Keep the model endpoint local to that host.

Furcate manages site access, worker permissions and shared capacity.
An optional [Praecise Cluster backend](hosted/README.md#praecise-cluster)
chooses an inference worker within those limits. Praecise Engine executes
the model. The adapter is off by default. Existing provider connections
do not need a second model service.

Use [Cluster Community or the managed advisor](hosted/README.md#praecise-cluster)
for optional inference placement. The site retains control of admission,
credentials and shared machine capacity with either edition.

## Node upgrades

Before restarting a drained native agent, create an empty `maintenance.cordon` file in the node's configuration directory. The daemon checks for it before accepting work. Verify `maintenance_hold=true`, `state=cordoned` and `accepts_work=false` in the health response. A workload recovery or restore request cannot clear this startup hold. After the reason for the drain is resolved, remove the file and restart the agent during a safe window. Creating the file alone does not drain an already running node. Older binaries need a separate admission barrier.

On macOS the native agent reads the Darwin kernel, OS version, boot session, uptime and default IPv4 route through system tools. It counts shared root storage once. These observations describe host capacity. Accelerator capabilities come from each inference backend.

## Choose a deployment

| Starting point | First step | What to verify |
|---|---|---|
| Existing Mac, Windows PC or Linux host | [Build and test the hosted runtime](hosted/README.md#build-and-test) | Two temporary workers complete a reduction on loopback. |
| Machine already serving models, including a Linux Spark | [Configure the gateway](hosted/README.md#connect-a-local-tenzro-server) | Model aliases resolve against the intended provider. The existing OS and model service stay in place. |
| Private model and compute network | [Map Tenzro and Ipnops](hosted/README.md#private-tenzro-and-ipnops-routing), then [connect workers](hosted/README.md#coordinate-agents) | Review available capacity and verify the owner and result of each shard. |
| Fresh Linux VM | [Build a NoCloud seed](os/vm/README.md) | Verify first boot and enrol the node before starting the daemon. |

Hosted processes run as ordinary users. They can route inference, split supported tasks between workers, check health and recover explicitly configured services. The full node and its hardware identity have separate platform requirements. See [supported platforms](#supported-platforms) before choosing a build.

## Local AI, end to end

A private local-AI setup in Furcate has two kinds of machine.

- **A gateway.** A small Linux machine running Furcate OS. It pulls model weights, verifies them against the source digest before they run, and serves them on an OpenAI-compatible endpoint at an address the machine tells you. One gateway serves every local model and loads each on demand.
- **Leaves.** Microcontroller firmware for sensors and actuators. A leaf attaches to its gateway rather than joining a cluster. It signs its readings on the device that took them, so a measurement is attributable to the sensor and not to whatever was on the bus, and it can run small models of its own and hand harder cases to the gateway.

```
$ furcatectl model pull <model>      fetch weights, verified against the source
$ furcatectl model serve <model>     serve it here, OpenAI-compatible
$ furcatectl model endpoint          where to reach it
```

Nothing in this path depends on an outside service once the weights are on the machine.

## Status

What runs today on real hardware:

- **The gateway OS on a Raspberry Pi 5.** Furcate OS boots from an SD card or USB drive, with a read-only verified base. Furcate updates live as signed system extensions, with no reinstall. A tampered or unsigned update is refused, and a failed one rolls back.
- **Hardware identity.** The node key is generated inside the Pi's one-time-programmable memory and never leaves it.
- **Cells.** A gateway heads a cell under an operator's controller, joins the encrypted overlay with a key that lives only in memory, and is reachable by name.
- **The leaf.** On an ESP32 development board:
  - identity from the chip's own silicon fingerprint;
  - a signed, replay-protected link that refuses unknown keys;
  - models loaded at runtime from signed bundles;
  - signed updates that need two release keys, with automatic rollback.
- **Three node roles.** A sensing node measures, a micro processing node (a leaf) signs for the
  sensing node behind it, and a small processing node (a Raspberry Pi running Furcate) verifies
  everything the rung below it says; medium and large nodes sit above. Each rung checks the one
  below, and the roles are in [docs/leaf-tier.md](docs/leaf-tier.md). Worked pages: the
  [sensing node](crates/furcate-sense/docs/nicla-sense-me.md), the
  [XIAO ESP32-S3 leaf](docs/leaf-devices/xiao-esp32s3.md) and the
  [small processing node](crates/furcate-sense/docs/small-processing-node.md). These are tested in
  software; running the whole cascade on boards is in progress.

Built and tested in software, not yet run on boards or machines:

- **The physical command gate.** `crates/furcate-command` is the site-side gate for commands that a simulation platform proposes. A command carries a signature and is checked against the site's own limits; every decision, refusals included, is a signed receipt on the ledger chain. The only mode is shadow: the site records what it would do and does nothing, and a request to actuate is refused. Trajectory commands are gated chunk by chunk, with an advisory stop request. The wire format is in [docs/physical-command.md](docs/physical-command.md).
- **Keys that name their suite.** A key is written `ed25519:<hex>` or `p256:<hex>`, and the verifier takes the suite from the enrolled key, never from a signature.
- **Supported hardware.** [docs/leaf-devices/supported-hardware.md](docs/leaf-devices/supported-hardware.md) lists each part, its position in the cascade, the attestation class it earns and how far it is verified. The NVIDIA Jetson page, [docs/leaf-devices/jetson.md](docs/leaf-devices/jetson.md), is built from NVIDIA's documentation and has never been run on a Jetson.

In progress:

- **Local models served on the gateway.** The commands above exist; the guided path is being verified on the Pi.
- The leaf's Wi-Fi link to its gateway.
- The in-place A/B update of the base system on real boards.
- Accelerator (NPU) serving.

Status is updated as each piece is proven on hardware.

## What makes it different

- **Hardware-rooted identity.** A node's name is a public key produced by the machine's own root of trust and sealed to it. No registry issued it and none can revoke it.
- **Authority you hold.** Policy is a file you keep. Deny by default, and deny beats allow. Halting, powering down, isolating and erasing a machine are the operator's alone, over their own signing key. For a machine on a production line, the kill switch is an advisory stop request to that machine's safety-rated controller, never an emergency stop; the machine's own emergency stop must work without Furcate and without the network.
- **Claims you can read.** Everything that makes a trust claim (identity, attestation, policy, the ledger, the kill switch) is in this repository, and the default build compiles it alone.
- **Updates that cannot break a machine.** An update replaces a signed image; it never edits a machine. Identity, sealed keys and configuration sit outside anything an update carries, and a failed component rolls back on its own.

## What is here

| path | what it is |
|---|---|
| `crates/` | the system: node agent (`furcated`), operator CLI (`furcatectl`), console, identity, attestation, policy, ledger, kill switch, membership, transport, model serving |
| `os/` | the OS image recipe: base, board layers, system extensions, signed A/B releases, boot tests |
| `leaf/` | leaf firmware and its host side: identity, the signed link, on-device models, OTA, and the gateway that leaves attach to |
| `docs/` | decisions, interfaces and architecture; start at [docs/README.md](docs/README.md) |

## Supported platforms

The standalone OS is Linux-based. The [hosted gateway, controller and worker](hosted/README.md) run alongside an existing operating system. See also the [standalone development VM](os/vm/README.md).

| Layer | Platform | Status |
|---|---|---|
| Hosted gateway, controller and worker | macOS and Linux | ARM64 smoke-tested. Linux x86-64 smoke-tested on CI. macOS x86-64 cross-built |
| Hosted gateway, controller and worker | Windows | x86-64 gateway, controller and worker smoke-tested on Windows CI. ARM64 cross-built |
| Node daemon and CLI | Linux | Native node. Hardware features depend on host enrollment |
| Node daemon and CLI | macOS | Development build. Linux SSH session recording unavailable |
| Node daemon and CLI | Windows | No native full node in this release |
| Software | Furcate OS, Linux-based | Supported |
| Hardware | Servers and workstations: Dell, HPE, Cisco, Fujitsu | Supported |
| Hardware | Accelerator hosts: NVIDIA | Supported |
| Hardware | Edge boards: Raspberry Pi | Supported |
| Hardware | Embedded devices: ESP | Supported |
| Silicon | x86-64: Intel, AMD | Supported |
| Silicon | Arm (aarch64) | Supported |
| Silicon | Embedded microcontrollers: ESP | Supported |
| Hardware | Servers and workstations: HP Inc., Lenovo, Supermicro | On request |
| Hardware | Edge AI modules: NVIDIA; compute modules | On request |
| Silicon | Qualcomm, Rockchip, RISC-V | On request |

Other platforms: supported in a day. Tell us the hardware. Vendor and product names are trademarks of their respective owners, used to describe compatibility only; no endorsement or partnership is implied.

## Build

You need a recent stable Rust toolchain.

```
cargo build --release -p furcated -p furcatectl
cargo test --workspace
```

The OS image is built with mkosi; see `os/` for the board layers and `os/build.sh`. Leaf firmware builds with its vendor toolchain; see `leaf/README.md`.

## Furcate and Praecise

Praecise develops and stewards Furcate in the open. Rivier offers Furcate Enterprise and Rivier Stacks for production fleets. See [FURCATE-AND-PRAECISE.md](FURCATE-AND-PRAECISE.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE). How decisions are made: [GOVERNANCE.md](GOVERNANCE.md). How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md). Reporting a vulnerability: [SECURITY.md](SECURITY.md).
