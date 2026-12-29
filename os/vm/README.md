# Standalone Ubuntu development VM

This is a NoCloud VM build of the open node. It uses a stock Ubuntu 26.04 server cloud disk and a second read-only seed disk. The seed contains the daemon, CLI, console, systemd service, hosted bridge and local smoke test. These are development artifacts. For signed Raspberry Pi images use the existing os/build.sh release process.

On a matching Linux builder, build the node with `cargo build --release --bin furcated --bin furcatectl --bin furcate-console`. Build the hosted bridge from hosted/ for the same architecture. Install pycdlib 1.23.0 in a Python environment. For example, from the repository root run

```sh
(cd hosted && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o dist/furcate-hosted-linux-arm64 .)
python3 os/vm/seed.py target/release seed.iso --arch arm64 \
  --bridge hosted/dist/furcate-hosted-linux-arm64 \
  --ssh-public-key "$HOME/.ssh/id_ed25519.pub"
```

Use a fresh writable copy of the matching verified Ubuntu cloud disk (at least 8 GiB virtual size), UEFI, 2 CPUs and 3 GiB RAM. Attach the seed as a read-only secondary disk on first boot. Do not mount it on an existing installation. Use a private VM network with console access. No default password or operator key is included. Supply your own public key when generating a seed for interactive use.

Check /var/log/furcate-firstboot.log. The node stays disabled pending operator enrollment. Provide the expected trust hardware and tools and follow the site's enrollment procedure before enabling furcated. Do not clone a disk after it has generated machine keys. The bridge can run independently under a regular account as described in hosted/README.md.

Use --smoke instead of --ssh-public-key for an isolated test. This mode exercises the installed bridge with local fixtures as the unprivileged furcate user and powers off. Require FURCATE_VM_SMOKE_PASS in the log. This proves first-boot installation and bridge behavior. It does not prove enrollment, GPU execution, hardware attestation or signed image updates.

## Select the right disk

| File | Attach as | Lifecycle |
|---|---|---|
| Writable Ubuntu cloud disk | Primary boot disk | Create a fresh copy for each machine. Match its CPU architecture to the node binaries. |
| `seed.iso` | Secondary, read-only NoCloud disk | Supply on first boot and detach after successful provisioning. |
| Smoke seed | Secondary disk on a separate disposable VM | Use `--smoke` with a fresh output name and inspect the first-boot log after power-off. |

The example targets arm64. For amd64 use a matching Linux builder and change the Go architecture, bridge filename and seed architecture together. For an existing installation, use the [hosted runtime](../../hosted/README.md) directly. A seed is installation data for cloud-init and cannot boot by itself.
