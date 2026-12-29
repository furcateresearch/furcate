# Standalone Ubuntu development VM

This is a NoCloud VM build of the open node. It uses a stock Ubuntu 26.04 server cloud disk and a second read-only seed disk. The seed contains the daemon, CLI, console, systemd service, hosted bridge and local smoke test. These are development artifacts. For signed Raspberry Pi images use the existing os/build.sh release process.

On a matching Linux builder, build the node with `cargo build --release --bin furcated --bin furcatectl --bin furcate-console`. Build the hosted bridge from hosted/ for the same architecture. Install pycdlib 1.23.0 in a Python environment. For example, from the repository root run

```sh
python3 os/vm/seed.py target/release seed.iso --arch arm64 \
  --bridge hosted/dist/furcate-hosted-linux-arm64 \
  --ssh-public-key "$HOME/.ssh/id_ed25519.pub"
```

Use a fresh writable copy of the matching verified Ubuntu cloud disk (at least 8 GiB virtual size), UEFI, 2 CPUs and 3 GiB RAM. Attach the seed as a read-only secondary disk on first boot. Do not mount it on an existing installation. Use a private VM network with console access. No default password or operator key is included. Supply your own public key when generating a seed for interactive use.

Check /var/log/furcate-firstboot.log. The node stays disabled pending operator enrollment. Provide the expected trust hardware and tools and follow the site's enrollment procedure before enabling furcated. Do not clone a disk after it has generated machine keys. The bridge can run independently under a regular account as described in hosted/README.md.

Use --smoke instead of --ssh-public-key for an isolated test. This mode exercises the installed bridge with local fixtures as the unprivileged furcate user and powers off. Require FURCATE_VM_SMOKE_PASS in the log. This proves first-boot installation and bridge behavior. It does not prove enrollment, GPU execution, hardware attestation or signed image updates.
