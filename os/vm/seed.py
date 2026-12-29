"""Build a NoCloud seed for a new Ubuntu VM. Needs pycdlib."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import pycdlib

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("bin", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--arch", choices=("arm64","amd64"), required=True)
parser.add_argument("--ssh-public-key", type=Path)
parser.add_argument("--bridge",type=Path,required=True,help="Linux furcate-hosted binary for this architecture")
parser.add_argument("--smoke", action="store_true", help="Power down the test VM after first-boot checks")
args = parser.parse_args()
if args.output.exists():
    parser.error("output already exists")
files = [(args.bin / name, name) for name in ("furcated","furcatectl","furcate-console")]
files += [(args.bridge, "furcate-hosted"), (root / "hosted/smoke.py", "smoke.py")]
files += [(root / "deploy" / path, name) for path,name in [
    ("systemd/furcated.service","furcated.service"),
    ("sysusers/furcate.conf","account.conf"),
    ("tmpfiles/furcate-runtime.conf","runtime.conf")]]
assets = {name:path.read_bytes() for path,name in files}
for name in ("furcated","furcatectl","furcate-console","furcate-hosted"):
    header = assets[name][:20]
    if header[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(header[18:20],"little")!={"arm64":183,"amd64":62}[args.arch]:
        parser.error("wrong binary architecture for "+name)
assets["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest()+"  "+name+"\n" for name,data in assets.items()).encode()
install = """#!/bin/sh
set -eu
exec > /var/log/furcate-firstboot.log 2>&1
mkdir -p /run/furcate-media
mount -o ro,nosuid,nodev,noexec /dev/disk/by-label/cidata /run/furcate-media
cd /run/furcate-media
sha256sum -c SHA256SUMS
install -Dm755 furcated /usr/sbin/furcated
install -Dm755 furcate-hosted /usr/bin/furcate-hosted
install -Dm644 smoke.py /usr/share/furcate/hosted-smoke.py
install -Dm755 furcatectl /usr/bin/furcatectl
install -Dm755 furcate-console /usr/bin/furcate-console
install -Dm644 account.conf /etc/sysusers.d/furcate.conf
install -Dm644 runtime.conf /etc/tmpfiles.d/furcate-runtime.conf
install -Dm644 furcated.service /etc/systemd/system/furcated.service
cd /
umount /run/furcate-media
systemd-sysusers /etc/sysusers.d/furcate.conf
systemd-tmpfiles --create /etc/tmpfiles.d/furcate-runtime.conf
systemctl daemon-reload
/usr/sbin/furcated --version
echo FURCATE_INSTALLED
/usr/bin/furcate-hosted -info
echo "Awaiting enrollment. Configure identity before systemctl enable --now furcated."
"""
if args.smoke:
    install += """runuser -u furcate -- python3 /usr/share/furcate/hosted-smoke.py /usr/bin/furcate-hosted
echo FURCATE_VM_SMOKE_PASS
"""
data = {"ssh_pwauth":False, "disable_root":True, "write_files":[dict(path="/usr/local/sbin/furcate-firstboot",permissions="0755",content=install)],"runcmd":[["/usr/local/sbin/furcate-firstboot"]]}
if args.ssh_public_key:
    key = args.ssh_public_key.read_text().strip()
    if not key.startswith("ssh-ed25519 ") or "\n" in key:
        parser.error("expected a single Ed25519 public key")
    data["ssh_authorized_keys"]=[key]
if args.smoke:
    data["bootcmd"]=[["sh","-c","systemctl mask --runtime systemd-networkd-wait-online.service; systemctl stop --no-block systemd-networkd-wait-online.service"]]
    data["power_state"]={"mode":"poweroff","delay":"now","timeout":60}
    assets["network-config"]=b"version: 2\nethernets: {}\n"
assets["user-data"]=b"#cloud-config\n"+json.dumps(data).encode()+b"\n"
assets["meta-data"]=b"instance-id: furcate-dev-01\nlocal-hostname: furcate\n"
iso = pycdlib.PyCdlib()
iso.new(vol_ident="cidata",interchange_level=3,rock_ridge="1.09",joliet=3)
for index,(name,content) in enumerate(assets.items()):
    iso.add_fp(io.BytesIO(content),len(content),"/F%d.;1"%index,rr_name=name,joliet_path="/"+name)
iso.write(str(args.output))
iso.close()
