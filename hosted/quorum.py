"""Local failure injection for the hosted task ledger. Uses throwaway loopback replicas."""

import contextlib
import json
import os
import pathlib as pl
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time
import urllib.error as err
import urllib.request as http

if len(sys.argv) != 3 or not __debug__:
    raise SystemExit(
        "usage: python3 quorum.py HOSTED_BINARY ETCD_BINARY (etcdctl in same directory)"
    )
bin, etcd = [pl.Path(name).resolve(strict=True) for name in sys.argv[1:]]


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return "127.0.0.1:%s" % s.getsockname()[1]


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(7)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def call(i, path, who="agent", data=None):
    h = {"Authorization": "Bearer " + keys[who], "Content-Type": "application/json"}
    req = http.Request(
        "http://" + addresses[i] + "/v1/" + path,
        data=None if data is None else json.dumps(data).encode(),
        headers=h,
    )
    with http.build_opener(http.ProxyHandler({})).open(req, timeout=18) as res:
        return json.load(res) if res.status != 204 else None


def task(name, agents, kind="sum", **args):
    return dict(
        id=name, kind=kind, agents=agents, deadline=int(time.time()) + 150, **args
    )


def run(*a, **kw):
    p = sp.Popen(a, **kw)
    stack.callback(stop, p)
    return p


def submit(i, t):
    return call(i, "tasks", data=t)


def waitjob(i, name):
    for delay in (0.6, 2, 4, 6, 9, 10, 12):
        time.sleep(delay)
        j = call(i, "tasks/" + name)
        if j["state"] not in ["queued", "running"]:
            return j
    raise Exception(j["events"])


with contextlib.ExitStack() as stack:
    old = os.getcwd()
    os.chdir(stack.enter_context(tempfile.TemporaryDirectory()))
    stack.callback(os.chdir, old)
    os.umask(0o077)
    urls = ["http://" + port() for _ in range(3)]
    peers = ["http://" + port() for _ in range(3)]
    addresses = [port(), port()]
    members = []
    cluster = ",".join("n%d=%s" % (i, p) for i, p in enumerate(peers))
    for i, u in enumerate(urls):
        members.append(
            run(
                etcd,
                "--name",
                "n%d" % i,
                "--data-dir",
                "data%d" % i,
                "--listen-client-urls",
                u,
                "--advertise-client-urls",
                u,
                "--listen-peer-urls",
                peers[i],
                "--initial-advertise-peer-urls",
                peers[i],
                "--initial-cluster",
                cluster,
                "--log-level",
                "error",
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
        )
    keys = {
        name: secrets.token_hex(32) for name in ["agent", "alpha", "beta", "approver"]
    }
    people = []
    for name, key in keys.items():
        pl.Path(name + ".key").write_text(key)
        people.append(
            dict(
                name=name,
                role=name if name in ["agent", "approver"] else "worker",
                token_file=name + ".key",
                skills=["sum", "infer", "probe", "restore"],
                targets=["local", "muse", "health"],
            )
        )
    gateways = []
    for i, addr in enumerate(addresses):
        f = "cfg%d.json" % i
        pl.Path(f).write_text(
            json.dumps(dict(listen=addr, site="lab", etcd=urls, principals=people))
        )
        gateways.append(run(bin, "-controller", f))
    time.sleep(2.5)

    def status():
        return json.loads(
            sp.check_output(
                [
                    etcd.parent / "etcdctl",
                    "--endpoints=" + ",".join(urls),
                    "endpoint",
                    "status",
                    "-w",
                    "json",
                ]
            )
        )

    info = status()
    leader = next(
        i
        for i, s in enumerate(info)
        if s["Status"]["leader"] == s["Status"]["header"]["member_id"]
    )
    print("three members, elected leader", leader, flush=True)
    a = task("survive", ["alpha", "beta"], values=[1, 2, 3, 4])
    assert submit(0, a)["state"] == "queued"
    assert call(1, "tasks/survive")["plan"] == a
    stop(gateways[0])
    stop(members[leader])
    time.sleep(2)
    assert submit(1, a)["state"] == "queued"
    print("controller and etcd leader stopped, committed state recovered", flush=True)
    gateway = "http://" + addresses[1]

    def worker(name):
        cfg = dict(
            site="lab",
            name=name,
            controllers=["http://" + addresses[0], gateway],
            token_file=name + ".key",
            sum=True,
        )
        pl.Path(name + ".json").write_text(json.dumps(cfg))
        return run(bin, "-worker", name + ".json")

    worker("alpha")
    worker("beta")
    j = waitjob(1, "survive")
    assert (
        j["sum"] == 10
        and j["state"] == "completed"
        and {x["owner"] for x in j["shards"]} == {"alpha", "beta"}
    ), j
    print("two workers returned signed shards, sum", j["sum"], flush=True)
    stop(members[(leader + 1) % 3])
    try:
        submit(1, task("deny", ["alpha"], values=[1]))
        raise Exception("minority accepted")
    except err.HTTPError as ex:
        assert ex.code == 503
    print("minority correctly refused write", flush=True)

    # Recover a majority with one node's original record intact.
    run(*members[leader].args, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    time.sleep(3)
    assert call(1, "tasks/survive")["sum"] == 10
    assert submit(1, task("heal", ["alpha"], values=[3]))["state"] == "queued"
    print("rejoined majority recovered results and accepted a write")
