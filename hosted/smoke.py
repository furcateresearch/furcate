"""Start the compiled worker on loopback. Use two fixtures or a local model."""
import argparse
import http.server
import json
import pathlib
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=pathlib.Path)
parser.add_argument("--model")
parser.add_argument("--local-port", type=int, default=8545)
args = parser.parse_args()
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        assert not self.headers.get("Authorization")
        json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"choices": [{"message": {"content": self.server.label}}]}).encode())


def check(root, urls):
    token = secrets.token_hex(32)
    (root / "token").write_text(token)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = "127.0.0.1:%d" % sock.getsockname()[1]
    model = args.model or "local"
    config = dict(listen=addr, token_file="token", model=model,
                  backends=[dict(url=u, slots=1) for u in urls])
    (root / "config.json").write_text(json.dumps(config))
    proc = subprocess.Popen([str(args.binary.resolve()), "-config", "config.json"], cwd=root)
    try:
        def request(path, data=None, key=token):
            req = urllib.request.Request("http://" + addr + path, data=data,
                  headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
            with client.open(req, timeout=20) as res:
                return json.load(res)
        for wait in (0.05, 0.15, 0.4, 1, 2):
            time.sleep(wait)
            if proc.poll() is not None:
                raise RuntimeError("worker stopped")
            try:
                caps = request("/v1/capabilities")
                break
            except urllib.error.URLError:
                continue
        else:
            raise RuntimeError("worker did not start")
        assert caps["slots"] == len(urls) and not caps["host_control"]
        print(caps["os"], caps["arch"], "slots", caps["slots"])
        try:
            request("/v1/capabilities", key="wrong")
            raise AssertionError("invalid token accepted")
        except urllib.error.HTTPError as error:
            assert error.code == 401
        prompt = dict(model=model, messages=[dict(role="user",content="Reply with just the word READY.")],
                      max_tokens=64, temperature=0, chat_template_kwargs={"enable_thinking": False})
        for i in range(len(urls)):
            reply = request("/v1/chat/completions", json.dumps(prompt).encode())
            text = reply["choices"][0]["message"]["content"]
            if args.model:
                assert text.strip()
                print("Local model returned",len(text),"characters")
            else:
                assert text == "node-%d" % i
        print("PASS")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


with tempfile.TemporaryDirectory() as temp:
    nodes = []
    try:
        if args.model:
            urls = ["http://127.0.0.1:%d" % args.local_port]
        else:
            for i in range(2):
                node = http.server.HTTPServer(("127.0.0.1", 0), Fixture)
                node.label = "node-%d" % i
                threading.Thread(target=node.serve_forever, daemon=True).start()
                nodes.append(node)
            urls = ["http://127.0.0.1:%d" % n.server_port for n in nodes]
        check(pathlib.Path(temp), urls)
    finally:
        for node in nodes:
            node.shutdown()
            node.server_close()


def cluster(root):
    """Run a local controller and two independent workers without host access."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = "127.0.0.1:%d" % sock.getsockname()[1]
    endpoint = "http://" + addr
    people = []
    workers = ["alpha", "beta"]
    for name in ["author"] + workers:
        credential = secrets.token_hex(32)
        (root / (name + ".key")).write_text(credential)
        if name == "author":
            author = credential
        people.append(dict(name=name, role="worker" if name in workers else "agent",
                           skills=["sum"], token_file=name + ".key"))

    children = []

    def start(label, role, **cfg):
        file = label + ".json"
        (root / file).write_text(json.dumps(dict(site="lab", **cfg)))
        children.append(subprocess.Popen([str(args.binary.resolve()), role, file], cwd=root))

    def api(path, body=None):
        data = json.dumps(body).encode() if body else None
        req = urllib.request.Request(endpoint + "/v1/tasks" + path, data=data,
              headers={"Authorization": "Bearer " + author, "Content-Type": "application/json"})
        with client.open(req, timeout=5) as res:
            return json.load(res)

    try:
        start("site", "-controller", listen=addr, database="tasks.db", principals=people)
        job = dict(id="check", agents=workers, kind="sum", values=[1, 2, 3, 4],
                   deadline=int(time.time()) + 60)
        for delay in (.1, .3, 1, 2):
            time.sleep(delay)
            try:
                assert api("", job)["state"] == "queued"
                break
            except urllib.error.HTTPError:
                raise
            except urllib.error.URLError:
                continue
        else:
            raise RuntimeError("controller failed to start")
        for name in workers:
            start(name, "-worker", name=name, token_file=name+".key", controllers=[endpoint], sum=True)
        for delay in (.2, .5, 1, 2, 4):
            time.sleep(delay)
            task = api("/check")
            if task["state"] == "completed":
                break
        assert task["state"] == "completed" and task["sum"] == 10
        assert {s["owner"] for s in task["shards"]} == set(workers)
        print("PASS controller and two workers")
    finally:
        for proc in reversed(children):
            proc.terminate()
            proc.wait(timeout=5)


with tempfile.TemporaryDirectory() as temp:
    cluster(pathlib.Path(temp))


def team_smoke(root):
    """Run the operator, two members and a shared planner with a synthetic catalog."""
    # Exercise the documented gateway example against a loopback fixture.
    guide = pathlib.Path(__file__).with_name("README.md").read_text(encoding="utf-8")
    example = json.loads(guide.split("Save this as `gateway.json`.", 1)[1].split("```json", 1)[1].split("```", 1)[0])
    backend, = example["backends"]
    model = "minicpm5-15b-a2.5b"
    responses = [
        dict(action="delegate", peer="beta", text="Check the service"),
        dict(action="probe", service="app"),
        dict(action="delegate", peer="alpha", text="Check complete"),
        dict(action="finish", text="Service verified"),
    ]

    class Provider(Fixture):
        def reply(self, body):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            if self.path == "/healthz":
                self.reply(dict(state="active", accepts_work=True))
            else:
                assert self.path == "/v1/models"
                self.reply(dict(data=[dict(id="record", model_id=model, status="online",
                                           input_modalities=["text"], output_modalities=["text"])]))

        def do_POST(self):
            assert self.path == "/v1/chat/completions"
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert q["model"] == "record" and "planner_model" not in q
            self.reply(dict(choices=[dict(message=dict(content=json.dumps(responses.pop(0))))]))

    def address():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return "127.0.0.1:%d" % sock.getsockname()[1]

    binary = str(args.binary.resolve())
    fixture = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    origin = "http://127.0.0.1:%d" % fixture.server_port
    health = origin + "/healthz"
    controller, bridge = address(), address()
    endpoint = "http://" + controller
    workers = ["alpha", "beta"]
    children = []

    def start(label, flag, **cfg):
        path = label + ".json"
        (root / path).write_text(json.dumps(cfg))
        children.append(subprocess.Popen([binary, flag, path], cwd=root))

    def operator(*command, text=""):
        return json.loads(subprocess.check_output(
            [binary, "-session", "client.json", *command], input=text.encode(), cwd=root, timeout=20))

    try:
        for name in workers + ["ops", "bridge", "provider"]:
            (root / (name + ".key")).write_text(secrets.token_hex(32))
        (root / "client.json").write_text(json.dumps(dict(controller=endpoint, token_file="ops.key")))
        members = [dict(name=w, role="worker", token_file=w+".key", skills=["turn", "probe"],
                        targets=["app"]) for w in workers]
        members[1]["skills"].extend(["infer", "plan"])
        members[1]["targets"].append("local")
        team = dict(planner="beta", alias="local", model=model, members=workers, services=["app"],
                    turns=5, required_probes=[dict(worker="beta", service="app")])
        members.append(dict(name="ops", role="agent", token_file="ops.key", team=team,
                            max_active=1, token_budget=1920, skills=["turn", "infer", "probe"],
                            targets=["local", "app"]))
        backend.update(url=origin, token_file="provider.key")
        start("gateway", "-config", listen=bridge, token_file="bridge.key", node_health=health,
              model="local", backends=[backend])
        start("site", "-controller", site="lab", listen=controller, principals=members, database="team.db")
        for host in (controller, bridge):
            for delay in (.05, .2, .5, 1, 2):
                time.sleep(delay)
                try:
                    with socket.create_connection(("127.0.0.1", int(host.split(":")[1])), timeout=1):
                        break
                except OSError:
                    continue
            else:
                raise RuntimeError("local service unavailable")
        operator("start", "smoke", "alpha", str(int(time.time())+120), text="Verify the service on beta")
        for name in workers:
            policy = dict(member=True, peers=[w for w in workers if w != name])
            options = {}
            if name == "beta":
                policy.update(alias="local", model=model)
                options.update(gateway="http://"+bridge, gateway_token_file="bridge.key", models=["local"])
            start(name, "-worker", name=name, site="lab", token_file=name+".key", controllers=[endpoint],
                  node_health=health, teams=dict(ops=policy), services=dict(app=dict(health=health)), **options)
        for delay in (.5, 2, 8, 12, 16, 20, 24):
            time.sleep(delay)
            result = operator("status", "smoke")
            if result["state"] != "running":
                break
        assert result["state"] == "completed" and not responses, result["state"]
        assert [(e["worker"], e["action"]) for e in result["events"]] == [
            ("alpha", "start"), ("alpha", "delegate"), ("beta", "receive"), ("beta", "probe"),
            ("beta", "delegate"), ("alpha", "receive"), ("alpha", "finish")]
        print("PASS operator and two agents with a simulated catalog planner")
    finally:
        for proc in reversed(children):
            proc.terminate()
            proc.wait(timeout=5)
        fixture.shutdown()
        fixture.server_close()


with tempfile.TemporaryDirectory() as temp:
    team_smoke(pathlib.Path(temp))
