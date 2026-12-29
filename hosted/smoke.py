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
