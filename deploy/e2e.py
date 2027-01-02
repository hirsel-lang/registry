#!/usr/bin/env python3
"""Tier B: the Registry stack and the real CLI under one 512 MiB memory cap (plan §3.4, O7).

The driver builds the loopback Front, writer and Discovery (app.hirsel's `local_` programs) from this
checkout with the toolchain on --hirsel, then starts them the way the supervisor does, inside
one systemd unit with MemoryMax=512M, MemorySwapMax=0 and a delegated cgroup per process. The
driver and every `hirsel` client run outside the cap. Clients reach the stack only through the
Front's HTTPS listener, as pkg.hirsel.ai's edge does.

Each step names the bug it catches:
1. Publish: 20 releases of a pinned slice of the public corpus (deploy/e2e_corpus.json, renamed
   into a self-certified scope) go through `hirsel publish`; Discovery, started after them, must
   project them all. A projection that never converges, a Store refusal (`Full(`), or a stack
   that needs more than 512 MiB.
2. Search (T-BM25-2): known answers for `/search`, `search`, `code_search` and `symbol_search`
   whose lines are read from the pinned sources, then parity: a Discovery rebuilt from an empty
   projection must answer all 40 queries exactly as the incrementally built one did; a single
   client's p95 within 50 ms (G15). A lost or misranked definition, a code line that is not
   found, an incremental projection that drifts from a fresh build.
3. Caching (G-51): status-bearing answers are `no-store`, anonymous HTML 200s carry the Front's
   shared max-age, `index.json`, `metadata.json` and `overview.md` are `no-store`. A cacheable
   readiness answer or machine document.
4. Degraded leg: Discovery restarted with a Store share that just opens its projection (read
   from the `Full(OpeningShare(requested: …))` a 1 MiB share logs) cannot take the next release;
   it keeps serving its last pin, readiness answers `{"degraded": …}`, and a restart with the full
   share projects it. A refused commit that drops the serving pin or hides its error.
5. Cold start: while Discovery is down and before its first projection is ready, `GET /` is a 503
   with `Retry-After: 1` and `no-store`, never a timeout. A Front that waits on an absent upstream.
6. Real CLI: `add` and `check` of a published release in a fresh application.
O7 (verdict I2(b)): 8 open-loop clients, phase-staggered so the three Discovery readers are not
   hit in lockstep, over 40 fixed queries while one release is published mid-run, so a refresh,
   merge and retire are in flight: `/v1/discovery/ready` ≤ 250 ms at p100, query p99 ≤ 1 s,
   every answer 200, zero `Full(` lines and `memory.peak` ≤ 512 MiB with no OOM
   kill. A stall anywhere on the serving path while the projector works.

`--inject-stall SECONDS` freezes the Discovery cgroup for that long right after the mid-run
publish (a host stall of the projector's process, which no Store metering sees). O7 must then go
red; the driver exits 0 only when it does, so the same command proves the law catches a stall.

`--install` runs the install leg instead, on its own stack without Discovery or the public corpus:
two invented packages, one depending on the other, go through `publish`, `add`, `build`, `update`
and `fetch --locked` in projects with empty caches, then rebuild offline once the stack is gone.
A third carries a native archive, built here from the header the CLI prints for it, and an
application links and calls it. A checker or client that refuses, drops or changes an archive row.
The writer's public origin is a relay in this driver that forwards to the Front as the edge does,
so a run can also change what the real registry answered: an archive, a checkpoint signature, a
connection that ends early. A client that installs what the log did not commit to, or a refused
install that leaves a changed manifest, lock or cache.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registry_config

ROOT = Path(__file__).resolve().parents[1]
CORPUS = Path(__file__).with_name("e2e_corpus.json")
MEMORY_MAX = 512 << 20
LIVE_PAGE_CACHE = "public, max-age=5, stale-while-revalidate=30, stale-if-error=300"
# The Store share of the 512 MiB Memory leg (verdict T4n: "O7 green on the 512 MiB share").
STORE_BYTES = 512 << 20
# The degraded leg first starts Discovery with this share, too small to open the projection; the
# OpeningShare it then names is the share that opens and serves the projection but cannot commit
# the next release.
PROBE_STORE_BYTES = 1 << 20
VOLUME_BYTES = 2 << 30
# The writer's and Discovery's compiler designation (the supervisor's --hirsel-compiler-settings). The
# 512 MiB unit funds two 192 MiB check workers. The largest corpus package, aws_sigv4,
# peaks at about 169 MiB. Production funds 384 MiB per worker in deploy/settings.hdata.
COMPILER_SETTINGS = """registry.Settings(host: Host(
    registry: Some(Registry(check: Some(Check(memory_bytes: Some(201326592),
        output_bytes: Some(16777216), raw_bytes: Some(16777216), total_bytes: Some(67108864),
        history_bytes: Some(8388608))))),
    compiler: Some(CompilerPool(workers: Some(2), queue: Some(8))),
))
"""
BOOT_SECONDS = 120
STEP_SECONDS = 300
CONVERGE_SECONDS = 300
READY_P100_S = 0.250
QUERY_P99_S = 1.0
SINGLE_P95_S = 0.050
CLIENTS = 8
# Each client paces itself under the Front's per-visitor Directory bucket (20/s) and all of them
# under its global one (120/s), so a 429 is a failure, not load shedding.
CLIENT_INTERVAL_S = 0.125
READY_INTERVAL_S = 0.1
O7_LEAD_S = 15
O7_TAIL_S = 15
O7_MAX_S = 240


class Failure(AssertionError):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def log(message):
    print(message, flush=True)


# ---------------------------------------------------------------------------------------------
# The stack, run inside the capped unit as `e2e.py stack WORK HIRSEL`.

def own_cgroup():
    return Path("/sys/fs/cgroup" + Path("/proc/self/cgroup").read_text().split("::", 1)[1].strip())


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def await_file(path, processes, seconds=BOOT_SECONDS):
    end = time.monotonic() + seconds
    while not path.exists():
        for name, process in processes.items():
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited {process.returncode} before writing {path.name}")
        if time.monotonic() > end:
            raise RuntimeError(f"no {path.name} within {seconds} s")
        time.sleep(0.05)


class Stack:
    def __init__(self, work, hirsel, origin_port=None):
        self.work = work
        self.hirsel = hirsel
        self.origin_port = origin_port
        self.cgroup = own_cgroup()
        self.processes = {}
        self.state = work / "state"
        self.logs = work / "logs"
        self.compiler = f"--hirsel-compiler-settings={work / 'compiler.hdata'}"

    def leaf(self, name):
        path = self.cgroup / name
        path.mkdir(exist_ok=True)
        return path

    def spawn(self, name, argv, cwd):
        procs = self.leaf(name) / "cgroup.procs"
        stderr = (self.logs / f"{name}.log").open("ab")
        self.processes[name] = subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=stderr, stderr=stderr, start_new_session=True,
            preexec_fn=lambda: procs.write_text("0"))
        stderr.close()

    def stop(self, name):
        process = self.processes.pop(name, None)
        if process is None:
            return
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()

    def discovery(self, share, fresh=False):
        """(Re)start Discovery with Store share SHARE, over the same projection or, when FRESH,
        over an empty one it must rebuild from the release log."""
        self.stop("discovery")
        home = self.work / "discovery"
        (home / "config").mkdir(parents=True, exist_ok=True)
        if fresh:
            shutil.rmtree(home / "projection", ignore_errors=True)
        (home / "projection").mkdir(exist_ok=True)
        (home / "config/discovery-runtime.json").write_text(json.dumps({
            "projection_volume_bytes": VOLUME_BYTES, "projection_store_bytes": share,
            "public_reads": False}))
        self.spawn("discovery", [self.hirsel, "launcher", "run", str(self.work / "bin/discovery"),
                                 "--", self.compiler], home)

    def freeze(self, seconds):
        """Stall Discovery: freeze its cgroup for SECONDS, then thaw it (the injected stall)."""
        switch = self.leaf("discovery") / "cgroup.freeze"
        switch.write_text("1")
        threading.Timer(seconds, switch.write_text, ["0"]).start()

    def boot(self):
        # The unit's own processes must leave its root before it can delegate controllers.
        (self.leaf("supervisor") / "cgroup.procs").write_text(str(os.getpid()))
        (self.cgroup / "cgroup.subtree_control").write_text("+memory +pids")
        self.logs.mkdir(exist_ok=True)
        (self.state / "stage").mkdir(parents=True)
        shutil.copytree(ROOT / "deploy/assets", self.state / "assets")
        json_port, mcp_port = free_port(), free_port()
        # The Front reads Discovery's port once, before it serves (front_local.hirsel).
        (self.state / "discovery.port").write_text(str(json_port))
        self.spawn("front", [str(self.work / "bin/front")], self.state)
        await_file(self.state / "front.port", self.processes)
        front_port = int((self.state / "front.port").read_text())
        if self.origin_port is not None:
            # The writer signs for the origin it reads here: the driver's relay.
            (self.state / "front.port").write_text(str(self.origin_port))
        (self.work / "compiler.hdata").write_text(COMPILER_SETTINGS)
        self.spawn("writer", [self.hirsel, "launcher", "run", str(self.work / "bin/writer"),
                              "--", self.compiler], self.state)
        await_file(self.state / "ready", self.processes)
        port = int((self.state / "front.port").read_text())
        writer = int((self.state / "writer.port").read_text())
        trust = {
            "origin": f"https://127.0.0.1:{port}",
            "release_key": (self.state / "release.key").read_text(),
            "status_key": (self.state / "status.key").read_text(),
            "legal_key": (self.state / "legal.key").read_text(),
            "witness": "Preview",
        }
        config = self.work / "discovery/config"
        config.mkdir(parents=True)
        (config / "registry.json").write_text(json.dumps({
            "trust": trust,
            "storage": {"endpoint": "http://127.0.0.1:1", "aws_region": "us-east-1", "prefix": "",
                        "registry_bucket": "registry", "snapshot_bucket": "snapshots"},
            "forges": [], "writer_port": writer, "mcp_port": mcp_port, "json_port": json_port,
            "namespaces": ["*"],
            "resolvers": ["https://first.resolver.invalid/dns-query",
                          "https://second.resolver.invalid/dns-query"],
            "quota_overrides": [], "release_exempt_scopes": [], "additional_origins": [], "enrollment": {"KeyList": []},
        }))
        return {"url": trust["origin"], "port": front_port, "ca": str(self.state / "ca.pem"),
                "release_key": trust["release_key"], "status_key": trust["status_key"],
                "legal_key": trust["legal_key"], "cgroup": str(self.cgroup), "logs": str(self.logs)}

    def serve(self):
        try:
            print(json.dumps(self.boot()), flush=True)
            for line in sys.stdin:
                words = line.split()
                if words[:1] == ["discovery"]:
                    self.discovery(int(words[1]), words[2:] == ["fresh"])
                elif words[:1] == ["freeze"]:
                    self.freeze(float(words[1]))
                elif words[:1] == ["stop"]:
                    break
                for name, process in self.processes.items():
                    if process.poll() is not None:
                        raise RuntimeError(f"{name} exited {process.returncode}")
                print("ok", flush=True)
        except Exception as error:  # reported to the driver, which fails the run
            print(json.dumps({"error": str(error)}), flush=True)
        finally:
            for name in list(self.processes):
                self.stop(name)


# ---------------------------------------------------------------------------------------------
# The driver.

def build(hirsel, out, names=("front", "writer", "discovery")):
    out.mkdir(parents=True)
    registry_config.build(hirsel, [f"local_{name}" for name in names], out)


def fetch_corpus(work):
    """Each pinned (repo, rev) checked out once; returns the package directories in slice order,
    the mid-run package and the degraded leg's package."""
    pins = json.loads(CORPUS.read_text())
    trees = {}
    for entry in [*pins["slice"], pins["mid_run"], pins["degraded"]]:
        key = (entry["repo"], entry["rev"])
        if key in trees:
            continue
        tree = work / "corpus" / f"{entry['repo']}-{entry['rev'][:12]}"
        tree.mkdir(parents=True)
        git = ["git", "-C", str(tree)]
        for argv in ([*git, "init", "-q"],
                     [*git, "fetch", "-q", "--depth", "1",
                      f"https://github.com/hirsel-lang/{entry['repo']}.git", entry["rev"]],
                     [*git, "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(argv, check=True, timeout=STEP_SECONDS, stdin=subprocess.DEVNULL)
        head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True,
                              text=True).stdout.strip()
        require(head == entry["rev"], f"{entry['repo']} checked out {head}, pinned {entry['rev']}")
        trees[key] = tree

    def package(entry):
        return trees[(entry["repo"], entry["rev"])] / entry["dir"]

    return [package(e) for e in pins["slice"]], package(pins["mid_run"]), package(pins["degraded"])


def config_text(registry):
    route = (f"Route(prefix: Global, url: {json.dumps(registry['url'])}, "
             f"release_key: {json.dumps(registry['release_key'])}, "
             f"status_key: {json.dumps(registry['status_key'])}, "
             f"legal_key: {json.dumps(registry['legal_key'])}, quorum: Preview)")
    return f"user_v1.Config(routes: [{route}])\n"


class User:
    """One client with its own HOME, ssh key and config routing every scope to the stack."""

    def __init__(self, hirsel, work, name, registry):
        self.hirsel = hirsel
        self.dir = work / name
        # The CLI opens --roots beneath its working directory only.
        self.roots = "roots.pem"
        self.ca = registry["ca"]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("HIRSEL_")}
        for variable, sub in (("HOME", "home"), ("XDG_CONFIG_HOME", "config"),
                              ("XDG_CACHE_HOME", "cache"), ("XDG_STATE_HOME", "state"),
                              ("XDG_DATA_HOME", "data")):
            (self.dir / sub).mkdir(parents=True, mode=0o700)
            self.env[variable] = str(self.dir / sub)
        # The stack's CA for the Front, plus the system roots: publish proves min_hirsel from the
        # public hirsel.ai toolchain tag record.
        bundle = self.dir / "ca-bundle.pem"
        bundle.write_text(Path(ssl.get_default_verify_paths().cafile).read_text()
                          + Path(registry["ca"]).read_text())
        self.env["SSL_CERT_FILE"] = str(bundle)
        (self.dir / "config/hirsel").mkdir()
        (self.dir / "config/hirsel/config.hdata").write_text(config_text(registry))
        ssh = self.dir / "home/.ssh"
        ssh.mkdir(mode=0o700)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ssh / "id_ed25519"],
                       check=True, timeout=STEP_SECONDS, stdin=subprocess.DEVNULL)

    def run(self, step, *argv, cwd=None):
        deadline = time.monotonic() + STEP_SECONDS
        cwd = cwd or self.dir
        if self.roots in argv:
            shutil.copyfile(self.ca, Path(cwd) / self.roots)
        while True:
            result = subprocess.run([self.hirsel, *argv], cwd=cwd, env=self.env,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=STEP_SECONDS)
            text = result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
            # The writer rate-limits a scope's writes (exit 5); such a refusal is retried.
            if not (result.returncode == 5 and "registry rate limit" in text
                    and time.monotonic() < deadline):
                break
            time.sleep(1)
        require(result.returncode == 0,
                f"{step}: `hirsel {' '.join(map(str, argv))}` exited {result.returncode}\n{text}")
        return json.loads(result.stdout) if "--json" in argv else text


def stage_package(source, scope, into):
    """SOURCE copied to INTO with its manifest renamed from hirsel.ai/NAME to SCOPE/NAME."""
    shutil.copytree(source, into, ignore=shutil.ignore_patterns(".git"))
    manifest = into / "hirsel.hdata"
    text = manifest.read_text()
    package = re.search(r'name: "(hirsel\.ai/([a-z0-9_]+))"', text)
    require(package, f"{source} names no hirsel.ai package")
    name = f"{scope}/{package[2]}"
    # Per-test grants are keyed by the fully qualified test name.
    for path in into.rglob("*.hdata"):
        text = path.read_text()
        if path == manifest:
            text = text.replace(package[0], f'name: "{name}"', 1)
        text = text.replace(f'"{package[1]}@', f'"{name}@')
        path.write_text(text.replace(f'"{package[1]}"', f'"{name}"'))
    return name


class Front:
    """HTTPS to the stack's Front, from one loopback source address (one Front visitor)."""

    def __init__(self, registry, source="127.0.0.1", timeout=30):
        self.port = registry["port"]
        self.host = f"127.0.0.1:{self.port}"
        self.context = ssl.create_default_context(cafile=registry["ca"])
        self.source = source
        self.timeout = timeout
        self.connection = None

    def request(self, method, target, body=None, accept="application/json"):
        """(status, headers, body, seconds). Keeps one connection; a failure reconnects once."""
        headers = {"Host": self.host, "Accept": accept, "User-Agent": "registry-e2e"}
        if body is not None:
            body = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        for attempt in (0, 1):
            if self.connection is None:
                self.connection = http.client.HTTPSConnection(
                    "127.0.0.1", self.port, timeout=self.timeout, context=self.context,
                    source_address=(self.source, 0))
            started = time.monotonic()
            try:
                self.connection.request(method, target, body=body, headers=headers)
                response = self.connection.getresponse()
                data = response.read()
                elapsed = time.monotonic() - started
                fields = {k.lower(): v for k, v in response.getheaders()}
                if fields.get("connection", "").lower() == "close":
                    self.close()
                return response.status, fields, data, elapsed
            except (OSError, http.client.HTTPException):
                self.close()
                if attempt:
                    raise

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None


def tool(front, name, arguments):
    status, fields, body, elapsed = front.request("POST", f"/v1/discovery/{name}", arguments)
    require(status == 200, f"{name} {arguments} answered {status}: {body[:300]!r}")
    return json.loads(body), fields, elapsed


def ready_state(front):
    status, fields, body, elapsed = front.request("GET", "/v1/discovery/ready")
    return status, fields, body, elapsed


def stack_logs(registry):
    return {path.name: path.read_text(errors="replace") for path in Path(registry["logs"]).glob("*.log")}


def full_lines(registry):
    return [f"{name}: {line}" for name, text in stack_logs(registry).items()
            for line in text.splitlines() if "Full(" in line]


def memory(registry):
    cgroup = Path(registry["cgroup"])
    events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
    return int((cgroup / "memory.peak").read_text()), int(events.get("oom_kill", 0))


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, int(round(fraction * len(ordered) + 0.5)) - 1))]

# The fixed query set: package words and code terms drawn from the pinned slice's sources.
QUERIES = [
    "parse", "csv", "cron", "schedule", "decimal", "json", "yaml", "toml", "xml", "timezone",
    "html", "escape", "math", "sqrt", "matrix", "bitpack", "sigv4", "signature", "acme",
    "certificate", "dns", "cloudflare", "av1", "decode", "encode", "yuv", "schema", "validate",
    "unicode", "normalize", "test", "assert", "writer", "reader", "error", "round", "format",
    "token", "record", "parse_tree",
]


class Unit:
    """The capped systemd unit running `e2e.py stack`, driven over its stdin."""

    def __init__(self, prefix, work, hirsel, *stack):
        name = f"registry-e2e-{os.getpid()}"
        argv = [*prefix, "--quiet", "--wait", "--pipe", "--collect", "--unit", name,
                "-p", f"MemoryMax={MEMORY_MAX}", "-p", "MemorySwapMax=0", "-p", "Delegate=yes",
                f"--working-directory={work}",
                f"--setenv=TMPDIR={os.environ.get('TMPDIR', '/tmp')}",
                f"--setenv=PATH={os.environ['PATH']}", f"--setenv=HOME={os.environ['HOME']}",
                "--", sys.executable, "-I", str(Path(__file__).resolve()), "stack", str(work),
                hirsel, *stack]
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True)
        self.registry = self.answer("boot")

    def answer(self, what):
        line = self.process.stdout.readline()
        require(line, f"the stack unit ended during {what}")
        if line.strip() == "ok":
            return None
        reply = json.loads(line)
        require(not (isinstance(reply, dict) and "error" in reply),
                f"stack {what}: {reply.get('error') if isinstance(reply, dict) else reply}")
        return reply

    def command(self, text):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        self.answer(text)

    def close(self):
        if self.process.poll() is None:
            try:
                self.process.stdin.write("stop\n")
                self.process.stdin.close()
            except OSError:
                pass
            try:
                self.process.wait(60)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


class Logs:
    """`Full(` lines counted per phase from each log's offset at the phase start."""

    def __init__(self, registry):
        self.dir = Path(registry["logs"])
        self.marks = {}

    def mark(self):
        self.marks = {p.name: p.stat().st_size for p in self.dir.glob("*.log")}

    def full(self):
        lines = []
        for path in self.dir.glob("*.log"):
            with path.open("rb") as handle:
                handle.seek(self.marks.get(path.name, 0))
                text = handle.read().decode(errors="replace")
            lines += [f"{path.name}: {line}" for line in text.splitlines() if "Full(" in line]
        return lines


def release_head(fields):
    head = fields.get("hirsel-release-head", "")
    return int(head.split()[0]) if head else -1


def cold_answer(status, fields, elapsed, what):
    """G-57: before Discovery is ready, GET / is a prompt 503 with Retry-After: 1 and no-store."""
    require(elapsed < 2.0, f"{what}: GET / took {elapsed:.2f} s before readiness")
    require(status == 503 and fields.get("retry-after") == "1"
            and fields.get("cache-control") == "no-store",
            f"{what}: GET / before readiness answered {status} {fields}")


def await_ready(front, size, seconds=CONVERGE_SECONDS, what="Discovery", page=True):
    """Poll until readiness is `true` at release head SIZE (or beyond); every GET / in between is
    a cold answer or a live page. Returns the seconds it took."""
    started = time.monotonic()
    while True:
        status, fields, body, _ = front.request("GET", "/v1/discovery/ready")
        if status == 200 and body == b"true" and release_head(fields) >= size:
            return time.monotonic() - started
        if page:
            got = front.request("GET", "/", accept="text/html")
            if got[0] != 200:
                cold_answer(got[0], got[1], got[3], what)
        require(time.monotonic() - started < seconds,
                f"{what}: not ready at release {size} within {seconds} s; last {status} {body[:200]!r}"
                f" head {fields.get('hirsel-release-head')}")
        time.sleep(0.25)


def identity(release):
    return f"{release['name']}@{release['version'].split('.')[0]}"


def publish(user, source, scope, into):
    name = stage_package(source, scope, into)
    # The lock names its member, so the renamed manifest needs a fresh one.
    user.run(f"lock {name}", "lock", cwd=into)
    reply = user.run(f"publish {name}", "publish", "--roots", user.roots, "--json", cwd=into)
    require(reply["exit"] == 0 and reply["outcome"]["kind"] == "Committed"
            and reply["result"]["name"] == name, f"publish {name}: {reply}")
    return reply["result"]


def search_keys(front):
    """The ranked answers to every fixed query: package search identities and code-search hits."""
    answers = {}
    for query in QUERIES:
        packages, _, _ = tool(front, "search", {"query": query, "limit": 10})
        code, _, _ = tool(front, "code_search", {"query": query, "limit": 10})
        answers[query] = ([hit["identity"] for hit in packages],
                          [(hit["identity"], hit["path"], hit["line"]) for hit in code["hits"]])
        time.sleep(0.1)  # one visitor's Directory bucket refills at 20 per second
    return answers


def source_line(tree, path, needle):
    """The 1-based line of NEEDLE's first occurrence in a pinned source file: the oracle."""
    for number, line in enumerate((tree / path).read_text().splitlines(), 1):
        if needle in line:
            return number
    raise Failure(f"{tree / path} has no {needle!r}")


def package_major(tree):
    match = re.search(r'version:\s*"([0-9]+)\.', (tree / "hirsel.hdata").read_text())
    require(match is not None, f"{tree / 'hirsel.hdata'} has no version")
    return match.group(1)


def known_answers(front, scope, trees):
    """Five answers read off the pinned sources, not off the code under test. SCOPE maps each
    package to the scope that published it."""
    csv_id = f"{scope['csv']}/csv@{package_major(trees['csv'])}"
    cron_id = f"{scope['cron']}/cron@{package_major(trees['cron'])}"
    packages, _, _ = tool(front, "search", {"query": "csv", "limit": 10})
    require(packages and packages[0]["identity"] == csv_id,
            f"search csv: first hit {packages[:1]}")
    packages, _, _ = tool(front, "search", {"query": "cron schedule", "limit": 10})
    require(packages and packages[0]["identity"] == cron_id,
            f"search 'cron schedule': first hit {packages[:1]}")
    symbols, _, _ = tool(front, "symbol_search", {"query": "parse", "limit": 50})
    found = {(h["identity"], h["location"]["path"], h["location"]["line"]) for h in symbols["hits"]}
    for package, path, needle in (("cron", "cron.hirsel", "pub fn parse("),
                                  ("decimal", "decimal.hirsel", "pub fn parse(")):
        pkg_id = f"{scope[package]}/{package}@{package_major(trees[package])}"
        want = (pkg_id, path, source_line(trees[package], path, needle))
        require(want in found, f"symbol_search parse: no {want} in {sorted(found)}")
    code, _, _ = tool(front, "code_search", {"query": "parse_tree", "limit": 50})
    found = {(h["identity"], h["path"], h["line"]) for h in code["hits"]}
    jv_id = f"{scope['json_value']}/json_value@{package_major(trees['json_value'])}"
    want = (jv_id, "json_value.hirsel",
            source_line(trees["json_value"], "json_value.hirsel", "fn parse_tree("))
    require(want in found, f"code_search parse_tree: no {want} in {sorted(found)}")
    status, _, page, _ = front.request("GET", "/search?q=csv", accept="text/html")
    require(status == 200 and f"/p/{scope['csv']}/csv".encode() in page,
            f"/search?q=csv answered {status} without a link to {scope['csv']}/csv")


def single_client(front):
    """G15: one client's tool answers, paced inside its visitor bucket, p95 within 50 ms."""
    latencies = []
    for query in QUERIES * 2:
        for name in ("search", "code_search"):
            _, _, elapsed = tool(front, name, {"query": query, "limit": 10})
            latencies.append(elapsed)
            time.sleep(0.06)
    return percentile(latencies, 0.95)


def caching(front, scope, release):
    """G-51 on the Front's answers."""
    name, version = release["name"], release["version"]
    major = version.split(".")[0]
    for target in ("/search?q=csv", f"/p/{name}"):
        status, fields, _, _ = front.request("GET", target, accept="text/html")
        require(status == 200 and fields.get("cache-control") == LIVE_PAGE_CACHE,
                f"anonymous {target}: {status} cache-control {fields.get('cache-control')!r}")
    for target in ("/llms.txt", "/index.json", f"/p/{name}@{major}/{version}/metadata.json",
                   f"/p/{name}@{major}/{version}/overview.md"):
        status, fields, _, _ = front.request("GET", target)
        require(status == 200 and fields.get("cache-control") == "private, no-cache"
                and fields.get("cloudflare-cdn-cache-control") == "no-store" and fields.get("etag"),
                f"{target}: {status}, missing status-fenced cache policy")
    status, fields, _, _ = front.request("GET", "/", accept="text/html")
    require(status == 200 and fields.get("cache-control") == "no-store", "root HTML cache policy")
    for target in ("/v1/discovery/ready",
                   f"/p/{scope}/no_such_package", "/search?q=" + "x" * 5000):
        status, fields, _, _ = front.request("GET", target)
        require(fields.get("cache-control") == "no-store"
                and fields.get("cloudflare-cdn-cache-control") == "no-store",
                f"{target[:80]}: {status} cache-control {fields.get('cache-control')!r} "
                f"cdn {fields.get('cloudflare-cdn-cache-control')!r}")
    status, fields, _, _ = front.request("POST", "/v1/discovery/search", {"query": "csv"})
    require(status == 200 and fields.get("cache-control") == "no-store",
            f"tool answer: {status} cache-control {fields.get('cache-control')!r}")


def cli_add_check(user, release):
    """The real CLI resolves, locks and checks a published release in a fresh application."""
    user.run("new app", "new", "app")
    app = user.dir / "app"
    added = user.run("add", "add", f"{release['name']}@{release['version']}", "--json", cwd=app)
    require(added.get("exit") == 0 and added.get("outcome", {}).get("kind") == "Applied",
            f"add: exit {added.get('exit')} outcome {added.get('outcome')}")
    lock = (app / "hirsel.lock").read_text()
    require(release["root"] in lock, f"hirsel.lock does not pin {release['root']}:\n{lock}")
    user.run("check", "check", "--locked", cwd=app)


class Sampler(threading.Thread):
    """One open-loop visitor: request k is due at start + k·interval and its latency runs from
    then, so a stall counts every request it delays, not just the one in flight."""

    def __init__(self, registry, source, interval, ask, origin, phase=0.0):
        super().__init__(daemon=True)
        self.front = Front(registry, source=source, timeout=10)
        self.source = source
        self.interval = interval
        self.origin = origin
        self.phase = phase
        self.ask = ask
        self.samples = []
        self.errors = []
        self.halt = threading.Event()

    def run(self):
        start = self.origin + self.phase
        k = 0
        while not self.halt.is_set():
            due = start + k * self.interval
            k += 1
            pause = due - time.monotonic()
            if pause > 0:
                time.sleep(pause)
            try:
                status, body = self.ask(self.front, k)
            except (OSError, http.client.HTTPException) as error:
                status, body = None, repr(error)
            done = time.monotonic()
            self.samples.append(done - due)
            if status != 200:
                self.errors.append(f"{due - self.origin:.2f}s {self.source} {status} {body[:80]!r}")


def o7(unit, front, alice, scope, mid_run, work, stall, logs):
    """O7: 8 visitors querying and one polling readiness while one release is published."""
    registry = unit.registry
    _, fields, _, _ = front.request("GET", "/v1/discovery/ready")
    size = release_head(fields)
    heads = []

    def query(client, front_, k):
        word = QUERIES[(client * 5 + k) % len(QUERIES)]
        name = ("search", "code_search", "symbol_search")[k % 3]
        status, _, body, _ = front_.request("POST", f"/v1/discovery/{name}",
                                            {"query": word, "limit": 10})
        return status, body

    def ready(front_, k):
        status, fields_, body, _ = front_.request("GET", "/v1/discovery/ready")
        heads.append(release_head(fields_))
        return status, body

    origin = time.monotonic() + 0.5
    client_fronts = []
    for i in range(CLIENTS):
        # Phases spread the clients over the interval: 8 visitors, not one burst of 8.
        client_fronts.append(Sampler(registry, f"127.0.0.{10 + i}", CLIENT_INTERVAL_S,
                                     lambda front_, k, i=i: query(i, front_, k), origin,
                                     phase=i * CLIENT_INTERVAL_S / CLIENTS))
    poller = Sampler(registry, "127.0.0.30", READY_INTERVAL_S, ready, origin)
    logs.mark()
    for sampler in (*client_fronts, poller):
        sampler.start()
    started = origin
    time.sleep(origin + O7_LEAD_S - time.monotonic())
    release = publish(alice, mid_run, scope, work / "pkgs/mid_run")
    published = time.monotonic() - started
    if stall:
        unit.command(f"freeze {stall}")
    # Held until the new release is served (the refresh, merge and retire happened under load).
    while not heads or heads[-1] < size + 1:
        require(time.monotonic() - started < O7_MAX_S,
                f"O7: release {size + 1} not served within {O7_MAX_S} s")
        time.sleep(0.25)
    served = time.monotonic() - started
    time.sleep(O7_TAIL_S)
    for sampler in (*client_fronts, poller):
        sampler.halt.set()
    for sampler in (*client_fronts, poller):
        sampler.join(30)
    queries = [s for c in client_fronts for s in c.samples]
    query_errors = [e for c in client_fronts for e in c.errors]
    packages, _, _ = tool(front, "search", {"query": "archive", "limit": 10})
    peak, oom = memory(registry)
    return {
        "seconds": round(time.monotonic() - started, 1),
        "published_at_s": round(published, 1),
        "served_at_s": round(served, 1),
        "mid_run": release["name"],
        "mid_run_found": any(h["identity"] == identity(release) for h in packages),
        "queries": len(queries),
        "query_p99_s": round(percentile(queries, 0.99), 4),
        "query_max_s": round(max(queries), 4),
        "query_over_1s": sum(1 for q in queries if q > QUERY_P99_S),
        "query_non_200": len(query_errors),
        "query_non_200_first": query_errors[:8],
        "readies": len(poller.samples),
        "ready_p100_s": round(max(poller.samples), 4),
        "ready_non_200": poller.errors,
        "full_lines": logs.full(),
        "memory_peak": peak,
        "oom_kill": oom,
    }


def o7_failures(result):
    failures = []
    # A refusal is a query that did not get its answer: it spends the same 1% budget as a slow
    # one, so a stall that turns into prompt 503s cannot pass as fast answers.
    late = result["query_over_1s"] + result["query_non_200"]
    if late > result["queries"] * (1 - 0.99):
        failures.append(f"queries: {result['query_over_1s']} over {QUERY_P99_S} s and "
                        f"{result['query_non_200']} refused of {result['queries']} (> 1%): "
                        f"{result['query_non_200_first']}")
    if result["ready_p100_s"] > READY_P100_S:
        failures.append(f"ready p100 {result['ready_p100_s']} s > {READY_P100_S} s")
    if result["ready_non_200"]:
        failures.append(f"readiness refused: {result['ready_non_200'][:8]}")
    if result["full_lines"]:
        failures.append(f"{len(result['full_lines'])} Full( lines: {result['full_lines'][:3]}")
    if result["memory_peak"] > MEMORY_MAX or result["oom_kill"]:
        failures.append(f"memory.peak {result['memory_peak']} oom_kill {result['oom_kill']}")
    if not result["mid_run_found"]:
        failures.append(f"mid-run release {result['mid_run']} not found by search")
    return failures


def degraded(unit, front, alice, scope, csv_identity, source, work, logs):
    """4430 risk 5: a refused projection keeps the old pin serving and says so."""
    _, fields, _, _ = front.request("GET", "/v1/discovery/ready")
    size = release_head(fields)
    logs.mark()
    unit.command(f"discovery {PROBE_STORE_BYTES}")
    started = time.monotonic()
    while True:
        found = re.search(r"OpeningShare\(requested: (\d+)", "\n".join(logs.full()))
        if found:
            break
        require(time.monotonic() - started < 120,
                f"Discovery opened under a {PROBE_STORE_BYTES}-byte share or never said why")
        time.sleep(0.25)
    share = int(found[1])
    unit.command(f"discovery {share}")
    await_ready(front, size, what="starved Discovery", page=False)
    logs.mark()
    release = publish(alice, source, scope, work / "pkgs/degraded")
    started = time.monotonic()
    while True:
        status, fields, body, _ = front.request("GET", "/v1/discovery/ready")
        require(status == 200, f"degraded leg: readiness {status} {body[:200]!r}")
        if body.startswith(b'{"degraded":'):
            break
        require(time.monotonic() - started < 120,
                f"degraded leg: readiness never named the refusal; last {body[:200]!r}")
        time.sleep(0.25)
    reason = json.loads(body)["degraded"]
    require(release_head(fields) == size,
            f"degraded leg: serving head {fields.get('hirsel-release-head')}, old pin was {size}")
    packages, _, _ = tool(front, "search", {"query": "csv", "limit": 10})
    require(packages and packages[0]["identity"] == csv_identity,
            "degraded leg: the old pin stopped answering search")
    refusal = logs.full()
    unit.command(f"discovery {STORE_BYTES}")
    cleared = await_ready(front, size + 1, what="restored Discovery", page=False)
    _, _, body, _ = front.request("GET", "/v1/discovery/ready")
    require(body == b"true", f"restored Discovery still degraded: {body[:200]!r}")
    packages, _, _ = tool(front, "search", {"query": release["name"].rsplit("/", 1)[1], "limit": 10})
    require(any(h["identity"] == identity(release) for h in packages),
            f"restored Discovery does not find {release['name']}")
    return {"share": share, "reason": reason[:300], "refusal_full_lines": len(refusal),
            "cleared_s": round(cleared, 1)}


# ---------------------------------------------------------------------------------------------
# The install leg.

class Relay:
    """The registry's public origin: HTTPS on loopback, forwarded to the Front like the edge.

    `fault` is None or (path pattern, action). "flip" changes one byte of the body, "forge" one bit
    of a signed note's last signature, "cut" ends the connection halfway through the body and
    "stop" answers nothing from the first matching request on. `hits` counts the faults served."""

    def __init__(self, work):
        self.dir = work / "relay"
        self.dir.mkdir()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                        "-subj", "/CN=relay", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-keyout", self.dir / "key.pem", "-out", self.dir / "ca.pem"],
                       check=True, capture_output=True, timeout=STEP_SECONDS)
        self.registry = None
        self.fault = None
        self.hits = 0
        self.stopped = False
        self.paths = []
        relay = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                relay.serve(self)

            do_GET = do_POST = do_HEAD = answer

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.dir / "ca.pem", self.dir / "key.pem")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def serve(self, request):
        request.close_connection = True
        self.paths.append(request.path)
        action = None
        if self.fault and re.search(self.fault[0], request.path):
            action = self.fault[1]
            self.hits += 1
            self.stopped |= action == "stop"
        if self.stopped:
            return
        body = request.rfile.read(int(request.headers.get("Content-Length", 0)))
        # Every install and refusal shares one visitor's 20 reads/s on the Front.
        if request.command in ("GET", "HEAD"):
            time.sleep(0.05)
        front = http.client.HTTPSConnection(
            "127.0.0.1", self.registry["port"], timeout=STEP_SECONDS,
            context=ssl.create_default_context(cafile=self.registry["ca"]))
        try:
            kept = {k: v for k, v in request.headers.items() if k.lower() not in
                    ("host", "connection", "content-length", "transfer-encoding")}
            front.request(request.command, request.path, body=body or None,
                          headers={**kept, "Host": f"127.0.0.1:{self.registry['port']}"})
            reply = front.getresponse()
            data = reply.read()
        finally:
            front.close()
        if action == "flip":
            data = data[:len(data) // 2] + bytes([data[len(data) // 2] ^ 1]) + data[len(data) // 2 + 1:]
        elif action == "forge":
            head, _, signature = data.rstrip(b"\n").rpartition(b" ")
            raw = bytearray(base64.b64decode(signature, validate=True))
            raw[-1] ^= 1
            data = head + b" " + base64.b64encode(raw) + b"\n"
        request.send_response_only(reply.status, reply.reason)
        for name, value in reply.getheaders():
            if name.lower() not in ("connection", "content-length", "transfer-encoding"):
                request.send_header(name, value)
        request.send_header("Content-Length", str(len(data)))
        request.send_header("Connection", "close")
        request.end_headers()
        request.wfile.write(data[:len(data) // 2] if action == "cut" else data)

    def set(self, fault=None):
        self.fault, self.hits, self.stopped, self.paths = fault, 0, False, []

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def tree(*roots):
    """Every file under ROOTS with its mode and digest. Bare directories are not state: a client's
    first use creates its cache's before it asks the registry anything."""
    found = {}
    for root in roots:
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_dir():
                found[str(path)] = (path.lstat().st_mode, os.readlink(path) if path.is_symlink() else
                                    hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def package(into, name, version, module, source, grants=None):
    """An invented package; an existing manifest keeps the dependencies the CLI bound."""
    into.mkdir(exist_ok=True)
    manifest = into / "hirsel.hdata"
    if manifest.exists():
        text, count = re.subn(r'version:\s*"[0-9.]+"', f'version: "{version}"',
                              manifest.read_text(), count=1)
        require(count == 1, f"{manifest} names no version")
        manifest.write_text(text)
    else:
        extra = f"program: Some(Program(grants: Some([{grants}])))," if grants else ""
        manifest.write_text(
            f'pkg_v1.Package(name: "{name}", version: "{version}", min_hirsel: "0.6.0", '
            f'charge: ChargeV1, sources: [("{module}.hirsel", "{module}")], dependencies: [], '
            f'{extra})\n')
    (into / f"{module}.hirsel").write_text(source)


class Project:
    """An application of one client. Nothing of it or of the client's caches may change when an
    install is refused."""

    def __init__(self, user, relay):
        self.user = user
        self.relay = relay
        self.dir = user.dir / "app"

    def write(self, greeting="app"):
        package(self.dir, "local/app", "1.0.0", "main",
                "pub fn main(out: Stdout) -> Result[(), WriteError] {\n"
                f'    stdout.write(out, "{greeting}: \\(ledger.book.line())\\n")\n}}\n', grants="Stdout")

    def runs(self, expected, *flags):
        self.user.run("build", "build", "--locked", *flags, "-o", "app.bin", cwd=self.dir)
        result = subprocess.run([self.dir / "app.bin"], capture_output=True, text=True,
                                timeout=STEP_SECONDS, env=self.user.env)
        require((result.returncode, result.stdout) == (0, expected + "\n"),
                f"the application printed {result.stdout!r} {result.stderr!r}, not {expected!r}")

    def refuses(self, what, expected, *argv, fault=None, config=None):
        state = [self.dir] + [self.user.dir / d for d in ("cache", "state", "data")]
        path = self.user.dir / "config/hirsel/config.hdata"
        saved = path.read_text()
        before = tree(*state)
        self.relay.set(fault)
        try:
            path.write_text(config or saved)
            result = subprocess.run([self.user.hirsel, *argv], cwd=self.dir, env=self.user.env,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                    timeout=STEP_SECONDS)
        finally:
            path.write_text(saved)
            hits = self.relay.hits
            self.relay.set()
        text = result.stdout + result.stderr
        log(f"refused {what}: exit {result.returncode}: {text.strip()[:400]}")
        after = tree(*state)
        changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        problems = []
        if result.returncode == 0:
            problems.append("succeeded")
        if expected not in text:
            problems.append(f"does not say {expected!r}: {text.strip()[:600]}")
        if fault and not hits:
            problems.append("never met its fault")
        if changed:
            problems.append(f"changed {changed[:8]}")
        return [f"{what}: {p}" for p in problems]


def native_archive(author, app, relay, scope, work):
    """A release with a native archive, added, linked and run by another client."""
    name = f"{scope}/seven"
    into = work / "pkgs/seven"
    into.mkdir()
    (into / "box.hirsel").write_text(
        "pub opaque type Box {}\n\npub fn seven(f: Foreign[Box]) -> u64 { host.seven(f) }\n")
    (into / "host.hirsel").write_text("pub fn seven(f: Foreign[box.Box]) -> u64\n")
    archive = into / "seven.a"

    def pin(contents):
        archive.write_bytes(contents)
        (into / "hirsel.hdata").write_text(
            f'pkg_v1.Package(name: "{name}", version: "1.0.0", min_hirsel: "0.6.0", '
            f'charge: ChargeV1, sources: [("box.hirsel", "box"), ("host.hirsel", "host")], '
            f'dependencies: [], foreign: Some([("host", Native(symbols: "fx_", archives: ['
            f'ArchiveFile(target: "x86_64-unknown-linux-gnu", file: "seven.a", '
            f'sha256: "{hashlib.sha256(contents).hexdigest()}")]))]))\n')

    # The header, and so the ABI text in the archive, comes from the package under its own scope.
    pin(b"")
    header = subprocess.run([author.hirsel, "inspect", ".", "--foreign-header", f"{name}@1/host"],
                            cwd=into, env=author.env, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=STEP_SECONDS)
    require(header.returncode == 0, f"foreign header: {header.stderr[-2000:]}")
    build_dir = work / "seven-build"
    build_dir.mkdir()
    (build_dir / "seven.h").write_text(header.stdout)
    (build_dir / "seven.c").write_text(
        '#include "seven.h"\nHIRSEL_ABI_TEXT\nuint64_t fx_seven(void) { return 7; }\n')
    for argv in (["cc", "-O2", "-fPIC", "-c", "seven.c", "-o", "seven.o"],
                 ["ar", "rcsD", "seven.a", "seven.o"]):
        subprocess.run(argv, cwd=build_dir, check=True, timeout=STEP_SECONDS,
                       stdin=subprocess.DEVNULL)
    pin((build_dir / "seven.a").read_bytes())
    reply = author.run("publish seven", "publish", "--roots", author.roots, "--json", cwd=into)
    require(reply["exit"] == 0 and reply["outcome"]["kind"] == "Committed", f"publish seven: {reply}")

    project = Project(app, relay)
    project.dir = app.dir / "native"
    package(project.dir, "local/native", "1.0.0", "main",
            "pub fn main(out: Stdout, f: Foreign[seven.box.Box]) "
            "-> Result[(), WriteError] {\n"
            '    stdout.write(out, "native: \\(seven.box.seven(f))\\n")\n}\n',
            grants=f'Stdout, Foreign("{name}@1/box/Box")')
    app.run("add seven", "add", f"{name}@1.0.0", "--allow", "Foreign", cwd=project.dir)
    project.runs("native: 7")


def install(relay, unit, hirsel, work):
    registry = {**unit.registry, "ca": str(relay.dir / "ca.pem")}
    author, app, mirror = (User(hirsel, work, name, registry) for name in ("author", "app", "mirror"))
    enrolled = author.run("enroll", "registry", "enroll", "--self-certified", "--generate-owner",
                          "--yes", "--roots", author.roots, "--json")
    scope = enrolled["result"]["scope"]["name"]
    tally, ledger = f"{scope}/tally", f"{scope}/ledger"

    def release(version, verb):
        roots = []
        for name, module, source in (
                ("tally", "marks", f'pub fn text() -> String {{ "tally {version}" }}\n'),
                ("ledger", "book",
                 f'pub fn line() -> String {{ "ledger {version} on \\(tally.marks.text())" }}\n')):
            into = work / "pkgs" / name
            package(into, f"{scope}/{name}", version, module, source)
            if name == "ledger":
                author.run(f"{verb} tally", verb, f"{tally}@{version}", cwd=into)
            reply = author.run(f"publish {name}", "publish", "--roots", author.roots, "--json", cwd=into)
            require(reply["exit"] == 0 and reply["outcome"]["kind"] == "Committed",
                    f"publish {name}: {reply}")
            roots.append(reply["result"]["root"])
        return roots

    def refusals(project, verb, version, leaf):
        """Each failure mode against VERB; LEAF is the dependency's archive, fetched last."""
        bare = leaf.removeprefix("sha256:")
        wrong = {**registry, "release_key": registry["status_key"]}
        want = f"{ledger}@{version}"
        return sum((project.refuses(f"{verb}, {what}", expected, verb, spec, fault=fault, config=config)
                    for what, expected, spec, fault, config in (
            ("missing version", "1.9.9 is not published", f"{ledger}@1.9.9", None, None),
            ("unknown key", "missing checkpoint signatures", want, None, config_text(wrong)),
            ("wrong signature", "checkpoint signature", want, ("^/log/checkpoint", "forge"), None),
            ("changed archive", "does not match", want, (bare, "flip"), None),
            ("archive cut short", "closed the connection early", want, (bare, "cut"), None),
            ("server stopped halfway", "closed the connection early", want, (bare, "stop"), None),
        )), [])

    (work / "pkgs").mkdir()
    old = release("1.0.0", "add")
    log(f"published {ledger} and {tally} 1.0.0")
    project = Project(app, relay)
    project.write()
    problems = refusals(project, "add", "1.0.0", old[0])
    problems += project.refuses("add, inside the cooldown", "1.0.0 has not cleared the 72-hour cooldown",
                                "add", f"{ledger}@1")
    relay.set()
    app.run("add", "add", f"{ledger}@1.0.0", cwd=project.dir)
    log(f"add requested {relay.paths}")
    lock = (project.dir / "hirsel.lock").read_text()
    require(all(root in lock for root in old), f"hirsel.lock does not pin {old}:\n{lock}")
    project.runs("app: ledger 1.0.0 on tally 1.0.0")

    new = release("1.1.0", "update")
    problems += refusals(project, "update", "1.1.0", new[0])
    app.run("update", "update", f"{ledger}@1.1.0", cwd=project.dir)
    lock = (project.dir / "hirsel.lock").read_text()
    require(all(root in lock for root in new) and not any(root in lock for root in old),
            f"hirsel.lock does not pin {new} alone:\n{lock}")
    project.runs("app: ledger 1.1.0 on tally 1.1.0")

    copy = Project(mirror, relay)
    copy.dir.mkdir()
    for name in ("hirsel.hdata", "hirsel.lock", "main.hirsel"):
        shutil.copy(project.dir / name, copy.dir / name)
    problems += copy.refuses("fetch, changed archive", "does not match", "fetch", "--locked",
                             fault=(new[0].removeprefix("sha256:"), "flip"))
    mirror.run("fetch", "fetch", "--locked", cwd=copy.dir)
    require((copy.dir / "hirsel.lock").read_text() == lock, "fetch --locked changed hirsel.lock")

    native_archive(author, app, relay, scope, work)

    unit.close()
    relay.close()
    problems += project.refuses("update, no server", "cannot fetch", "update", f"{ledger}@1.0.0")
    for each in (project, copy):
        each.write("offline")
        each.runs("offline: ledger 1.1.0 on tally 1.1.0", "--offline")
    require(not problems, "\n".join(problems))


def install_main(args, hirsel, work):
    begun = time.monotonic()
    relay = unit = None
    try:
        build(hirsel, work / "bin", ("front", "writer"))
        log(f"built in {time.monotonic() - begun:.1f} s")
        relay = Relay(work)
        unit = Unit(shlex.split(args.systemd_run), work, hirsel, str(relay.port))
        relay.registry = unit.registry
        install(relay, unit, hirsel, work)
    except (Failure, OSError, RuntimeError, subprocess.SubprocessError) as error:
        log(f"RED: {error}")
        if unit is not None:
            for name, text in stack_logs(unit.registry).items():
                log(f"{name}: {text[-2000:]}")
        return 1
    finally:
        if unit is not None:
            unit.close()
    if args.work is None:
        shutil.rmtree(work, ignore_errors=True)
    log(f"install leg green in {time.monotonic() - begun:.1f} s")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--hirsel", default=shutil.which("hirsel"),
                        help="the pinned toolchain's hirsel (default: on PATH)")
    parser.add_argument("--work", type=Path,
                        help="scratch directory (default: a new one under TMPDIR, removed after)")
    parser.add_argument("--systemd-run", default="systemd-run --user",
                        help="how to start the capped unit, e.g. "
                             "'sudo systemd-run --uid 1001 --gid 1001' where no user manager runs")
    parser.add_argument("--inject-stall", type=float, default=0, metavar="SECONDS",
                        help="freeze Discovery this long after the mid-run publish; O7 must go red")
    parser.add_argument("--install", action="store_true",
                        help="run the install leg alone; it needs no network beyond loopback")
    args = parser.parse_args()
    require(args.hirsel, "no hirsel on PATH; pass --hirsel")
    hirsel = str(Path(args.hirsel).resolve())
    work = args.work or Path(tempfile.mkdtemp(prefix="registry-e2e-"))
    work.mkdir(parents=True, exist_ok=True)
    os.chmod(work, 0o755)
    if args.install:
        return install_main(args, hirsel, work)
    begun = time.monotonic()
    summary = {"stall_s": args.inject_stall}
    unit = None
    try:
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            built = pool.submit(build, hirsel, work / "bin")
            fetched = pool.submit(fetch_corpus, work)
            built.result()
            slice_dirs, mid_run, degraded_dir = fetched.result()
        summary["build_s"] = round(time.monotonic() - begun, 1)
        log(f"built and fetched in {summary['build_s']} s")

        unit = Unit(shlex.split(args.systemd_run), work, hirsel)
        registry = unit.registry
        logs = Logs(registry)
        front = Front(registry)

        # 5. Cold start, with Discovery not yet running.
        status, fields, _, elapsed = front.request("GET", "/", accept="text/html")
        cold_answer(status, fields, elapsed, "cold start")

        # 1. Publish the slice. Every CLI is one Front visitor (127.0.0.1), whose submissions the
        # Front admits six at once and then one per 10 s, so they go one after another.
        users = [User(hirsel, work, f"user{i}", registry) for i in range(2)]
        enrolled = users[0].run("enroll", "registry", "enroll", "--self-certified", "--generate-owner",
                                "--yes", "--roots", users[0].roots, "--json")
        scopes = [enrolled["result"]["scope"]["name"]]
        started = time.monotonic()
        releases = [publish(users[0], source, scopes[0], work / "pkgs" / f"{n:02d}")
                    for n, source in enumerate(slice_dirs)]
        require(len(releases) == 20, f"{len(releases)} releases published")
        summary["publish_s"] = round(time.monotonic() - started, 1)
        by_name = {r["name"].rsplit("/", 1)[1]: r for r in releases}
        trees = {r["name"].rsplit("/", 1)[1]: d for r, d in zip(releases, slice_dirs)}
        scope_of = {r["name"].rsplit("/", 1)[1]: r["name"].rsplit("/", 1)[0] for r in releases}
        log(f"published 20 releases in {summary['publish_s']} s")

        # 1. Discovery starts after them and converges on every release; 5. GET / stays cold
        # until it does.
        logs.mark()
        unit.command(f"discovery {STORE_BYTES}")
        summary["converge_s"] = round(await_ready(front, 1, what="first projection"), 1)
        _, fields, _, _ = front.request("GET", "/v1/discovery/ready")
        size = release_head(fields)
        for release in releases:
            status, _, _, _ = front.request("GET", f"/p/{release['name']}", accept="text/html")
            require(status == 200, f"/p/{release['name']} answered {status} after convergence")
        full = logs.full()
        require(not full, f"Full( while converging: {full[:3]}")
        summary["release_head"] = size
        log(f"Discovery converged at release {size} in {summary['converge_s']} s")

        # 2. T-BM25-2: known answers, then parity with a projection rebuilt from nothing.
        known_answers(front, scope_of, trees)
        before = search_keys(front)
        unit.command(f"discovery {STORE_BYTES} fresh")
        summary["rebuild_s"] = round(await_ready(front, size, what="rebuilt projection"), 1)
        after = search_keys(front)
        differ = [q for q in QUERIES if before[q] != after[q]]
        require(not differ, f"a rebuilt projection ranks differently for {differ[:5]}: "
                            f"{[(before[q], after[q]) for q in differ[:2]]}")
        summary["parity_queries"] = len(QUERIES)
        summary["single_p95_s"] = round(single_client(front), 4)
        require(summary["single_p95_s"] <= SINGLE_P95_S,
                f"single-client p95 {summary['single_p95_s']} s > {SINGLE_P95_S} s")
        log(f"T-BM25-2: parity over {len(QUERIES)} queries, single p95 {summary['single_p95_s']} s")

        # 3. G-51.
        caching(front, scope_of["csv"], by_name["csv"])

        # 6. The real CLI.
        cli_add_check(users[1], by_name["cron"])
        log("caching and CLI add/check green")

        # O7.
        result = o7(unit, front, users[0], scopes[0], mid_run, work, args.inject_stall, logs)
        summary["o7"] = result
        failures = o7_failures(result)
        summary["o7_failures"] = failures
        log(f"O7: {json.dumps(result)}")

        # 4. The degraded leg (after O7, whose Full( count it must not touch).
        summary["degraded"] = degraded(unit, front, users[0], scopes[0], identity(by_name["csv"]),
                                       degraded_dir, work, logs)
        log(f"degraded leg: {summary['degraded']}")

        peak, oom = memory(registry)
        summary["memory_peak"] = peak
        summary["oom_kill"] = oom
        require(peak <= MEMORY_MAX and not oom, f"memory.peak {peak}, oom_kill {oom}")
    except Failure as error:
        summary["failure"] = str(error)
    except Exception as error:  # a harness fault is red too, with the same summary
        summary["failure"] = f"{type(error).__name__}: {error}"
    finally:
        if unit is not None:
            unit.close()
            summary["logs_tail"] = {name: text[-2000:] for name, text in
                                    stack_logs(unit.registry).items()} if "failure" in summary else None
        summary["wall_s"] = round(time.monotonic() - begun, 1)
    print(json.dumps(summary, indent=2), flush=True)
    if "failure" in summary:
        log(f"RED: {summary['failure']}")
        return 1
    if args.inject_stall:
        o7_result = summary["o7"]
        # The stall must show as latency, not only as a refusal the same run may see without it.
        if (o7_result["ready_p100_s"] > READY_P100_S
                or o7_result["query_p99_s"] > QUERY_P99_S):
            log(f"O7 red under a {args.inject_stall} s stall, as it must be: "
                f"{summary['o7_failures']}")
            return 0
        log(f"O7 latency stayed within bounds under a {args.inject_stall} s stall: the law "
            f"missed it ({summary['o7_failures']})")
        return 1
    if summary["o7_failures"]:
        log(f"RED: O7 {summary['o7_failures']}")
        return 1
    if args.work is None:
        shutil.rmtree(work, ignore_errors=True)
    log(f"green in {summary['wall_s']} s")
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["stack"]:
        Stack(Path(sys.argv[2]), sys.argv[3], *map(int, sys.argv[4:])).serve()
    else:
        sys.exit(main())
