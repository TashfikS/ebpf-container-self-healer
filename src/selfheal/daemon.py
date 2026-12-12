"""The daemon: starts the eBPF sensor, keeps the watch list fresh, and runs learn / enforce mode."""
from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from .baseline import Baseline
from .detector import Detector, Finding
from .responder import LABEL, Responder, docker

SENSOR_DIR = Path(__file__).resolve().parents[2] / "sensor"
SENSOR_IMAGE = "selfheal-sensor:latest"


def build_sensor() -> None:
    subprocess.run(["docker", "build", "-q", "-t", SENSOR_IMAGE, str(SENSOR_DIR)], check=True, capture_output=True)


def watched() -> dict[str, str]:
    """{container_id: name} for running containers that opted in with the label."""
    out = docker("ps", "--no-trunc", "--filter", f"label={LABEL}=true", "--format", "{{.ID}} {{.Names}}")
    return dict(line.split(" ", 1) for line in out.splitlines() if line.strip())


class Sensor:
    """Wraps the privileged sensor container: events come out of stdout, commands go into stdin."""

    def __init__(self):
        self.proc = subprocess.Popen(
            ["docker", "run", "-i", "--rm", "--name", "selfheal-sensor", "--privileged", "--pid=host",
             "--cgroupns=host", SENSOR_IMAGE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.events: queue.Queue = queue.Queue()
        self.replies: dict[str, queue.Queue] = defaultdict(queue.Queue)
        self.ready = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            k = ev["kind"]
            if k == "ready":
                self.ready.set()
            elif k in ("exec", "open", "conn"):
                self.events.put(ev)
            else:
                self.replies[k].put(ev)

    def send(self, cmd: str) -> None:
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()

    def _ask(self, cmd: str, kind: str, timeout: float = 5) -> dict:
        self.send(cmd)
        return self.replies[kind].get(timeout=timeout)

    def watch(self, ids) -> dict:
        return self._ask("WATCH " + ",".join(ids), "watching")

    def freeze(self, cid: str) -> dict:
        return self._ask(f"FREEZE {cid}", "frozen")

    def procs(self, cid: str) -> dict:
        return self._ask(f"PROCS {cid}", "procs")

    def close(self):
        subprocess.run(["docker", "rm", "-f", "selfheal-sensor"], capture_output=True)
        self.proc.kill()


class Daemon:
    def __init__(self, sensor: Sensor, log=print):
        self.sensor, self.log = sensor, log
        self.names: dict[str, str] = {}
        self._last_refresh = 0.0

    def refresh(self, force: bool = False) -> None:
        if not force and time.time() - self._last_refresh < 2:
            return
        self._last_refresh = time.time()
        now = watched()
        if now.keys() != self.names.keys():
            self.names = now
            self.sensor.watch(now)
            self.log(f"👀 watching {', '.join(now.values()) or 'nothing (label containers with selfhealer.watch=true)'}")

    def events(self, until: float):
        while time.time() < until:
            self.refresh()
            try:
                ev = self.sensor.events.get(timeout=0.2)
            except queue.Empty:
                continue
            name = self.names.get(ev["container"])
            if name:
                yield name, ev

    def learn(self, seconds: float, base: Baseline | None = None) -> Baseline:
        base = base or Baseline()
        self.log(f"📚 learning mode for {seconds:.0f}s")
        for name, ev in self.events(time.time() + seconds):
            if base.learn(name, ev):
                self.log(f"   learned {name}: {ev['kind']} {ev.get('path') or ev.get('dest')}")
        self.log(f"📚 baseline: {base.summary()}")
        return base

    def enforce(self, base: Baseline, seconds: float, responder: Responder | None, stop=lambda: False) -> list:
        det = Detector(base)
        findings: dict[str, list[Finding]] = defaultdict(list)
        recent: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        incidents = []
        self.log("🛡️  enforcement mode")
        if responder:
            responder.prime(self.names)
        for name, ev in self.events(time.time() + seconds):
            recent[name].append(ev)
            f, respond = det.feed(name, ev)
            if f:
                findings[name].append(f)
                self.log(f"⚠️  {name}: [{f.severity}] {f.rule} {f.detail}")
            if respond and responder:
                d = responder.respond(ev["container"], name, f, findings[name], recent[name])
                if d:
                    incidents.append(d)
            if stop():
                break
        return incidents
