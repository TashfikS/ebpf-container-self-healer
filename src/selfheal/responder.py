"""Response: freeze -> collect evidence -> cut the network. Only for containers labeled selfhealer.watch=true."""
from __future__ import annotations

import json
import subprocess
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Protocol

from .detector import Finding

LABEL = "selfhealer.watch"


class SensorLike(Protocol):
    def freeze(self, cid: str) -> dict: ...
    def procs(self, cid: str) -> dict: ...


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout


class Responder:
    def __init__(self, sensor: SensorLike, out_dir: str | Path = "incidents",
                 run: Callable[..., str] = docker, log: Callable[[str], None] = print):
        self.sensor, self.out, self.run, self.log = sensor, Path(out_dir), run, log
        self.handled: set[str] = set()
        self.info: dict[str, dict] = {}

    def prime(self, cids) -> None:
        """Inspect containers ahead of time, so the response path doesn't wait for Docker."""
        for cid in cids:
            if cid not in self.info:
                self.info[cid] = json.loads(self.run("inspect", cid))[0]

    def respond(self, cid: str, name: str, trigger: Finding, findings: list[Finding], recent: deque) -> Path | None:
        if cid in self.handled:
            return None
        info = self.info.get(cid) or json.loads(self.run("inspect", cid))[0]
        if info["Config"]["Labels"].get(LABEL) != "true":           # hard safety rule
            self.log(f"refusing to touch {name}: no {LABEL}=true label")
            return None
        self.handled.add(cid)
        t0 = trigger.event.get("ts", time.time())
        timeline = {}

        # 1. FREEZE — write 1 to the container's cgroup.freeze (the same kernel switch `docker pause` uses,
        #    without the round trip through dockerd). Every process in the container stops mid-instruction.
        ack = self.sensor.freeze(cid)
        timeline["frozen_after_ms"] = round((ack.get("ts", time.time()) - t0) * 1000, 1)
        self.log(f"🧊 froze {name} {timeline['frozen_after_ms']} ms after the triggering event")

        # 2. FORENSICS — processes are frozen, so nothing can hide or clean up while we look
        procs = self.sensor.procs(cid)
        try:
            diff = self.run("diff", cid).splitlines()
        except subprocess.CalledProcessError:
            diff = []
        timeline["forensics_after_ms"] = round((time.time() - t0) * 1000, 1)

        # 3. ISOLATE — disconnect from every network (it stays frozen for an analyst)
        nets = list(info["NetworkSettings"]["Networks"])
        for net in nets:
            try:
                self.run("network", "disconnect", "-f", net, cid)
            except subprocess.CalledProcessError as e:
                self.log(f"could not disconnect {net}: {e.stderr}")
        timeline["isolated_after_ms"] = round((time.time() - t0) * 1000, 1)
        self.log(f"🔌 disconnected {name} from {', '.join(nets) or 'no networks'}")

        report = {
            "container": {"id": cid, "name": name, "image": info["Config"]["Image"]},
            "trigger": asdict(trigger), "findings": [asdict(f) for f in findings], "timeline": timeline,
            "cgroup_frozen": procs.get("frozen"), "processes": procs.get("processes", []), "filesystem_changes": diff,
            "networks_disconnected": nets, "recent_events": list(recent),
        }
        d = self.out / f"{time.strftime('%Y%m%d-%H%M%S')}-{name}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "report.json").write_text(json.dumps(report, indent=2))
        (d / "report.md").write_text(render_md(report))
        self.log(f"📁 forensics saved to {d}")
        return d


def render_md(r: dict) -> str:
    c, t = r["container"], r["timeline"]
    lines = [f"# Incident: {c['name']}", "", f"- image: `{c['image']}`",
             f"- trigger: **{r['trigger']['rule']}** ({r['trigger']['severity']}) `{r['trigger']['detail']}`",
             f"- frozen after **{t['frozen_after_ms']} ms**, evidence collected after {t['forensics_after_ms']} ms, "
             f"isolated after {t['isolated_after_ms']} ms",
             f"- cgroup frozen: {r['cgroup_frozen']}  (thaw: `echo 0 > /sys/fs/cgroup/docker/{c['id']}/cgroup.freeze`)",
             f"- networks disconnected: {', '.join(r['networks_disconnected'])}", "", "## Findings", ""]
    lines += [f"- `{f['severity']}` {f['rule']}: `{f['detail']}`" for f in r["findings"]]
    lines += ["", "## Processes at freeze time", "", "| pid | ppid | state | command | tcp |", "|---|---|---|---|---|"]
    for p in r["processes"]:
        tcp = "; ".join(f"{x['remote']} {x['state']}" for x in p["tcp"] if x["state"] not in ("LISTEN", "TIME_WAIT"))
        lines.append(f"| {p['pid']} | {p['ppid']} | {p['state']} | `{p['cmd'][:80]}` | {tcp} |")
    lines += ["", "## Filesystem changes (docker diff)", "", "```", *r["filesystem_changes"], "```", ""]
    return "\n".join(lines)
