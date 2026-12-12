"""Learning mode: remember what a container normally does.

A baseline is three sets per container (keyed by container *name*, so it survives restarts):
  exec    programs it starts            {"/usr/bin/ping", "/bin/sh"}
  open    files it opens (normalized)   {"/app/*", "/etc/hosts", "/proc/*/stat"}
  connect where it connects to          {"10.0.0.5:5432"}
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

_NUM = re.compile(r"/\d+(?=/|$)")
_TMP = re.compile(r"^/tmp/.+")


def normalize_path(p: str) -> str:
    p = _NUM.sub("/*", p)                       # /proc/1234/stat -> /proc/*/stat
    p = _TMP.sub("/tmp/*", p)                   # temp files have random names
    if p.startswith(("/usr/local/lib/python", "/usr/lib/python")):
        return re.sub(r"(python[\d.]+)/.*", r"\1/*", p)     # library imports: one entry
    return p


def key(ev: dict) -> tuple[str, str] | None:
    k = ev["kind"]
    if k == "exec":
        return "exec", ev["path"]
    if k == "open":
        return "open", normalize_path(ev["path"])
    if k == "conn":
        return "connect", ev["dest"]
    return None


@dataclass
class Baseline:
    profiles: dict[str, dict[str, set[str]]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(set)))
    events_seen: int = 0

    def learn(self, name: str, ev: dict) -> bool:
        k = key(ev)
        if not k:
            return False
        self.events_seen += 1
        before = len(self.profiles[name][k[0]])
        self.profiles[name][k[0]].add(k[1])
        return len(self.profiles[name][k[0]]) > before

    def known(self, name: str, ev: dict) -> bool:
        k = key(ev)
        return k is not None and k[1] in self.profiles.get(name, {}).get(k[0], set())

    def summary(self) -> dict[str, dict[str, int]]:
        return {n: {k: len(v) for k, v in p.items()} for n, p in self.profiles.items()}

    def save(self, path: str | Path) -> None:
        data = {n: {k: sorted(v) for k, v in p.items()} for n, p in self.profiles.items()}
        Path(path).write_text(json.dumps(data, indent=2))

    @classmethod
    def load(cls, path: str | Path) -> "Baseline":
        b = cls()
        for n, p in json.loads(Path(path).read_text()).items():
            for k, vals in p.items():
                b.profiles[n][k] = set(vals)
        return b
