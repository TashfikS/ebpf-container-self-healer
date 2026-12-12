"""Enforcement mode: anything outside the baseline is scored. Enough score in a short window -> respond."""
from __future__ import annotations

import ipaddress
import os
from collections import defaultdict, deque
from dataclasses import dataclass

from .baseline import Baseline, normalize_path

SHELLS_AND_TOOLS = {"sh", "bash", "dash", "ash", "zsh", "nc", "ncat", "netcat", "socat", "curl", "wget",
                    "python", "python3", "perl", "ruby", "php", "busybox", "nmap", "chmod", "base64", "cat"}
SENSITIVE = ("/etc/shadow", "/etc/sudoers", "/root/.ssh", "/home/", "/proc/*/environ", "/var/run/secrets",
             "/run/secrets", "/etc/passwd", "/proc/*/mem", "/.dockerenv", "/var/run/docker.sock")
SCORES = {"low": 1, "medium": 3, "high": 10}


@dataclass
class Finding:
    container: str
    severity: str
    rule: str
    detail: str
    event: dict


INTERNAL = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7",
             "fe80::/10")]


def _external(dest: str) -> bool:
    """Outside the cluster/LAN? (ipaddress.is_private also counts documentation ranges as private, so be explicit.)"""
    try:
        ip = ipaddress.ip_address(dest.rsplit(":", 1)[0])
    except ValueError:
        return True
    return not any(ip in n for n in INTERNAL if n.version == ip.version)


def classify(name: str, ev: dict, base: Baseline) -> Finding | None:
    if base.known(name, ev):
        return None
    k = ev["kind"]
    if k == "exec":
        prog = os.path.basename(ev["path"])
        prog_base = prog.rstrip("0123456789.") if prog.startswith("python") else prog
        sev = "high" if prog_base in SHELLS_AND_TOOLS or prog in SHELLS_AND_TOOLS else "medium"
        return Finding(name, sev, "new-process", f"{ev['path']} {' '.join(ev.get('argv', []))}".strip(), ev)
    if k == "open":
        p = normalize_path(ev["path"])
        if any(p.startswith(s) for s in SENSITIVE):
            return Finding(name, "high", "sensitive-file", p, ev)
        return Finding(name, "low", "new-file", p, ev)
    if k == "conn":
        sev = "high" if _external(ev["dest"]) else "medium"
        return Finding(name, sev, "new-connection", ev["dest"], ev)
    return None


class Detector:
    """Respond when one HIGH finding appears, or when findings add up to `threshold` within `window` seconds."""

    def __init__(self, base: Baseline, threshold: int = 10, window: float = 10.0):
        self.base, self.threshold, self.window = base, threshold, window
        self.recent: dict[str, deque] = defaultdict(deque)

    def feed(self, name: str, ev: dict) -> tuple[Finding | None, bool]:
        f = classify(name, ev, self.base)
        if not f:
            return None, False
        q = self.recent[name]
        q.append((ev.get("ts", 0.0), SCORES[f.severity]))
        while q and q[0][0] < ev.get("ts", 0.0) - self.window:
            q.popleft()
        return f, sum(s for _, s in q) >= self.threshold
