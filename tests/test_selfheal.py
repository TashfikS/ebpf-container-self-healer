import json
from collections import deque
from pathlib import Path

from selfheal.baseline import Baseline, normalize_path
from selfheal.detector import Detector, classify
from selfheal.responder import Responder

FIX = Path(__file__).parent / "fixtures"


def ev(kind, **kw):
    return {"kind": kind, "container": "c1", "ts": kw.pop("ts", 0.0), **kw}


def test_normalize_path():
    assert normalize_path("/proc/1234/stat") == "/proc/*/stat"
    assert normalize_path("/tmp/tmpa8f3k2") == "/tmp/*"
    assert normalize_path("/usr/local/lib/python3.13/json/decoder.py") == "/usr/local/lib/python3.13/*"


def test_learn_known_and_roundtrip(tmp_path):
    b = Baseline()
    assert b.learn("web", ev("exec", path="/usr/bin/ping"))
    assert not b.learn("web", ev("exec", path="/usr/bin/ping"))        # already known
    b.learn("web", ev("open", path="/proc/77/stat"))
    b.save(tmp_path / "b.json")
    b2 = Baseline.load(tmp_path / "b.json")
    assert b2.known("web", ev("open", path="/proc/999/stat"))
    assert not b2.known("web", ev("exec", path="/bin/sh"))
    assert not b2.known("other", ev("exec", path="/usr/bin/ping"))     # profiles are per container


def test_rules():
    b = Baseline()
    assert classify("w", ev("exec", path="/bin/bash"), b).severity == "high"
    assert classify("w", ev("exec", path="/usr/bin/python3.13"), b).severity == "high"
    assert classify("w", ev("exec", path="/usr/bin/convert"), b).severity == "medium"
    assert classify("w", ev("open", path="/etc/shadow"), b).severity == "high"
    assert classify("w", ev("open", path="/proc/1/environ"), b).rule == "sensitive-file"
    assert classify("w", ev("open", path="/srv/data.txt"), b).severity == "low"
    assert classify("w", ev("conn", dest="203.0.113.10:4444"), b).severity == "high"
    assert classify("w", ev("conn", dest="10.0.0.5:5432"), b).severity == "medium"


def test_scores_add_up_inside_window_only():
    d = Detector(Baseline(), threshold=10, window=10)
    responses = [d.feed("w", ev("open", path=f"/srv/f{i}", ts=i * 20))[1] for i in range(12)]
    assert not any(responses)                                        # 1 point every 20 s never adds up
    d = Detector(Baseline(), threshold=10, window=10)
    out = [d.feed("w", ev("conn", dest=f"10.0.0.{i}:80", ts=i))[1] for i in range(4)]
    assert out == [False, False, False, True]                        # 4 x medium(3) in 4 s


def test_replay_of_real_capture():
    """Events recorded by the real eBPF sensor during the demo: normal traffic, then the attack."""
    base = Baseline.load(FIX / "baseline.json")
    d = Detector(base)
    events = [json.loads(l) for l in (FIX / "attack_events.jsonl").read_text().splitlines()]
    first_attack = next(i for i, e in enumerate(events) if e["kind"] == "exec" and e["path"].endswith("/cat"))
    hits = [(i, d.feed("selfheal-lab", e)) for i, e in enumerate(events)]
    flagged = [i for i, (f, _) in hits if f]
    responded = [i for i, (_, r) in hits if r]
    injected_shell = next(i for i, e in enumerate(events) if "/etc/shadow" in e.get("argv", []) and e["path"] == "/bin/sh")
    assert all(i > injected_shell for i in flagged)                 # nothing flagged during normal traffic
    assert responded[0] == first_attack                             # respond exactly on `cat /etc/shadow`


class FakeSensor:
    def __init__(self):
        self.calls = []

    def freeze(self, cid):
        self.calls.append(("freeze", cid))
        return {"ts": 0.005}

    def procs(self, cid):
        self.calls.append(("procs", cid))
        return {"frozen": True, "processes": [{"pid": 1, "ppid": 0, "state": "S", "cmd": "sh", "tcp": []}]}


def fake_docker(labels):
    calls = []

    def run(*args):
        calls.append(args)
        if args[0] == "inspect":
            return json.dumps([{"Config": {"Labels": labels, "Image": "img"},
                                "NetworkSettings": {"Networks": {"labnet": {}}}}])
        if args[0] == "diff":
            return "A /tmp/loot\n"
        return ""
    return run, calls


def test_responder_refuses_unlabeled_container(tmp_path):
    s = FakeSensor()
    run, calls = fake_docker({})
    f = classify("db", ev("exec", path="/bin/sh"), Baseline())
    assert Responder(s, tmp_path, run, log=lambda m: None).respond("c1", "db", f, [f], deque()) is None
    assert s.calls == [] and all(c[0] == "inspect" for c in calls)


def test_responder_freezes_collects_isolates(tmp_path):
    s = FakeSensor()
    run, calls = fake_docker({"selfhealer.watch": "true"})
    f = classify("web", ev("exec", path="/bin/sh"), Baseline())
    d = Responder(s, tmp_path, run, log=lambda m: None).respond("c1", "web", f, [f], deque())
    assert [c[0] for c in s.calls] == ["freeze", "procs"]
    assert ("network", "disconnect", "-f", "labnet", "c1") in calls
    r = json.loads((d / "report.json").read_text())
    assert r["cgroup_frozen"] and r["filesystem_changes"] == ["A /tmp/loot"] and r["timeline"]["frozen_after_ms"] == 5.0
    assert "Incident: web" in (d / "report.md").read_text()
