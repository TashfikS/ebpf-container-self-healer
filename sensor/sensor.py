"""Runs INSIDE the privileged sensor container (needs --privileged --pid=host --cgroupns=host).

stdout: one JSON event per line          stdin: commands from the daemon
  {"kind":"exec","container":ID,...}       WATCH id1,id2   only report these containers
  {"kind":"frozen",...}                    FREEZE id       write 1 to the container's cgroup.freeze (kernel-speed stop)
  {"kind":"procs",...}                     PROCS id        process list, open files and TCP connections (forensics)
                                           THAW id
"""
import glob
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

CG = "/sys/fs/cgroup/docker"
lock = threading.Lock()
watch: set[str] = set(a for a in sys.argv[1:] if a)
cg_to_cid: dict[int, str] = {}


def emit(obj):
    with lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def refresh_map():
    """cgroup v2 id == inode number of the container's cgroup directory."""
    cg_to_cid.clear()
    for d in glob.glob(f"{CG}/*"):
        name = os.path.basename(d)
        if len(name) == 64:
            cg_to_cid[os.stat(d).st_ino] = name


def container_of(cg: int) -> str | None:
    if cg not in cg_to_cid:
        refresh_map()
    return cg_to_cid.get(cg)


def full_id(prefix: str) -> str | None:
    return next((c for c in cg_to_cid.values() if c.startswith(prefix)), None) or (
        refresh_map() or next((c for c in cg_to_cid.values() if c.startswith(prefix)), None))


def tcp_conns(pid: int) -> list[dict]:
    states = {"01": "ESTABLISHED", "02": "SYN_SENT", "0A": "LISTEN", "06": "TIME_WAIT", "08": "CLOSE_WAIT"}
    out = []
    try:
        lines = open(f"/proc/{pid}/net/tcp").read().splitlines()[1:]
    except OSError:
        return out
    for ln in lines:
        p = ln.split()
        (la, lp), (ra, rp) = (x.split(":") for x in p[1:3])
        ip = lambda h: socket.inet_ntoa(struct.pack("<I", int(h, 16)))  # noqa: E731
        out.append({"local": f"{ip(la)}:{int(lp, 16)}", "remote": f"{ip(ra)}:{int(rp, 16)}",
                    "state": states.get(p[3], p[3])})
    return out


def procs(cid: str) -> dict:
    res = []
    try:
        pids = [int(x) for x in open(f"{CG}/{cid}/cgroup.procs").read().split()]
    except OSError:
        pids = []
    for pid in pids:
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
            status = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
            fds = []
            for fd in glob.glob(f"/proc/{pid}/fd/*"):
                try:
                    fds.append(os.readlink(fd))
                except OSError:
                    pass
            res.append({"pid": pid, "ppid": int(status.get("PPid", 0)), "state": status.get("State", ""),
                        "cmd": cmd, "exe": os.readlink(f"/proc/{pid}/exe"),
                        "files": sorted(f for f in set(fds) if f.startswith("/")), "tcp": tcp_conns(pid)})
        except OSError:
            continue
    try:
        frozen = "frozen 1" in open(f"{CG}/{cid}/cgroup.events").read()
    except OSError:
        frozen = None
    return {"kind": "procs", "container": cid, "frozen": frozen, "processes": res, "ts": time.time()}


def commands():
    for line in sys.stdin:
        cmd, _, arg = line.strip().partition(" ")
        if cmd == "WATCH":
            watch.clear()
            watch.update(a for a in arg.split(",") if a)
            refresh_map()
            emit({"kind": "watching", "containers": sorted(watch)})
        elif cmd in ("FREEZE", "THAW"):
            cid = full_id(arg)
            t = time.time()
            try:
                with open(f"{CG}/{cid}/cgroup.freeze", "w") as f:
                    f.write("1" if cmd == "FREEZE" else "0")
                emit({"kind": "frozen" if cmd == "FREEZE" else "thawed", "container": cid, "ts": t,
                      "took_us": round((time.time() - t) * 1e6)})
            except OSError as e:
                emit({"kind": "error", "container": arg, "error": str(e)})
        elif cmd == "PROCS":
            emit(procs(full_id(arg) or arg))


def main():
    subprocess.run(["mount", "-t", "tracefs", "nodev", "/sys/kernel/tracing"], capture_output=True)
    refresh_map()
    threading.Thread(target=commands, daemon=True).start()
    bt = subprocess.Popen(["bpftrace", "-B", "line", "/sensor/probes.bt"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, bufsize=1)
    for line in bt.stdout:
        parts = line.rstrip("\n").split(" ")
        if parts[0] == "Attached":
            emit({"kind": "ready", "probes": int(parts[1])})
            continue
        if parts[0] not in ("EXEC", "OPEN", "CONN") or len(parts) < 5:
            continue
        cid = container_of(int(parts[1]))
        if not cid or not any(cid.startswith(w) for w in watch):      # only watched containers
            continue
        ev = {"kind": parts[0].lower(), "container": cid, "pid": int(parts[2]), "comm": parts[3], "ts": time.time()}
        if parts[0] == "EXEC":
            ev["path"] = parts[4]
            ev["argv"] = [a for a in parts[5:] if a]
        elif parts[0] == "OPEN":
            ev["path"] = " ".join(parts[4:])
        else:
            ev["dest"] = f"{parts[4]}:{parts[5]}"
        emit(ev)


if __name__ == "__main__":
    main()
