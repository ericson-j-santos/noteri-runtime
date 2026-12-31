"""Observe existing Noteri events only. Never invoke cycle or start a process."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import socket
import time
import win32com.client

PIN = "d191e2a645717a6c4ebbfdf0ed8c35e26f1a0711"
root = Path(os.environ["LOCALAPPDATA"]) / "ReqSys" / "NoteriControlPlaneWatchdog"
script = root / "releases" / PIN / "scripts" / "noteri_control_plane_watchdog.py"

def check(ok, reason):
    if not ok:
        raise SystemExit(reason)

def read(name):
    return json.loads((root / (name + ".json")).read_text(encoding="utf-8-sig"))

def observe():
    check(socket.gethostname().lower() == "noteri", "host")
    meta = read("metadata")
    check(meta["source_sha"] == PIN and Path(meta["release_script"]) == script, "metadata")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    check(digest == meta["release_sha256"], "digest")
    wmi = win32com.client.GetObject("winmgmts:")
    procs = [(p.ProcessId, p.CreationDate, str(script).lower() in p.CommandLine.lower())
             for p in wmi.ExecQuery("SELECT ProcessId,CreationDate,CommandLine FROM Win32_Process WHERE Name='python.exe' OR Name='pythonw.exe'")
             if p.CommandLine and script.name in p.CommandLine.lower() and "watch" in p.CommandLine.split()]
    print("CYCLES watchers=%d pinned=%d" % (len(procs), sum(p[2] for p in procs)), flush=True)
    check(len(procs) == 1 and procs[0][2], "active_version")
    return digest, procs[0]

initial = observe()
start = dt.datetime.now(dt.timezone.utc).timestamp()
last = start
events = []
deadline = time.monotonic() + 110
while len(events) < 3 and time.monotonic() < deadline:
    time.sleep(1)
    s = read("state")
    stamp = dt.datetime.fromisoformat(s["observed_at"]).timestamp()
    if stamp <= last:
        continue
    check(s["host"].lower()=="noteri" and s["service"]=="reqsys-noteri-control-plane-watchdog" and s["profile"]=="NORMAL", "identity")
    check(all(s[k] is True for k in ("ok","runner_running_before","runner_running_after")), "health")
    check(all(s[k] is False for k in ("runner_start_attempted","runner_started","reboot_performed","production_touched")), "activity")
    check(observe()==initial and 0 <= time.time()-stamp < 5, "continuity")
    events.append(int(stamp*1000))
    last = stamp
    print("CYCLES healthy=%d stamp=%d" % (len(events),events[-1]), flush=True)
check(len(events)==3, "timeout")
print("CYCLES proof="+initial[0]+"_"+str(int(start*1000))+"_"+"_".join(map(str,events)))
