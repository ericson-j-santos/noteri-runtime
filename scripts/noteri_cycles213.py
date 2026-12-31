"""Observe existing Noteri events only. Never invoke cycle or start a process."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import socket
import time
import subprocess

PIN = "d191e2a645717a6c4ebbfdf0ed8c35e26f1a0711"
root = Path(os.environ["LOCALAPPDATA"]) / "ReqSys" / "NoteriControlPlaneWatchdog"
script = root / "releases" / PIN / "scripts" / "noteri_control_plane_watchdog.py"

def check(ok, reason):
    if not ok:
        print("CYCLES blocked="+reason, flush=True)
        raise SystemExit(1)

def read(name):
    return json.loads((root / (name + ".json")).read_text(encoding="utf-8-sig"))

def observe():
    check(socket.gethostname().lower() == "noteri", "host")
    meta = read("metadata")
    check(meta["source_sha"] == PIN and Path(meta["release_script"]) == script, "metadata")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    check(digest == meta["release_sha256"], "digest")
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    query = r"""
$ErrorActionPreference='Stop'
$svc=New-Object -ComObject Schedule.Service
$svc.Connect()
$t=$svc.GetFolder('\Automation').GetTask('ReqSysNoteriControlPlaneWatchdog')
$a=$t.Definition.Actions.Item(1)
"task=$($t.State) result=$($t.LastTaskResult) last=$($t.LastRunTime.ToUniversalTime().ToString('yyyyMMddHHmmss')) pinned=$([int]$a.Arguments.ToLowerInvariant().Contains($env:SUPERVISOR_PATH.ToLowerInvariant())) instances=$($t.GetInstances(0).Count)"
try {
 $log='Microsoft-Windows-TaskScheduler/Operational'
 "history_enabled=$([int](Get-WinEvent -ListLog $log).IsEnabled)"
 Get-WinEvent -LogName $log -FilterXPath "*[EventData[Data[@Name='TaskName']='\Automation\ReqSysNoteriControlPlaneWatchdog']]" -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { "event=$($_.Id) utc=$($_.TimeCreated.ToUniversalTime().ToString('yyyyMMddHHmmss'))" }
} catch { "history_unavailable=1" }
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe' OR Name='python3.exe'" | Where-Object { $_.CommandLine -match 'noteri_control_plane_watchdog\.py' -and $_.CommandLine -match '\bwatch\b' } | ForEach-Object {
  @($_.ProcessId,$_.CreationDate.Ticks,($_.CommandLine.ToLowerInvariant().Contains($env:SUPERVISOR_PATH.ToLowerInvariant()))) | ConvertTo-Json -Compress
}
"""
    result = subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",query],env=dict(os.environ,SUPERVISOR_PATH=str(script)),capture_output=True,timeout=20)
    import re
    for line in result.stdout.decode(errors="ignore").splitlines():
        if re.fullmatch("[a-z0-9_ =-]{1,150}",line): print("CYCLES "+line,flush=True)
    check(result.returncode==0,"process_query")
    procs = [json.loads(line) for line in result.stdout.splitlines() if line.startswith(b'[')]
    print("CYCLES watchers=%d pinned=%d" % (len(procs), sum(p[2] for p in procs)), flush=True)
    check(len(procs) == 1 and procs[0][2], "active_version")
    return digest, procs[0]

try:
    print("CYCLES state_epoch=%d"%dt.datetime.fromisoformat(read("state")["observed_at"]).timestamp(),flush=True)
except Exception: print("CYCLES state_missing=1",flush=True)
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
    check(0 <= time.time()-stamp < 5 and observe()==initial, "continuity")
    events.append(int(stamp*1000))
    last = stamp
    print("CYCLES healthy=%d stamp=%d" % (len(events),events[-1]), flush=True)
check(len(events)==3, "timeout")
print("CYCLES proof="+initial[0]+"_"+str(int(start*1000))+"_"+"_".join(map(str,events)))
