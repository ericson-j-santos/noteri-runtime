"""Observe existing Noteri events only. Never invoke cycle or start a process."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import socket
import time
import subprocess

PIN = "0ffc674c005ab9118668ab7ae55955b047c15d54"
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
$all=$t.GetInstances(0)
"task=$($t.State) instances=$($all.Count)"
$cfg=$t.Definition.Settings
"exit=$($t.LastTaskResult) limit=$($cfg.ExecutionTimeLimit.ToLower()) retry=$($cfg.RestartCount) battery=$([int]$cfg.StopIfGoingOnBatteries) idle=$([int]$cfg.RunOnlyIfIdle)"
"last=$($t.LastRunTime.ToUniversalTime().ToString('yyyyMMddHHmmss')) history=$([int](Get-WinEvent -ListLog Microsoft-Windows-TaskScheduler/Operational).IsEnabled)"
if($t.State -ne 4){
 $since=$t.LastRunTime
 foreach($log in @('Application','System','Microsoft-Windows-TaskScheduler/Operational')){
  Get-WinEvent -FilterHashtable @{LogName=$log;StartTime=$since;EndTime=$since.AddMinutes(6)} -ErrorAction SilentlyContinue | Where-Object {$_.Id -in 41,42,1074,6008,2004 -or $_.Message -match 'python|ReqSysNoteriControlPlaneWatchdog'} | Select-Object -First 6 | ForEach-Object {"event=$($_.Id) utc=$($_.TimeCreated.ToUniversalTime().ToString('yyyyMMddHHmmss'))"}
 }
}
if($t.State -ne 4 -or $all.Count -ne 1 -or $t.Definition.Actions.Count -ne 1 -or $a.Type -ne 0){exit 41}
if($a.Arguments -ine $env:EXPECTED_ARGS -or $a.Path -notmatch '\\python(w)?\.exe$'){exit 42}
foreach($inst in $all){
 $inst.Refresh()
 if($t.LastRunTime.ToUniversalTime().Ticks -lt [long]$env:INSTALLED_TICKS){exit 44}
 $engine=[int]$inst.EnginePID
 $guid=([guid]$inst.InstanceGuid).ToString('N')
 "engine=$engine instance=$guid"
 if($engine -le 0 -or $inst.State -ne 4 -or $inst.Path -ine $t.Path -or $guid -eq '00000000000000000000000000000000'){exit 43}
 $null=Get-Process -Id $engine -ErrorAction Stop
 @($engine,$guid,$true) | ConvertTo-Json -Compress
}
"""
    result = subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",query],env=dict(os.environ,INSTALLED_TICKS=str(621355968000000000+int(dt.datetime.fromisoformat(meta['installed_at']).timestamp())*10000000),EXPECTED_ARGS=subprocess.list2cmdline([str(script),"watch","--runner-home",meta["runner_home"]])),capture_output=True,timeout=20)
    import re
    for line in result.stdout.decode(errors="ignore").splitlines():
        if re.fullmatch("[a-z0-9_ =-]{1,150}",line): print("CYCLES "+line,flush=True)
    print('CYCLES query_exit=%d'%result.returncode,flush=True)
    check(result.returncode==0,"process_query")
    procs = [json.loads(line) for line in result.stdout.splitlines() if line.startswith(b'[')]
    print("CYCLES instances=%d pinned=%d" % (len(procs), sum(p[2] for p in procs)), flush=True)
    check(len(procs) == 1 and procs[0][2], "active_version")
    return digest, procs[0]

try:
    print("CYCLES state_epoch=%d"%dt.datetime.fromisoformat(read("state")["observed_at"]).timestamp(),flush=True)
except Exception: print("CYCLES state_missing=1",flush=True)
print("CYCLES pending_replace=%d"%int((root/"state.json.tmp").exists()),flush=True)
initial = observe()
anchor = time.time()
time.sleep(121)
check(observe()==initial,"instance_changed")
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
    check(not events or 12 <= stamp-last <= 25,"cadence")
    events.append(int(stamp*1000))
    last = stamp
    print("CYCLES healthy=%d stamp=%d" % (len(events),events[-1]), flush=True)
check(len(events)==3, "timeout")
print("CYCLES proof="+initial[0]+"_"+str(int(anchor*1000))+"_"+str(int(start*1000))+"_"+"_".join(map(str,events)))
