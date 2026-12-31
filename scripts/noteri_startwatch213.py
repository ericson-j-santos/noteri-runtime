"""Start only the existing verified idle task, once."""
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


import sys
import noteri_control_plane_watchdog as watchdog
check(sys.argv[1:]==["--start-existing"],"intent")
check(socket.gethostname().lower()=="noteri" and watchdog.runtime_profile()=="NORMAL","profile")
m=read("metadata")
check(m["source_sha"]==PIN and Path(m["release_script"])==script,"version")
check(hashlib.sha256(script.read_bytes()).hexdigest()==m["release_sha256"] in ("d36cd44462162d099aae4bf5b7d3bf5755b6200d0293622145ecd03190e93248","7699e2088d888d6c22a753f71bd7f238b907509f9ee9db0abdbd3565bfda915d"),"digest")
args=subprocess.list2cmdline([str(script),"watch","--runner-home",m["runner_home"]])
ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
cmd=r"""
$ErrorActionPreference='Stop'
$s=New-Object -ComObject Schedule.Service
$s.Connect()
$t=$s.GetFolder('\Automation').GetTask('ReqSysNoteriControlPlaneWatchdog')
$d=$t.Definition
$a=$d.Actions.Item(1)
if($d.Actions.Count -ne 1 -or $a.Type -ne 0 -or $a.Arguments -ine $env:EXPECTED_ARGS -or $a.Path -notmatch '\\python(w)?\.exe$' -or !(Test-Path -LiteralPath $a.Path -PathType Leaf)){exit 31}
if($d.Settings.MultipleInstances -ne 2 -or $d.Principal.RunLevel -ne 0 -or !$t.Enabled){exit 32}
if($t.State -eq 4){
 if($t.LastRunTime.ToUniversalTime().Ticks -ge [long]$env:INSTALLED_TICKS){exit 0}
 $active=$t.GetInstances(0)
 if($active.Count -ne 1){exit 36}
 foreach($item in $active){
  $item.Refresh()
  if($item.Path -ine $t.Path -or $item.State -ne 4){exit 37}
  if(([guid]$item.InstanceGuid).ToString('N') -ne 'a3b43c5992e245cd8a0ff7bd096403db'){exit 38}
  if($item.EnginePID -ne 53676){exit 39}
  $item.Stop()
 }
 for($i=0;$i -lt 16 -and $t.State -ne 3;$i++){Start-Sleep -Milliseconds 500}
}
if(Get-CimInstance Win32_Process -Filter "Name like 'python%.exe'" | Where-Object { $_.CommandLine -match 'noteri_control_plane_watchdog\.py' }){exit 33}
if($t.State -ne 3 -or $t.GetInstances(0).Count -ne 0){exit 34}
$instance=$t.Run($null)
Start-Sleep -Seconds 4
if($t.State -ne 4 -or $t.GetInstances(0).Count -ne 1){exit 35}
"""
sys.exit(subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",cmd],env=dict(os.environ,INSTALLED_TICKS=str(621355968000000000+int(dt.datetime.fromisoformat(m['installed_at']).timestamp())*10000000),EXPECTED_ARGS=args),timeout=25).returncode)
