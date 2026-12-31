"""Read-only, bounded search. Never launch discovered executables or modify disks."""
import os, socket, re, stat, time, subprocess, hashlib
from pathlib import Path
win=os.name=="nt"
if (win and socket.gethostname().lower()!="noteri") or (not win and os.environ.get("RUNNER_NAME")!="Noteri-linux-validate213"): raise SystemExit(1)
def emit(k,v):
    print("ISO1705 %s=%s"%(k,v),flush=True)
names={"linux1705.qcow2","qemu-system-x86_64.exe","qemu-img.exe","qemu-io.exe","qemu-system-x86_64","qemu-img","qemu-io"}
found=set()
running=set()
def record(p):
    if p.name.lower() not in names or p.is_symlink():return
    found.add(p)
if win:
    ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    query=r"""
    $q=@(Get-CimInstance Win32_Process -Filter "Name='qemu-system-x86_64.exe'" -ErrorAction Stop)
    $q.Count
    foreach($p in $q){
      if($p.ExecutablePath){$p.ExecutablePath}
      if($p.CommandLine -match '(?i)([a-z]:\\[^",\r\n]*?linux1705\.qcow2)'){$Matches[1]}
    }
    """
    r=subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",query],capture_output=True,timeout=20)
    if r.returncode==0:
        lines=r.stdout.decode(errors="ignore").splitlines()
        emit("system_processes",int(lines[0]))
        for line in lines[1:]:
            if re.fullmatch(r'(?i)[a-z]:\\[^"\r\n]+',line):
                p=Path(line)
                if p.exists():record(p);running.add(p)
else:
    for p in Path('/proc').glob('[0-9]*/exe'):
        try:
            exe=p.resolve(strict=True)
            if exe.name=='qemu-system-x86_64':
                running.add(exe);record(exe)
                for fd in (p.parent/'fd').iterdir():
                    obj=fd.resolve(strict=True)
                    if obj.name.lower()=='linux1705.qcow2':running.add(obj);record(obj)
        except (OSError,RuntimeError):pass
start=time.monotonic()
errors=0
seen=set()
def children(p):
    global errors
    try:
        with os.scandir(p) as it:
            for e in it:
                if e.is_dir(follow_symlinks=False):
                    if win and e.stat(follow_symlinks=False).st_file_attributes & 1024:continue
                    yield Path(e.path)
                elif e.name.lower() in names:record(Path(e.path))
    except OSError:errors+=1
roots=[]
drives=[Path('C:/'),Path('D:/'),Path('E:/')] if win else [Path('/mnt/c'),Path('/mnt/d'),Path('/mnt/e')]
for d in drives:
    if not d.is_dir():continue
    emit('drive_'+(d.drive[0] if win else d.name).lower(),1)
    for p in children(d):
        if re.search('1705|reqsys|qemu|pc24|virtual|^vm|^tools|^lab',p.name,re.I):roots.append(p)
    for u in children(d/'Users'):
        for loc in [u,u/'AppData/Local',u/'AppData/Local/Programs',u/'AppData/Roaming',u/'Downloads',u/'scoop/apps']:
            for p in children(loc):
                if re.search('1705|reqsys|qemu|pc24|virtual|^vm|^tools|^lab',p.name,re.I):roots.append(p)
    roots.extend(d/n for n in ['ProgramData','Program Files','Program Files (x86)','dev','tools','opt','Temp','ProgramData/chocolatey/lib'])
if not win:roots.extend(map(Path,('/opt','/srv','/var/lib/libvirt','/usr/bin','/usr/local','/home')))
skip={'.git','node_modules','windows','winsxs','cache','browser','google','mozilla','packages','credentials','secrets','vault','.ssh','.aws','logs','history','_work','venv','.venv'}
from collections import deque
queue=deque((p,0) for p in roots if p.is_dir())
while queue and time.monotonic()-start<100 and len(seen)<55000:
    p,depth=queue.popleft()
    if p in seen or p.name.lower() in skip or p.is_symlink():continue
    seen.add(p)
    for c in children(p):
        if depth<7:queue.append((c,depth+1))
emit("directories",len(seen));emit("denied_or_missing",errors);emit("bounded",int(bool(queue)))
emit("matches",len(found))
for i,p in enumerate(sorted(found)[:16]):
    prefix="item%d_"%i
    s=str(p).replace("\\","/").lower()
    s=re.sub(r'/(users|home)/[^/]+/',r'/\1/profile/',s)
    emit(prefix+"path",re.sub('[^a-z0-9./:_-]','_',s)[:175])
    emit(prefix+"active_seen",int(p in running))
    try:
        st=p.stat()
        if not stat.S_ISREG(st.st_mode):continue
        emit(prefix+"bytes",st.st_size)
        with p.open("rb") as f:
            header=f.read(8)
        emit(prefix+"read",1)
        if p.name.lower().endswith("qcow2"):
            emit(prefix+"qcow_valid",int(header[:4]==b"QFI\xfb" and int.from_bytes(header[4:],"big") in (2,3)))
        else:emit(prefix+"binary_header",int(header.startswith((b"MZ",b"\x7fELF"))))
    except OSError as exc:emit(prefix+"read_error",exc.errno or 1)
