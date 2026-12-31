"""Read capabilities and exercise a new scratch overlay only."""
import os, socket, shutil, subprocess, tempfile, hashlib
from pathlib import Path
def emit(key, value):
    print("ISO1705 "+key+"="+str(int(value)),flush=True)
def run(*args):
    return subprocess.run(args, capture_output=True,timeout=20,check=True).stdout
win=os.name=="nt"
if win:
    if socket.gethostname().lower()!="noteri": raise SystemExit(2)
    ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    result=run(str(ps),"-NoProfile","-NonInteractive","-Command",r"""
    $ErrorActionPreference='Stop'
    $c=Get-CimInstance Win32_ComputerSystem
    $p=Get-CimInstance Win32_Processor | Select-Object -First 1
    [int]$c.HypervisorPresent
    [int]$p.VirtualizationFirmwareEnabled
    [int][bool](Get-Command Get-VM -ErrorAction SilentlyContinue)
    [int][bool](Get-Command WindowsSandbox.exe -ErrorAction SilentlyContinue)
    [int][bool](Get-Service vmms -ErrorAction SilentlyContinue | Where-Object Status -eq Running)
    [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1MB)
    """)
    for key,val in zip(["hypervisor","firmware","hyperv_cmd","sandbox","vmms","free_gib"],result.splitlines()):emit(key,int(val))
else:
    if os.environ.get("RUNNER_NAME")!="Noteri-linux-validate213":raise SystemExit(3)
    emit("kvm",os.access("/dev/kvm",os.R_OK|os.W_OK))
    emit("libvirt",os.access("/run/libvirt/libvirt-sock",os.R_OK|os.W_OK))
    emit("wsl","microsoft" in os.uname().release.lower())
    emit("native_pg",bool(shutil.which("pg_isready")))
def tool(name):
    path=shutil.which(name)
    if win and not path:
        exe=Path(os.environ["ProgramFiles"])/"qemu"/(name+".exe")
        if exe.is_file():path=str(exe)
    if path and Path(path).resolve().is_relative_to(Path.cwd().resolve()):return None
    return path
img,io=tool("qemu-img"),tool("qemu-io")
emit("qemu_system",bool(tool("qemu-system-x86_64")))
emit("qemu_img",bool(img))
emit("qemu_io",bool(io))
if img and io:
    with tempfile.TemporaryDirectory(prefix="check1705-") as directory:
        root=Path(directory)
        base=root/"test.raw"
        base.write_bytes(bytes(1048576))
        before=hashlib.sha256(base.read_bytes()).digest()
        for i in range(2):
            disk=str(root/str(i))
            run(img,"create","-f","qcow2","-F","raw","-b",str(base),disk)
            run(io,"-f","qcow2","-c","read -P 0 0 4096",disk)
            run(io,"-f","qcow2","-c","write -P 42 0 4096",disk)
            run(io,"-f","qcow2","-c","read -P 42 0 4096",disk)
            if hashlib.sha256(base.read_bytes()).digest()!=before:raise SystemExit(4)
    emit("overlay_clean",not root.exists())
