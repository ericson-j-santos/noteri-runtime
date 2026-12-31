"""Bind the independently verified issuer without minting a session."""
import os,sys,json,hashlib,tempfile,ctypes,time
from pathlib import Path
from noteri_issuer213 import preflight,check,canon,prove,load,wrapping_key,TRANSPORT,readiness
PIN="79130a01ddc118ae4fcbd2f37b1e169428e3509e05d5a897f2e30107f9ac09d4"
RULES="8b1314b304b4a2f4ae1ea5d21da1f8b0225ac294"
def unique(items):
    data=dict(items)
    check(len(data)==len(items),71)
    return data

def read(path):
    check(path.resolve(strict=True)==path and path.is_file() and path.stat().st_size<524288,72)
    return json.loads(path.read_bytes(),object_pairs_hook=unique)

def bind(data,proof):
    check(data.get("require_session_bootstrap") is True and data.get("require_preflight_snapshot") is True
          and data.get("platform")=="windows",73)
    check(hashlib.sha256(canon(proof)).hexdigest()==PIN,74)
    trust=dict(TRANSPORT,public_key=proof["identity"]["key"],issuer_proof_sha256=PIN,
               require_independent_approval=True,max_session_seconds=300,one_shot=True)
    if "validator213_954" in data:
        check(data["validator213_954"]==trust,75)
    return dict(data,validator213_954=trust)

def install(path,old,new,exists):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(canon(new))
        f.flush()
        os.fsync(f.fileno())
    try:
        check(read(Path(f.name))==new,76)
        if exists:
            backup=path.with_name("policy.before-validator213.json")
            check(not os.path.lexists(backup) and read(path)==old,77)
            replace=ctypes.WinDLL("kernel32.dll",winmode=0x800).ReplaceFileW
            check(replace(str(path),f.name,str(backup),0,None,None),78)
            check(read(backup)==old,79)
        else:
            os.link(f.name,path)
    finally:
        if os.path.exists(f.name):
            os.unlink(f.name)

def version_status(data,now):
    from datetime import datetime
    if data.get("runner_version")!="2.338.0":return "unverified"
    for key in ("registration_deprecates_at","runtime_deprecates_at"):
        if key not in data:return "unverified"
        if data[key] is None:continue
        try:
            stamp=datetime.fromisoformat(data[key].replace("Z","+00:00"))
            if stamp.tzinfo is None:return "unverified"
            if stamp<=now:return "registration_blocked" if key.startswith("registration") else "runtime_blocked"
        except (ValueError,TypeError,AttributeError):return "unverified"
    return "supported"


def access213(desktop,*,version=False,reader=False):
    import subprocess
    local=Path(os.environ["LOCALAPPDATA"])
    cli=next((q for q in (Path(r"C:\Program Files\GitHub CLI\gh.exe"),local/"Programs"/"GitHub CLI"/"gh.exe")
              if q.is_file() and q.resolve()==q),None)
    if cli is None:return "cli_missing"
    env={k:v for k,v in os.environ.items() if k.upper() in
         {"USERPROFILE","SYSTEMROOT","WINDIR","LOCALAPPDATA","APPDATA","TEMP","TMP","SYSTEMDRIVE"}}
    env.update(GH_HOST="github.com",GH_PROMPT_DISABLED="1",GIT_TERMINAL_PROMPT="0")
    def get(path):
        proc=subprocess.run([str(cli),"api","--method","GET",path],stdin=subprocess.DEVNULL,
                            capture_output=True,timeout=6,env=env)
        return json.loads(proc.stdout) if not proc.returncode else {}
    try:
        user=get("user")
        if not user.get("login"):return "no_session"
        if user["login"].casefold()!="ericson-j-santos":return "other_account"
        if reader:
            def read_run(path):
                import re
                prefix="repos/"+REPO+"/actions/runs/"
                check(path.startswith(prefix) and re.fullmatch(r"[1-9][0-9]{0,19}(/attempts/1/jobs[?]per_page=100)?",path[len(prefix):]),107)
                result=get(path)
                check(isinstance(result,dict) and result,108)
                return result
            return read_run
        if version:
            from datetime import datetime,timezone
            return version_status(get("repos/ericson-j-santos/noteri-runtime/actions/runners/deprecations/2.338.0"),datetime.now(timezone.utc))
        repo="repos/ericson-j-santos/reqsys-engineering-orchestrator/"
        if desktop:
            return "read_ok" if get(repo+"commits/"+"d23240cbd12265ddb41473ab1ee849829f6d20fe").get("sha")=="d23240cbd12265ddb41473ab1ee849829f6d20fe" else "read_denied"
        data=get(repo+"actions/runners?per_page=100")
        if data.get("total_count")!=len(data.get("runners",[])):return "registry_unavailable"
        matches=[r for r in data["runners"] if r["name"]=="DESKTOP-PDQK954-orchestrator-dev"]
        if not matches:return "not_registered"
        if len(matches)!=1 or matches[0]["id"]==21:return "conflict"
        if not {"self-hosted","desktop-pdqk954","orchestrator-dev"}<={l["name"] for l in matches[0]["labels"]}:return "labels_missing"
        return "online" if matches[0]["status"]=="online" else "offline"
    except (KeyError,ValueError,OSError,subprocess.TimeoutExpired):return "unavailable"


def link_probe(folder,create,window=None):
    import base64,ssl,subprocess,tempfile,hashlib
    server=True
    import time
    for attempt in range(4):
        status,pair=private_link("Noteri","DESKTOP-PDQK954") if server else private_link("DESKTOP-PDQK954","Noteri")
        if pair or status!="unresolved":break
        time.sleep(2)
    if not pair:raise SystemExit({"unresolved":121,"ambiguous":122,"rejected":123,"wrong_host":124}.get(status,111))
    dest=folder/"private-link213.json"
    expected=dict(noteri_endpoint=dict(address=pair[0 if server else 1],port=49213,server_name="noteri.pc24x7.internal"),
                  peer=pair[1],role="server" if server else "client",route=status)
    if create or window is not None:
        if server:
            if folder!=preflight() or (not target213(readiness(folder.parent)) if window is not None else readiness(folder.parent)["github"]!="absent"):raise SystemExit(112)
            cert=(folder.parent/"validator213-noteri-server-v1.cer").read_bytes()
        else:
            p.verify_issuer(folder,None)
            cert=ssl.PEM_cert_to_DER_cert(p.exact(folder/"desktop.pem").read_text())
        script='\n$ErrorActionPreference=\'Stop\'\n$src=@\'\nusing System;\nusing System.IO;\nusing System.Net;\nusing System.Net.Sockets;\nusing System.Net.Security;\nusing System.Security.Authentication;\nusing System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n\npublic static class Validator213 {\n static string Hash(X509Certificate c) {\n  using (var h=SHA256.Create()) return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-","").ToLowerInvariant();\n }\n static void Require(bool value) { if (!value) throw new InvalidOperationException(); }\n static bool Direct(X509Certificate2 cert, X509Certificate2 root, string usage) {\n  using (var chain=new X509Chain()) {\n   chain.ChainPolicy.ExtraStore.Add(root);\n   chain.ChainPolicy.ApplicationPolicy.Add(new Oid(usage));\n   chain.ChainPolicy.VerificationFlags=X509VerificationFlags.AllowUnknownCertificateAuthority;\n   // Offline authority. Only two exact pinned leaves with a direct path are admitted.\n   chain.ChainPolicy.RevocationMode=X509RevocationMode.NoCheck;\n   if (!chain.Build(cert) || chain.ChainElements.Count!=2 ||\n       Hash(chain.ChainElements[1].Certificate)!=Hash(root)) return false;\n   foreach (var s in chain.ChainStatus)\n    if(s.Status!=X509ChainStatusFlags.UntrustedRoot && s.Status!=X509ChainStatusFlags.NoError) return false;\n   foreach (var ext in cert.Extensions) {\n    var eku=ext as X509EnhancedKeyUsageExtension;\n    if (eku!=null) foreach(Oid oid in eku.EnhancedKeyUsages) if(oid.Value==usage) return true;\n   }\n   return false;\n  }\n }\n static void Write(string line) { Console.WriteLine(line);Console.Out.Flush(); }\n public static void Run() {\n  var root=new X509Certificate2(Convert.FromBase64String(Console.ReadLine()));\n  var pub=new X509Certificate2(Convert.FromBase64String(Console.ReadLine()));\n  bool server=Console.ReadLine()=="server";\n  string local=Console.ReadLine(),peer=Console.ReadLine();\n  string own=server?"504aa2aa7727435e9fb1e818744c1b064e5f25efc1280d16e1a6400ca65e52d6":"ac9c4b24088dee6534591cea6bfc183e689e5d336889d357d2c431d4be628f09", other=server?"ac9c4b24088dee6534591cea6bfc183e689e5d336889d357d2c431d4be628f09":"504aa2aa7727435e9fb1e818744c1b064e5f25efc1280d16e1a6400ca65e52d6";\n  string usage="1.3.6.1.5.5.7.3.";\n  Require(Hash(root)=="2bf9d853c1a076e0c7f279f3e1bb113c958054dbd12d0c85155ba8eef83f4e3b" && Hash(pub)==own && !pub.HasPrivateKey && Direct(pub,root,usage+(server?"1":"2")));\n  string name=server?"PC24x7-Validator213-Noteri-Server-v1":"PC24x7-Validator213-954-v1";\n  using(var key=CngKey.Open(name,CngProvider.MicrosoftSoftwareKeyStorageProvider))\n  using(var rsa=new RSACng(key))\n  using(var bound=pub.CopyWithPrivateKey(rsa)){\n    Require(!key.IsMachineKey && key.ExportPolicy==CngExportPolicies.None && key.KeyUsage==CngKeyUsages.Signing && rsa.KeySize==3072);\n    TcpClient tcp=null;\n    if(server){\n      var listener=new TcpListener(IPAddress.Parse(local),49213);\n      listener.ExclusiveAddressUse=true;\n      try{\n        listener.Start(1);\n        var a=listener.BeginAcceptTcpClient(null,null);\n        if(!a.AsyncWaitHandle.WaitOne(210000))Environment.Exit(113);\n        tcp=listener.EndAcceptTcpClient(a);\n      }finally{listener.Stop();}\n    }else{\n      var deadline=DateTime.UtcNow.AddSeconds(110);\n      while(tcp==null && DateTime.UtcNow<deadline){\n        var c=new TcpClient(new IPEndPoint(IPAddress.Parse(local),0));\n        try{\n          var a=c.BeginConnect(IPAddress.Parse(peer),49213,null,null);\n          if(!a.AsyncWaitHandle.WaitOne(4000))throw new SocketException();\n          c.EndConnect(a);tcp=c;\n        }catch(SocketException){c.Close();System.Threading.Thread.Sleep(3000);}\n      }\n      if(tcp==null)Environment.Exit(114);\n    }\n    using(tcp){\n      Require(((IPEndPoint)tcp.Client.RemoteEndPoint).Address.ToString()==peer);\n      tcp.ReceiveTimeout=10000;tcp.SendTimeout=10000;\n      RemoteCertificateValidationCallback check=delegate(object s,X509Certificate remote,X509Chain chain,SslPolicyErrors errors){\n        return remote!=null && Hash(remote)==other && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors)==0 &&\n          Direct(new X509Certificate2(remote),root,usage+(server?"2":"1"));\n      };\n      using(var tls=new SslStream(tcp.GetStream(),false,check,delegate(object sender,string target,X509CertificateCollection certs,X509Certificate remote,string[] issuers){return bound;})){\n        if(server)tls.AuthenticateAsServer(bound,true,SslProtocols.Tls12,false);\n        else tls.AuthenticateAsClient("noteri.pc24x7.internal",new X509CertificateCollection{bound},SslProtocols.Tls12,false);\n        Require(tls.IsAuthenticated && tls.IsMutuallyAuthenticated && tls.IsEncrypted && Hash(tls.RemoteCertificate)==other && Hash(tls.LocalCertificate)==own);\n        byte[] n=new byte[32], m=new byte[32];\n        using(var rng=RandomNumberGenerator.Create())rng.GetBytes(n);\n        tls.Write(n,0,32);tls.Flush();\n        for(int i=0;i<32;){int count=tls.Read(m,i,32-i);Require(count>0);i+=count;}\n        byte[] all=new byte[64];Array.Copy(server?n:m,all,32);Array.Copy(server?m:n,0,all,32,32);\n        using(var h=SHA256.Create())Write(BitConverter.ToString(h.ComputeHash(all)).Replace("-","").ToLowerInvariant());\n      }\n    }\n  }\n }\n}\n\'@\ntry {\n Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop\n [Validator213]::Run()\n} catch { exit 115 }\n'
        args=["MIIEITCCAomgAwIBAgIQJhwuPFLS6J9PBfQFafI1uDANBgkqhkiG9w0BAQsFADApMScwJQYDVQQDDB5QQzI0eDcgVmFsaWRhdG9yMjEzIFByaXZhdGUgQ0EwHhcNMjYxMjMxMDMwOTI1WhcNMjgxMjMxMDMxODUwWjApMScwJQYDVQQDDB5QQzI0eDcgVmFsaWRhdG9yMjEzIFByaXZhdGUgQ0EwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQC2xqDZgqQOSbAcjQRFCi1CtlwCwcXsEF1r7UslAUg+kCMbm27i6is9b9M/th4QortYD6i1+a7Gimy0Ejum1fIZNmhlm9MORah9Xtcs8XSKbW+EPUprQ9GB0HYnMB/d5szIVRRUvO0EVSozo6bulvGqfh1KYXTImAFKSTzoPXh2ExTmX8pfNY4CkEeRkOP8Fi9GzEZiCK12QXPEa2dVHfdKMSTZWKZet0i+AR2c/2RTMWD6Esq3xkMtKyldS7cIKaZU1svQYus0GJmkfJIsTxUOsJPKIEZ1Ha7HS+okI2krDZbADuBvbo7poE3fIBht+O5NSmTRvgjv44LDxkoD1aZ0BhjTud3mkxmZ5d3hVVVyTGOhXkklIPa6hBykP547CLs4kfKtlY2KR2MKJ0IscfIwCqZaN/zWx9PzxSfy3ra9KqaibUA79l6nyraL+fgpl7xtv8VVv2qAWPu6qrXVE2mSjLhsAyVXvJ57A0YsMHGtQtQ9lF3oQYnJmH3Tt1h7VNECAwEAAaNFMEMwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFFJ55QNfJYB6NyKw8F6EbDz7HETgMA0GCSqGSIb3DQEBCwUAA4IBgQBJPZe6VgY7h2wON9FIHnb+CTKi3zglgHuNCt422zcAJUQfDvdSvs+fvENctDB7LkVJu/qRVn/15oauHk67cOdaBmKp6QXC0Z+2aALEU4p8Okaf9zQDmhEuFpcqhe/mqbiOmEw6Jf/hKAcYZ7QJ3eDO3Q8Hi87UWs1njPJIV3i7pywHjtvC+kFM130R9tQB7uFDizIf0MH0gIserguIy1EJ3plqcadisSJtQxdcZnB+lAasszFN3c/xy6+lMTbEwDGNj269H1M8mzgf4iPUx6sa5OJ+LquaEKxOZANuAL8PCzPr9Qq96TebSXeksbCR7XcIuTyn13baxxtALTd+6L6O4xBJvvMaC/m6YNzipSBa+EYsKYgVdf1ty5FMYx5MxiT0vDcNvcrobXExVcPOz2DXXvJT+5jlodYNmUnykFmGusBIiyMSzuZqvTK6eY79A/YYc5vl8Q6yfmyRIlrZImY8dNIF4dpQCUV3VUx7g/0lSw5YTYXK+7wOhI66tIp+vWc=",base64.b64encode(cert).decode(),expected["role"],*pair]
        if window is not None:
            record=read(dest)
            check(record==dict(expected,proof="2fc34860d2221f0b348c886eab5ece26e75e6ddac3f85ed4fec585e34ba9a594"),118)
            return pair_server213(script,args,window)
        res=subprocess.run([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe","-NoProfile",
            "-NonInteractive","-EncodedCommand",base64.b64encode(script.encode("utf-16le")).decode()],
            input=("\n".join(args)+"\n").encode(),capture_output=True,timeout=235)
        if res.returncode:raise SystemExit(res.returncode if res.returncode in (113,114,115) else 116)
        digest=res.stdout.strip().decode("ascii")
        if len(digest)!=64 or len(bytes.fromhex(digest))!=32:raise SystemExit(117)
        if not os.path.lexists(dest):
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as f:
                f.write(json.dumps(dict(expected,proof=digest),sort_keys=True).encode())
                f.flush()
                os.fsync(f.fileno())
            try:os.link(f.name,dest)
            finally:os.unlink(f.name)
    if not dest.is_file() or dest.resolve()!=dest or dest.stat().st_size>2048:raise SystemExit(118)
    record=json.loads(dest.read_bytes())
    proof=record.pop("proof")
    if record!=expected or (create and digest!=proof):raise SystemExit(119)
    print(json.dumps(dict(proof=proof)))
    return 0


def private_link(local,remote):
    import socket,ipaddress
    if socket.gethostname().casefold()!=local.casefold():return "wrong_host",None
    status,pair=private_peer(local,remote)
    if status=="available":return "overlay",pair
    if status not in {"not_installed","missing","inactive"}:return status,None
    # Resolve only the assigned peer. No discovery packets to arbitrary ports.
    def private(ip):
        return any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    def names(host):
        return {ipaddress.IPv4Address(i[4][0]) for i in socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_STREAM)}
    try:
        try:peer=names(remote)
        except socket.gaierror:peer=names(remote+".local")
        own=names(local)
        if len(peer)!=1:return "ambiguous",None
        dest,=peer
        if not private(dest) or dest in own:return "rejected",None
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
            route.connect((str(dest),443))
            src=ipaddress.IPv4Address(route.getsockname()[0])
        if src not in own or not private(src) or src==dest:return "rejected",None
        return "lan_candidate",(str(src),str(dest))
    except (OSError,ValueError):return "unresolved",None


def private_peer(local,remote):
    import subprocess,ipaddress
    cli=Path(r"C:\Program Files\Tailscale\tailscale.exe")
    if not cli.is_file() or cli.resolve()!=cli:return "not_installed",None
    try:
        proc=subprocess.run([str(cli),"status","--json"],stdin=subprocess.DEVNULL,
            capture_output=True,timeout=6,env={k:v for k,v in os.environ.items() if k.upper() in
            {"SYSTEMROOT","WINDIR","LOCALAPPDATA","USERPROFILE","PROGRAMDATA"}})
        if proc.returncode:return "unavailable",None
        data=json.loads(proc.stdout)
        if not isinstance(data,dict):return "unverified",None
        own=data.get("Self")
        if not isinstance(own,dict):return "inactive",None
        if data.get("BackendState")!="Running":return "inactive",None
        if data.get("Peer") is None:return "missing",None
        if not isinstance(data["Peer"],dict):return "unverified",None
        if data["BackendState"]!="Running" or own["HostName"].casefold()!=local.casefold():return "inactive",None
        peers=[v for v in data["Peer"].values() if v["HostName"].casefold()==remote.casefold()]
        if len(peers)!=1:return "missing" if not peers else "ambiguous",None
        peer=peers[0]
        if peer["Online"] is not True or peer["ID"]==own["ID"]:return "offline",None
        def v4(item):
            addresses=[ipaddress.ip_address(s) for s in item["TailscaleIPs"]]
            addr,=[ip for ip in addresses if ip in ipaddress.ip_network("100.64.0.0/10")]
            return str(addr)
        pair=(v4(own),v4(peer))
        if pair[0]!=pair[1]:return "available",pair
    except (ValueError,KeyError,TypeError,OSError,AttributeError,subprocess.TimeoutExpired):
        pass
    return "unverified",None


def route_flags(folder):
    # Only report presence of configured fields. Never disclose host paths or addresses.
    keys=("noteri_endpoint","guest_endpoint","agent_root","desktop_root","approved_session")
    present=set()
    def visit(obj):
        if isinstance(obj,dict):
            present.update(k for k in keys if obj.get(k))
            for v in obj.values(): visit(v)
        elif isinstance(obj,list):
            for v in obj: visit(v)
    for directory in (folder.parent,folder):
        for f in directory.glob("*.json"):
            if directory==folder.parent and f.name!="policy.json" and "213" not in f.name: continue
            if f.name=="issuer213.json" or not f.is_file() or f.resolve()!=f or f.stat().st_size>524288: continue
            visit(json.loads(f.read_bytes()))
    return "".join("1" if k in present else "0" for k in keys)


def main(create):
    folder=preflight()
    path=folder.parent/"policy.json"
    proof=prove(load(folder/"issuer213.json"))
    check(wrapping_key(False)[1]==proof["identity"]["wrapper"],80)
    exists=os.path.lexists(path)
    if exists:
        old=read(path)
    else:
        check(create and os.environ.get("EXPECTED_RULES_SHA")==RULES,81)
        base=Path(os.environ["GITHUB_WORKSPACE"])/"_rules"/"config"/"command-gateway.policy.json"
        old=read(base)
        check(hashlib.sha256(canon(old)).hexdigest()=="e5f553e94bcc91a5423175218336db50c28825ef44e3f73833c38aafef8d5f3b",82)
    new=bind(old,proof)
    if old!=new:
        check(create and readiness(folder.parent)["github"]=="absent",83)
        install(path,old,new,exists)
    check(read(path)==new,84)
    audit=readiness(folder.parent)
    check(audit["policy"] and audit["issuer"] and not audit["session"],85)
    print(json.dumps(dict(audit=audit,pin=PIN,routes=route_flags(folder))))



DESKTOP_SHA="05bcf0ac679abcc50df24095c321a8a58659824d"
REPO="ericson-j-santos/desktop-pc24x7-runtime"

def check_live213(rid,run,jobs):
    check(str(run["id"])==rid,90)
    check(run["repository"]["full_name"]==REPO and run["head_sha"]==DESKTOP_SHA
          and run["head_branch"]=="main" and run["event"]=="workflow_dispatch"
          and run["status"]=="in_progress" and run["run_attempt"]==1 and run["workflow_id"]==475136604
          and run["actor"]["login"]==run["triggering_actor"]["login"]=="ericson-j-santos",91)
    matches=[j for j in jobs["jobs"] if j["name"]=="validator213"]
    check(len(matches)==1 and jobs["total_count"]==len(jobs["jobs"]),92)
    j=matches[0]
    check(j["status"]=="in_progress" and j["run_id"]==run["id"] and j["head_sha"]==DESKTOP_SHA
          and j["runner_name"]=="DESKTOP-PDQK954-runtime" and "self-hosted" in j["labels"]
          and any(s["name"]==TRANSPORT["operation"] and s["status"]=="in_progress" for s in j["steps"]),93)


def verify_request(request,run,jobs,trust,hardware):
    rid=request["run_id"]
    check(set(request)=={"run_id","desktop","machine","session_id","correlation_id"} and
          isinstance(rid,str) and rid.isascii() and rid.isdecimal() and str(run["id"])==rid,90)
    check_live213(rid,run,jobs)
    for k in ("session_id","correlation_id"):
        check(isinstance(request[k],str) and 1<=len(request[k])<=128 and request[k].isascii()
              and request[k].isprintable() and request[k].strip()==request[k],94)
    prefix=("r022-" if request["session_id"].startswith("r022-") else "v213-")+"4106da022f7d1ab598a506b0-"
    suffix=request["session_id"][len(prefix):]
    check(request["session_id"].startswith(prefix) and len(suffix)==32 and all(c in "0123456789abcdef" for c in suffix)
          and request["correlation_id"]=="desktop-213-"+rid,106)
    for k,pin in (("desktop","desktop_commitment"),("machine","debian_commitment")):
        check(hashlib.sha256(("host-compare-213-v1|"+request[k]).encode()).hexdigest()==TRANSPORT[pin],95)
    check(len({hardware,request["desktop"],request["machine"]})==3 and len(bytes.fromhex(hardware))==32,96)
    return dict(trust,desktop=request["desktop"],machine=request["machine"],noteri=hardware)


def supported213(deadline):
    status=access213(False,version=True)
    if status in ("unavailable","unverified","no_session") and deadline-time.time()>230:
        time.sleep(1)
        status=access213(False,version=True)
    return status=="supported"


def target213(audit,request=None):
    present=audit["github"]=="offline" and audit.get("validator_id")==22
    if request is None:return audit["github"]=="absent" or present
    return present if request["session_id"].startswith("r022-") else audit["github"]=="absent"


def approve_once(supervisor,stream,request,github_get,local_hardware,deadline):
    """Called only by the owner gateway on its authenticated 954 channel. No CLI grant."""
    import time
    from noteri_issuer213 import envelope_op,dec,enc,ed
    folder=preflight()
    path=folder.parent/"policy.json"
    old=read(path)
    record=load(folder/"issuer213.json")
    proof=prove(record)
    check(bind(old,proof)==old and wrapping_key(False)[1]==proof["identity"]["wrapper"],97)
    supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
    rid=request["run_id"]
    check(type(rid) is str and rid.isascii() and rid.isdecimal() and len(rid)<=20,90)
    url="repos/"+REPO+"/actions/runs/"+rid
    def validate():
        from concurrent.futures import ThreadPoolExecutor
        # Independent GETs share no credentials or mutable results.
        with ThreadPoolExecutor(max_workers=4) as pool:
            status=pool.submit(supported213,deadline)
            audit=pool.submit(readiness,folder.parent)
            run=pool.submit(github_get,url)
            jobs=pool.submit(github_get,url+"/attempts/1/jobs?per_page=100")
            check(status.result(),105)
            check(read(path)==old and target213(audit.result(),request),98)
            return verify_request(request,run.result(),jobs.result(),old["validator213_954"],local_hardware())
    trust=validate()
    now=int(time.time())
    check(deadline-now>=220,139)
    a=dict(operation=TRANSPORT["operation"],run_id=rid,workflow_sha=DESKTOP_SHA,issued=now,expires=min(now+300,deadline),
           session_id=request["session_id"],correlation_id=request["correlation_id"],write=True)
    check(now<a["expires"],99)
    binding={k:trust[k] for k in ("host","desktop","machine","noteri","desktop_tls_sha256",
             "guest_tls_sha256","noteri_tls_sha256","guest_public_key","public_key")}
    raw=b"PC24x7/213/session/v1\0"+canon(dict(repository=REPO,attempt=1,issuer="Noteri",binding=binding,approval=a))
    with (folder/("decision-"+rid+".sha256")).open("x",encoding="ascii") as f:
        f.write(hashlib.sha256(raw).hexdigest())
        f.flush()
        os.fsync(f.fileno())
    sig=envelope_op(dec(record["envelope"]),raw)
    ed(dec(trust["public_key"]),raw,sig)
    check(now<=time.time()<a["expires"]-210,140)
    check(validate()==trust and now<=time.time()<a["expires"]-210,99)
    supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
    return trust,a,enc(sig)



class ReservationSigner:
    """Single use. Only the pinned supervisor's verified guest challenge may be signed."""

    def __init__(self, gateway, policy_path, session_id, correlation_id):
        folder=preflight()
        check(policy_path.resolve(strict=True)==folder.parent/"policy.json")
        self.gateway=gateway
        self.path=policy_path
        self.policy=gateway.load_policy(policy_path)
        self.session=session_id
        self.correlation=correlation_id
        self.used=False
        self._validate()
        self.record=load(folder/"issuer213.json")
        identity=prove(self.record)["identity"]
        check(identity["key"]==self.trust["public_key"])
        check(wrapping_key(False)[1]==identity["wrapper"])

    def _validate(self):
        current=self.gateway.load_policy(self.path)
        check(current==self.policy and current.get("require_session_bootstrap") is True
              and current.get("require_preflight_snapshot") is True)
        trust=current["validator213_954"]
        check(all(trust[k]==TRANSPORT[k] for k in ("host","operation","guest_public_key",
                  "noteri_tls_sha256","desktop_tls_sha256","guest_tls_sha256")))
        check(len({trust["desktop"],trust["machine"],trust["noteri"]})==3)
        a=trust["approved_session"]
        check(a["write"] is True and a["session_id"]==self.session and self.session
              and a["correlation_id"]==self.correlation and self.correlation
              and a["operation"]==TRANSPORT["operation"] and a["run_id"]==os.environ["GITHUB_RUN_ID"]
              and a["workflow_sha"]==os.environ["GITHUB_WORKFLOW_SHA"]
              and os.environ["GITHUB_REPOSITORY"]=="ericson-j-santos/noteri-runtime"
              and os.environ["GITHUB_RUN_ATTEMPT"]=="1" and os.environ["RUNNER_NAME"]=="Noteri-runtime"
              and type(a["issued"]) is int and type(a["expires"]) is int
              and a["issued"]<=time.time()<a["expires"]<=a["issued"]+300)
        self.trust=trust

    def sign(self,raw):
        from noteri_issuer213 import ed,dec,envelope_op
        check(not self.used and type(raw) is bytes and len(raw)<=4096)
        self.used=True
        self._validate()
        ticket=json.loads(raw)
        trust=self.trust
        a=trust["approved_session"]
        check(type(ticket["issued"]) is int and a["issued"]<=ticket["issued"]<=time.time())
        expected=dict(operation=TRANSPORT["operation"],scope=["ericson-j-santos/desktop-pc24x7-runtime",
            "b7b0f5e918fee545bb14a3e90df79dfd21927743",TRANSPORT["host"],"ericson-j-santos/noteri-runtime",
            "114ae704b3769588b173aa8fc677d07ca8d7031f",self.correlation],
            route="73c38463c3c6ab1a4411b21f683f93006f86da39",agent="d23240cbd12265ddb41473ab1ee849829f6d20fe",
            session_id=self.session,account="pc24x7-validator",
            script_sha256="f94dc1d01eefb96883d1bd051b24164bd51e28e01ff45f40121919544bb797c9",
            origin="Noteri",isolated=True,running=True,channel_ready=True,write=True,
            desktop=trust["desktop"],machine=trust["machine"],noteri=trust["noteri"],
            guest_host=trust["desktop"],nonce=ticket["nonce"],issued=ticket["issued"],expires=a["expires"])
        check(raw==canon(expected) and len(bytes.fromhex(ticket["nonce"]))==32)
        marker=hashlib.sha256(canon([TRANSPORT["operation"],self.session])).hexdigest()
        path=self.gateway.secure_state_path(self.policy,"validator213","issued-"+marker+".json",create_parent=False)
        check(load(path)=={"nonce":ticket["nonce"]})
        signature=envelope_op(dec(self.record["envelope"]),raw)
        self._validate()
        check(load(path)=={"nonce":ticket["nonce"]})
        ed(dec(trust["public_key"]),raw,signature)
        return signature

def independently_read_213():
    # Verify visibility only. A past run never authorizes a new signature.
    try:
        get=access213(False,reader=True)
        if not callable(get):return "unavailable"
        path="repos/"+REPO+"/actions/runs/52972295559"
        run=get(path)
        jobs=get(path+"/attempts/1/jobs?per_page=100")
        if (run["head_sha"]!="c0cbddc2bec98345bbd38990590633967cf9ec9d" or run["workflow_id"]!=475136604
            or run["repository"]["full_name"]!=REPO or run["id"]!=52972295559
            or run["run_attempt"]!=1 or run["status"]!="completed"
            or jobs["total_count"]!=len(jobs["jobs"])):return "mismatch"
        matches=[j for j in jobs["jobs"] if j["name"]=="validator213" and j["run_id"]==run["id"]
                 and j["head_sha"]==run["head_sha"] and j["runner_name"]=="DESKTOP-PDQK954-runtime"
                 and "self-hosted" in j["labels"]]
        return "verified" if len(matches)==1 else "mismatch"
    except (Exception,SystemExit):
        return "unavailable"


def enforce_owner_213(gateway,policy,owner):
    # A materialized checkout is required in addition to a separate write grant.
    cwd=Path(__file__).resolve(strict=True).parent.parent
    reservation=gateway.enforce_session(policy,owner["session_id"],cwd,risk=2)
    sha=os.environ["GITHUB_WORKFLOW_SHA"]
    check(reservation["status"]=="materialized" and reservation["host"].casefold()=="noteri"
          and reservation["correlation_id"]==owner["correlation_id"]==os.environ["CORRELATION_ID"]
          and reservation["session_id"]==owner["session_id"]
          and reservation["base_head"]==reservation["worktree_head"]==sha==os.environ["GITHUB_SHA"]
          and reservation["base_status_count"]==0,109)
    state=gateway.git_state(cwd,True,policy)
    check(state.head==sha and state.status_count==0,110)


ACTION213="noteri.validator213.write213.dev"
SCOPE213="repo://noteri-runtime/environment/dev"

def validate_owner_action(risk,action,cwd,run,sha,sid):
    command=risk.validate_action(ACTION213,SCOPE213,action)
    binding=risk.validate_explicit_binding(action,cwd)
    script=cwd/"scripts"/"noteri_policy213.py"
    reference="issue-42-write213-"+run+"-"+sid
    check(action["environment"]=="dev" and binding.get("git_head")==sha==action["git_head"]
          and action["authorization_ref_sha256"]==hashlib.sha256(reference.encode()).hexdigest()
          and action["script_sha256"]==risk.sha256_file(script)
          and command==[sys.executable,str(script),"--confirm",TRANSPORT["operation"]],112)
    now=int(time.time())
    expires=int(risk.parse_utc(action["expires_at"]).timestamp())
    check(now<expires<=now+300,113)
    return now,expires


def governed_owner213(gateway,risk):
    e=os.environ
    rid=e["GITHUB_RUN_ID"]
    sid=e["SESSION_ID"]
    sha=e["GITHUB_WORKFLOW_SHA"]
    check(e["MODE"]=="write213" and e["GITHUB_RUN_ATTEMPT"]=="1"
          and e["RUNNER_NAME"]=="Noteri-runtime" and e["GITHUB_EVENT_NAME"]=="workflow_dispatch"
          and e["GITHUB_REPOSITORY"]=="ericson-j-santos/noteri-runtime"
          and e["GITHUB_ACTOR"]==e["GITHUB_TRIGGERING_ACTOR"]=="ericson-j-santos"
          and e["GITHUB_REF"]=="refs/heads/repair/noteri42-far4025-rc3-13a41985"
          and e["EXPECTED_RULES_SHA"]==RULES and e["GITHUB_SHA"]==sha==e["EXPECTED_WORKFLOW_SHA"]
          and e["CORRELATION_ID"]=="noteri-policy213-"+rid+"-1" and rid.isascii() and rid.isdecimal(),114)
    folder=preflight()
    policy=gateway.load_policy(folder.parent/"policy.json")
    config=risk.load_local_config(risk.default_config_path())
    action=config["actions"][ACTION213]
    now,expires=validate_owner_action(risk,action,Path(__file__).resolve().parent.parent,rid,sha,sid)
    owner=dict(operation=TRANSPORT["operation"],session_id=sid,correlation_id=e["CORRELATION_ID"],
               run_id=rid,workflow_sha=sha,issued=now,expires=expires)
    enforce_owner_213(gateway,policy,owner)
    check(bind(policy,prove(load(folder/"issuer213.json")))==policy and target213(readiness(folder.parent)),115)
    check(time.time()<expires,116)
    return dict(owner,write=True)


def verify_window213(nonce,body,get,verify):
    check(len(body)==104 and len(nonce)==32,119)
    run,session,sig=body[:8],body[8:40],body[40:]
    packet=b"PAIR"+hashlib.sha256(nonce+run+bytes.fromhex(DESKTOP_SHA)).digest()
    verify(b"PC24x7/213/lifetime/v1\0"+session+packet,sig)
    rid=str(int.from_bytes(run,"big"))
    path="repos/"+REPO+"/actions/runs/"+rid
    check_live213(rid,get(path),get(path+"/attempts/1/jobs?per_page=100"))
    return hashlib.sha256(b"verified-only"+nonce+body).digest()


class NoteriChannel213:
    """Two bounded exchanges on the existing mutually authenticated CNG stream."""
    def __init__(self,child,run_id):
        self.child=child
        self.run_id=run_id
        self.phase=0

    def _peer213(self,stream,expected):
        check(stream is self and self.child.poll() is None and expected==TRANSPORT["desktop_tls_sha256"],127)

    def _frame213(self,stream,message=None,timeout=10):
        import base64
        self._peer213(stream,TRANSPORT["desktop_tls_sha256"])
        if message is None:
            check(self.phase in (0,2),128)
            raw=base64.b64decode(self.child.stdout.readline(22000).strip(),validate=True)
            check(0<len(raw)<=16384,129)
            body=json.loads(raw,object_pairs_hook=unique)
            check(type(body) is dict and (self.phase or body.get("run_id")==self.run_id),130)
            self.phase+=1
            return body
        check(self.phase in (1,3),131)
        raw=canon(message)
        check(0<len(raw)<=16384,132)
        self.child.stdin.write(base64.b64encode(raw)+b"\n")
        self.child.stdin.flush()
        self.phase+=1

    def windows_validator213_once(self,*,operation,session_id,correlation_id,policy_path,gateway,noteri_stream,signer):
        from noteri_issuer213 import dec,ed,enc
        check(noteri_stream is self and operation==TRANSPORT["operation"],133)
        policy=gateway.load_policy(policy_path)
        trust=policy["validator213_954"]
        body=self._frame213(self)
        check(set(body)=={"binding","operation","request","evidence","nonce"} and body["operation"]==operation,134)
        challenge=body["binding"]["challenge"]
        check(type(challenge)==str and len(challenge)==64 and bytes.fromhex(challenge).hex()==challenge,135)
        binding=dict(host=TRANSPORT["host"],distribution="Debian",account="pc24x7-validator",
            desktop=trust["desktop"],machine=trust["machine"],noteri=trust["noteri"],session_id=session_id,
            correlation_id=correlation_id,script_sha256="f94dc1d01eefb96883d1bd051b24164bd51e28e01ff45f40121919544bb797c9",
            challenge=challenge)
        request=dict(binding,operation="HOST_BINDING_PROOF_ONLY",allow_start=False)
        proof=dict(binding,running=True,channel_ready=True)
        nonce=hashlib.sha256(canon(proof)).hexdigest()
        signed=dict(request_sha256=hashlib.sha256(canon(request)).hexdigest(),result=proof)
        check(canon(body["binding"])==canon(binding) and canon(body["request"])==canon(request)
              and body["nonce"]==nonce and set(body["evidence"])=={"payload","signature"}
              and canon(body["evidence"]["payload"])==canon(signed),136)
        ed(dec(trust["guest_public_key"]),canon(signed),dec(body["evidence"]["signature"]))
        approval=trust["approved_session"]
        now=int(time.time())
        check(approval["expires"]-now>=212 and gateway.load_policy(policy_path)==policy,137)
        payload=dict(operation=operation,scope=[REPO,"b7b0f5e918fee545bb14a3e90df79dfd21927743",
            TRANSPORT["host"],"ericson-j-santos/noteri-runtime","114ae704b3769588b173aa8fc677d07ca8d7031f",correlation_id],
            route="73c38463c3c6ab1a4411b21f683f93006f86da39",agent="d23240cbd12265ddb41473ab1ee849829f6d20fe",
            session_id=session_id,account=binding["account"],script_sha256=binding["script_sha256"],
            origin="Noteri",isolated=True,running=True,channel_ready=True,write=True,desktop=trust["desktop"],
            noteri=trust["noteri"],machine=trust["machine"],guest_host=trust["desktop"],nonce=nonce,
            issued=now,expires=approval["expires"])
        marker=hashlib.sha256(canon([operation,session_id])).hexdigest()
        path=gateway.secure_state_path(policy,"validator213","issued-"+marker+".json",create_parent=True)
        gateway.write_state_text(policy,path,json.dumps({"nonce":nonce}),exclusive=True)
        signature=signer.sign(canon(payload))
        check(gateway.load_policy(policy_path)==policy and approval["expires"]-time.time()>=210,138)
        self._frame213(self,message=dict(payload=payload,signature=enc(signature)))


def pair_server213(script,args,window):
    import secrets,base64,subprocess,threading
    from noteri_issuer213 import ed,dec
    start=script.index("        byte[] n=new byte[32]")
    end=script.index("      }\n    }\n  }",start)
    script=script[:start]+"""
        byte[] n=Convert.FromBase64String(Console.ReadLine()),m=new byte[104];
        Require(n.Length==32 && server);
        tls.Write(n,0,32);tls.Flush();
        for(int i=0;i<m.Length;){int count=tls.Read(m,i,m.Length-i);Require(count>0);i+=count;}
        Write(Convert.ToBase64String(m));
        var ack=Convert.FromBase64String(Console.ReadLine());
        Require(ack.Length==32);tls.Write(ack,0,32);tls.Flush();
        tls.ReadTimeout=85000;tls.WriteTimeout=10000;
        for(int turn=0;turn<2;turn++){
          byte[] head=new byte[4];
          for(int i=0;i<4;){int k=tls.Read(head,i,4-i);Require(k>0);i+=k;}
          int len=IPAddress.NetworkToHostOrder(BitConverter.ToInt32(head,0));
          Require(len>0 && len<=16384);
          byte[] data=new byte[len];
          for(int i=0;i<len;){int k=tls.Read(data,i,len-i);Require(k>0);i+=k;}
          Write(Convert.ToBase64String(data));
          byte[] answer=Convert.FromBase64String(Console.ReadLine());
          Require(answer.Length>0 && answer.Length<=16384);
          head=BitConverter.GetBytes(IPAddress.HostToNetworkOrder(answer.Length));
          tls.Write(head,0,4);tls.Write(answer,0,answer.Length);tls.Flush();
        }
"""+script[end:]
    nonce=secrets.token_bytes(32)
    with subprocess.Popen([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe","-NoProfile","-NonInteractive",
            "-EncodedCommand",base64.b64encode(script.encode("utf-16le")).decode()],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
        timer=threading.Timer(min(235,max(1,window["expires"]-time.time())),child.kill)
        timer.daemon=True
        timer.start()
        try:
            child.stdin.write(("\n".join(args+[base64.b64encode(nonce).decode()])+"\n").encode())
            child.stdin.flush()
            data=child.stdout.readline(200).strip()
            check(bool(data),120)
            proof=verify_window213(nonce,base64.b64decode(data,validate=True),access213(False,reader=True),
                lambda msg,sig:ed(dec(TRANSPORT["guest_public_key"]),msg,sig))
            check(time.time()<window["expires"] and target213(readiness(preflight().parent)),125)
            child.stdin.write(base64.b64encode(proof)+b"\n")
            child.stdin.flush()
            import command_gateway as gateway,owner_risk3_gateway as risk
            from noteri_identity213 import read as hardware
            conn=NoteriChannel213(child,str(int.from_bytes(base64.b64decode(data)[:8],"big")))
            serve_approved_213(conn,conn,risk,lambda:hardware(digest_only=True),gateway)
            check(conn.phase==4 and child.wait(timeout=8)==0,126)
        finally:
            timer.cancel()
            if child.poll() is None:child.kill()


def check_controller213():
    # Verify the owner gate without persisting any transferable permission.
    rules=Path(os.environ["GITHUB_WORKSPACE"])/"_rules"/"scripts"
    sys.path.insert(0,str(rules))
    import command_gateway as gateway,owner_risk3_gateway as risk
    for module in (gateway,risk):
        check(Path(module.__file__).resolve()==rules/(module.__name__+".py"),117)
    window=governed_owner213(gateway,risk)
    link_probe(preflight(),False,window)


def serve_approved_213(supervisor,stream,risk,local_hardware,gateway):
    """One authenticated stream, one independently admitted owner action, no listener."""
    owner_session=governed_owner213(gateway,risk)
    check(os.environ.get("GITHUB_REPOSITORY")=="ericson-j-santos/noteri-runtime"
          and os.environ.get("GITHUB_RUN_ATTEMPT")=="1"
          and os.environ.get("RUNNER_NAME")=="Noteri-runtime"
          and os.environ.get("GITHUB_ACTOR")==os.environ.get("GITHUB_TRIGGERING_ACTOR")=="ericson-j-santos"
          and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch",101)
    path=preflight().parent/"policy.json"
    base=gateway.load_policy(path)
    check(base.get("require_session_bootstrap") is True and base.get("require_preflight_snapshot") is True,102)
    check(owner_session["operation"]==TRANSPORT["operation"] and owner_session["write"] is True
          and owner_session["run_id"]==os.environ["GITHUB_RUN_ID"]
          and owner_session["workflow_sha"]==os.environ["GITHUB_WORKFLOW_SHA"]
          and type(owner_session["issued"]) is int and type(owner_session["expires"]) is int
          and owner_session["issued"]<=time.time()<owner_session["expires"]<=owner_session["issued"]+300,103)
    supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
    enforce_owner_213(gateway,base,owner_session)
    github_get=access213(False,reader=True)
    check(callable(github_get),111)
    request=supervisor._frame213(stream,timeout=10)
    trust,grant,signature=approve_once(supervisor,stream,request,github_get,local_hardware,owner_session["expires"])
    enforce_owner_213(gateway,base,owner_session)
    local=dict(owner_session,session_id=grant["session_id"],correlation_id=grant["correlation_id"])
    local["expires"]=min(local["expires"],grant["expires"])
    class Scoped:
        active=True
        def load_policy(self,target):
            check(self.active and target==path and gateway.load_policy(path)==base and time.time()<local["expires"],104)
            enforce_owner_213(gateway,base,owner_session)
            return dict(base,validator213_954=dict(trust,approved_session=dict(local)))
        def __getattr__(self,k):
            return getattr(gateway,k)
    scoped=Scoped()
    try:
        signer=ReservationSigner(scoped,path,grant["session_id"],grant["correlation_id"])
        supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
        scoped.load_policy(path)
        supervisor._frame213(stream,message=dict(grant,noteri=trust["noteri"],signature=signature))
        return supervisor.windows_validator213_once(operation=TRANSPORT["operation"],session_id=grant["session_id"],
            correlation_id=grant["correlation_id"],policy_path=path,gateway=scoped,noteri_stream=stream,signer=signer)
    finally:
        scoped.active=False


if __name__=="__main__":
    try:
        if sys.argv[1:]==["--confirm",TRANSPORT["operation"]]:
            check_controller213()
            sys.exit(0)
        if sys.argv[1:] in (["--link-info"],["--confirm","BIND-LINK-213"]):
            sys.exit(link_probe(preflight(),sys.argv[1]=="--confirm"))
        check(sys.argv[1:] in (["--inspect"],["--confirm","BIND-POLICY-213"]),86)
        if sys.argv[1]=="--inspect":
            import socket
            check(socket.gethostname().casefold()=="noteri",100)
            config=Path(os.environ["LOCALAPPDATA"])/"ReqSys"/"CommandGateway"/"config"
            audit=readiness(config)
            try: peer=private_link("Noteri",TRANSPORT["host"])[0]
            except Exception: peer="unverified"
            import contextlib,io
            state="ok"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    main(False)
            except SystemExit as e:
                state="blocked_"+str(int(e.code))
            except Exception as e:
                state="blocked_"+type(e).__name__
            print(json.dumps(dict(independent=independently_read_213(),audit=audit,peer=peer,state=state,access=access213(False),version=access213(False,version=True))))
        else:
            main(True)
    except Exception:
        sys.exit(87)
