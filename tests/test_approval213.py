import pytest
import noteri_policy213 as n

@pytest.mark.parametrize("fault",["good","wrong_host","rerun","stale","duplicate","wrong_step","foreign","machine"])
def test_approval(fault,monkeypatch):
    def digest(v):
        return n.hashlib.sha256(("host-compare-213-v1|"+v).encode()).hexdigest()
    owner=dict(login="ericson-j-santos")
    run=dict(id=17,repository=dict(full_name=n.REPO),head_sha=n.DESKTOP_SHA,head_branch="main",
             event="workflow_dispatch",status="in_progress",run_attempt=1,workflow_id=475136604,
             actor=owner,triggering_actor=owner)
    req=dict(run_id="17",desktop="1"*64,machine="2"*64,session_id="sid",correlation_id="cid")
    trust=dict(desktop_commitment=digest(req["desktop"]),debian_commitment=digest(req["machine"]))
    monkeypatch.setattr(n,"TRANSPORT",dict(n.TRANSPORT,**trust))
    job=dict(run_id=17,name="validator213",status="in_progress",head_sha=n.DESKTOP_SHA,
             runner_name="DESKTOP-PDQK954-runtime",labels=["self-hosted"],
             steps=[dict(name=n.TRANSPORT["operation"],status="in_progress")])
    jobs=dict(total_count=1,jobs=[job])
    if fault=="wrong_host":job["runner_name"]="Noteri-runtime"
    if fault=="rerun":run["run_attempt"]=2
    if fault=="stale":run["head_sha"]="a"*40
    if fault=="duplicate":jobs.update(total_count=2,jobs=[job,job])
    if fault=="wrong_step":job["steps"][0]["status"]="completed"
    if fault=="foreign":run["actor"]=dict(login="other")
    if fault=="machine":req["machine"]="4"*64
    def check():return n.verify_request(req,run,jobs,trust,"3"*64)
    if fault=="good":assert check()["noteri"]=="3"*64
    else:
        with pytest.raises(SystemExit):check()
