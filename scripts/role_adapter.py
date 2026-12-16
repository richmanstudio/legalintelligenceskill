#!/usr/bin/env python3
"""Opt-in external runner protocol. Only an operator-configured executable is invoked."""
import argparse,json,subprocess,tempfile
from pathlib import Path
from review_pipeline import next_jobs, audit
MAX_OUTPUT=2*1024*1024

def run_job(ctx,results,root,role,command,*,authorized=False,timeout=120):
    if authorized is not True:raise ValueError('explicit runner authorization required')
    if not isinstance(command,list) or not command or any(not isinstance(x,str) or not x or '\x00' in x for x in command):raise ValueError('trusted argv required')
    if not isinstance(timeout,int) or not 1<=timeout<=1800:raise ValueError('timeout out of range')
    job=next((x for x in next_jobs(ctx,results,root) if x['role']==role),None)
    if job is None:raise ValueError('role not eligible')
    # The operator grants the runner access to this case directory only. This is not an OS sandbox.
    # No content or commands from untrusted documents are ever evaluated here.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as err:
        proc=subprocess.run(command,input=json.dumps(job,ensure_ascii=False).encode(),stdout=output,stderr=err,cwd=Path(root).resolve(),timeout=timeout,check=False,shell=False)
        if proc.returncode!=0:raise ValueError('runner failed; inspect privately')
        if output.tell()>MAX_OUTPUT:raise ValueError('runner output too large')
        output.seek(0);r=json.loads(output.read(MAX_OUTPUT+1))
    if not isinstance(r,dict) or r.get('role')!=role or r.get('mode') not in ('EXTERNAL_AGENT','SELF'):raise ValueError('invalid runner result')
    if any(r.get(k)!=v for k,v in job.items()):raise ValueError('runner scope mismatch')
    checked=audit(ctx,[*results,r],root)
    if not any(x['role']==role for x in checked['findings']):raise ValueError('runner result did not pass protocol; review failure privately')
    return r
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('context');p.add_argument('results');p.add_argument('role');p.add_argument('runner_config');p.add_argument('--authorized',action='store_true');a=p.parse_args();cfg=json.loads(Path(a.runner_config).read_text());r=run_job(json.loads(Path(a.context).read_text()),json.loads(Path(a.results).read_text()),a.root,a.role,cfg['argv'],authorized=a.authorized,timeout=cfg.get('timeout',120));print(json.dumps(r,ensure_ascii=False,indent=2))
