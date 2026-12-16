#!/usr/bin/env python3
"""Bounded local assignment runner. No mail sending, court filing or human approval."""
import argparse,json,subprocess,tempfile
from pathlib import Path
from review_pipeline import identity,hash_json,required_string
from secure_workspace import digest_file
STEPS={'intake':(), 'evidence':('intake',), 'research':('intake',),
       'strategy':('evidence','research'), 'draft':('strategy',),
       'simulation':('draft','strategy'), 'review':('simulation','evidence','research')}
MAX_OUTPUT=2*1024*1024
MAX_STEPS=20

def audit(ctx,records,root):
    bind=identity(ctx);accepted={};seen=set();issues=[];blockers=[]
    if not isinstance(records,list) or len(records)>MAX_STEPS:raise ValueError('invalid execution ledger')
    for r in records:
        step=r.get('step');err=[]
        if step not in STEPS:issues.append('unknown execution step');continue
        if step in seen:issues.append(step+': duplicate result');continue
        seen.add(step)
        if any(r.get(k)!=v for k,v in bind.items()):err.append('scope mismatch')
        expected={d:hash_json(accepted[d]) for d in STEPS[step] if d in accepted}
        if len(expected)!=len(STEPS[step]) or r.get('dependencies')!=expected:err.append('stale dependencies')
        if r.get('mode') not in ('SELF','EXTERNAL_AGENT') or not required_string(r.get('actor')) or not required_string(r.get('run_id')):err.append('execution metadata missing')
        if r.get('mode')=='EXTERNAL_AGENT' and not required_string(r.get('execution_receipt')):err.append('external receipt missing')
        if r.get('status') not in ('COMPLETE','BLOCKED'):err.append('invalid step status')
        if not required_string(r.get('summary')):err.append('missing summary')
        artifacts=r.get('artifacts',[])
        if not isinstance(artifacts,list) or not artifacts:err.append('no supporting artifacts')
        else:
            paths=set()
            for a in artifacts:
                try:
                    if a['path'] in paths or digest_file(root,a['path'])!=a['sha256']:err.append('artifact invalid')
                    paths.add(a['path'])
                except (ValueError,TypeError,KeyError,OSError):err.append('artifact missing/unsafe')
        if err:issues.extend(step+': '+e for e in err);continue
        if r['status']=='BLOCKED':
            if not required_string(r.get('blocker')) or not required_string(r.get('next_action')):issues.append(step+': blocker lacks next action')
            blockers.append({'step':step,'reason':r.get('blocker'),'next_action':r.get('next_action')});continue
        accepted[step]=r
    jobs=[{**bind,'step':s,'dependencies':{d:hash_json(accepted[d]) for d in deps}} for s,deps in STEPS.items() if s not in seen and set(deps)<=accepted.keys()]
    status='BLOCKED' if issues or blockers else 'DRAFT_REVIEW_REQUIRED' if set(accepted)==set(STEPS) else 'IN_PROGRESS'
    return {'status':status,'issues':issues,'blockers':blockers,'completed':list(accepted),'next_jobs':jobs,'warning':'No autonomous approval, filing or sending.'}

def execute(ctx,records,root,command,*,authorized=False,max_steps=7,timeout=120):
    """Run a trusted local executor for ready steps; operator supplies sandbox and policy."""
    if authorized is not True:raise ValueError('explicit executor authorization required')
    if not isinstance(command,list) or not command or any(not isinstance(x,str) or not x or '\x00' in x for x in command):raise ValueError('trusted argv required')
    if type(max_steps) is not int or not 1<=max_steps<=MAX_STEPS or type(timeout) is not int or not 1<=timeout<=1800:raise ValueError('invalid run limits')
    ledger=list(records)
    for _ in range(max_steps):
        r=audit(ctx,ledger,root)
        if r['status']!='IN_PROGRESS' or not r['next_jobs']:break
        job=r['next_jobs'][0]
        # No shell, no commands derived from evidence. This does not sandbox the executable.
        try:
            with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as err:
                p=subprocess.run(command,input=json.dumps(job,ensure_ascii=False).encode(),stdout=output,stderr=err,cwd=Path(root).resolve(),timeout=timeout,shell=False,check=False)
                if p.returncode!=0 or output.tell()>MAX_OUTPUT:raise ValueError('runner failure or output limit')
                output.seek(0);result=json.loads(output.read(MAX_OUTPUT+1))
            if not isinstance(result,dict) or any(result.get(k)!=v for k,v in job.items()):raise ValueError('runner scope mismatch')
            checked=audit(ctx,[*ledger,result],root)
            if checked['issues']:raise ValueError('runner response failed protocol')
        except (ValueError,OSError,TypeError,subprocess.TimeoutExpired) as exc:
            return {'status':'BLOCKED','issues':['executor failed; inspect privately'], 'records':ledger,'failed_step':job['step'],'next_action':'repair configured executor and resume from validated ledger'}
        ledger.append(result)
    return {**audit(ctx,ledger,root),'records':ledger}

def bind_release(ctx,records,root,registries,artifact_path):
    r=audit(ctx,records,root);issues=list(r['issues'])
    if r['status']!='DRAFT_REVIEW_REQUIRED':issues.append('execution incomplete or blocked')
    by={x['step']:x for x in records}
    expected={'evidence':[registries['evidence'],registries['reasoning']],
              'research':[registries['research'],registries['deep_research']],
              'strategy':[registries['strategy']],
              'simulation':[registries['simulation']],
              'draft':[{'path':artifact_path,'sha256':ctx['artifact_sha256']}]}
    for step,refs in expected.items():
        if any(ref not in by.get(step,{}).get('artifacts',[]) for ref in refs):issues.append(step+': final registry/artifact not bound')
    return issues

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['plan','run']);p.add_argument('root');p.add_argument('input');p.add_argument('--authorized',action='store_true');a=p.parse_args()
    d=json.loads(Path(a.input).read_text())
    r=audit(d['context'],d['records'],a.root) if a.action=='plan' else execute(d['context'],d['records'],a.root,d['argv'],authorized=a.authorized,max_steps=d.get('max_steps',7),timeout=d.get('timeout',120))
    print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(int(r['status']=='BLOCKED'))
