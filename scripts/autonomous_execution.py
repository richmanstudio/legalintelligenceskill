#!/usr/bin/env python3
"""Bounded local assignment runner. No mail sending, court filing or human approval."""
import argparse,json,subprocess,tempfile
from pathlib import Path
from review_pipeline import hash_json,required_string,is_sha
from secure_workspace import digest_file
STEPS={'intake':(), 'evidence':('intake',), 'research':('intake',),
       'strategy':('evidence','research'), 'draft':('strategy',),
       'simulation':('draft','strategy'), 'review':('simulation','evidence','research')}
OUTPUTS={'intake':('assignment',),'evidence':('evidence','reasoning'),'research':('research','deep_research'),
         'strategy':('strategy',),'draft':('draft',),'simulation':('simulation',),'review':('review_report',)}
MAX_OUTPUT=2*1024*1024
MAX_STEPS=20

def scope(ctx):
    if not all(required_string(ctx.get(k)) for k in ('case_id','task_id','input_path')) or type(ctx.get('revision')) is not int or ctx['revision']<1 or not is_sha(ctx.get('input_sha256')):
        raise ValueError('invalid assignment scope')
    return {k:ctx[k] for k in ('case_id','task_id','revision','input_path','input_sha256')}

def audit(ctx,records,root):
    bind=scope(ctx);accepted={};seen=set();issues=[];blockers=[]
    try:
        if digest_file(root,bind['input_path'])!=bind['input_sha256']:issues.append('assignment input changed')
    except (ValueError,OSError):issues.append('assignment input missing or unsafe')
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
        if r.get('status')=='COMPLETE':
            outputs=r.get('outputs',{})
            if not isinstance(outputs,dict) or set(outputs)!=set(OUTPUTS[step]):err.append('missing required step outputs')
            else:
                outpaths=[]
                for name,ref in outputs.items():
                    if not isinstance(ref,dict) or ref not in artifacts:err.append('output not tied to artifact');continue
                    outpaths.append(ref.get('path'))
                    if name=='assignment' and ref!={'path':bind['input_path'],'sha256':bind['input_sha256']}:err.append('assignment output mismatch')
                    if name!='assignment' and ref.get('path')==bind['input_path']:err.append('assignment reused as output')
                    if name not in ('assignment','draft'):
                        try:
                            from secure_workspace import safe_file
                            doc=json.loads(safe_file(root,ref['path']).read_text())
                            if not isinstance(doc,dict) or not doc:raise ValueError('empty output')
                        except (ValueError,TypeError,KeyError,OSError):err.append('structured output invalid')
                if len(outpaths)!=len(set(outpaths)):err.append('aliased step outputs')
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

def bind_release(ctx,execution,root,registries,artifact_path):
    sc=scope(execution['context']);records=execution['records']
    r=audit(sc,records,root);issues=list(r['issues'])
    if any(sc[k]!=ctx[k] for k in ('case_id','task_id','revision')):issues.append('assignment/final scope mismatch')
    if r['status']!='DRAFT_REVIEW_REQUIRED':issues.append('execution incomplete or blocked')
    by={x['step']:x for x in records}
    expected={'intake':[{'path':sc['input_path'],'sha256':sc['input_sha256']}], 'evidence':[registries['evidence'],registries['reasoning']],
              'research':[registries['research'],registries['deep_research']],
              'strategy':[registries['strategy']],
              'simulation':[registries['simulation']],
              'draft':[{'path':artifact_path,'sha256':ctx['artifact_sha256']}]}
    for step,refs in expected.items():
        if any(ref not in by.get(step,{}).get('outputs',{}).values() for ref in refs):issues.append(step+': final registry/artifact not bound')
    return issues

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['plan','run']);p.add_argument('root');p.add_argument('input');p.add_argument('--authorized',action='store_true');a=p.parse_args()
    d=json.loads(Path(a.input).read_text())
    r=audit(d['context'],d['records'],a.root) if a.action=='plan' else execute(d['context'],d['records'],a.root,d['argv'],authorized=a.authorized,max_steps=d.get('max_steps',7),timeout=d.get('timeout',120))
    print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(int(r['status']=='BLOCKED'))
