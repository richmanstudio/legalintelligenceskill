#!/usr/bin/env python3
"""Dependency-bound review orchestration. No automatic external calls or send."""
import argparse, hashlib, json, re
from pathlib import Path
from secure_workspace import digest_file
ROLES={
 'manager':(), 'evidence':('manager',), 'research':('manager',),
 'strategy':('evidence','research'), 'writer':('strategy',),
 'opponent':('writer','evidence','research'), 'judicial':('writer','evidence','research'),
 'finance':('writer','evidence','research'), 'quality':('opponent','judicial','finance')}
REVIEW_ROLES={'opponent','judicial','finance','quality'}
MODES={'SELF','EXTERNAL_AGENT','HUMAN'}
def hash_json(x):return hashlib.sha256(json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def required_string(v):return isinstance(v,str) and bool(v.strip())
def is_sha(v):return isinstance(v,str) and bool(re.fullmatch('[a-f0-9]{64}',v))
def identity(ctx):
    if not required_string(ctx.get('case_id')) or not required_string(ctx.get('task_id')) or type(ctx.get('revision')) is not int or ctx['revision']<1 or not is_sha(ctx.get('artifact_sha256')):raise ValueError('invalid case/revision/artifact binding')
    return {k:ctx[k] for k in ('case_id','task_id','revision','artifact_sha256')}
def audit(ctx,results,root):
    bind=identity(ctx);issues=[]; accepted={};seen=set();actors={}; findings=[]
    if not isinstance(results,list):raise ValueError('results must be list')
    for r in results:
        role=r.get('role');errs=[]
        if role not in ROLES:issues.append('unknown role');continue
        if role in seen:issues.append(role+': duplicate result');continue
        seen.add(role)
        if any(r.get(k)!=v for k,v in bind.items()):errs.append('case/revision mismatch')
        if r.get('mode') not in MODES or not required_string(r.get('actor')) or not required_string(r.get('run_id')):errs.append('missing review execution metadata')
        if r.get('mode')!='SELF' and not required_string(r.get('execution_receipt')):errs.append('external execution receipt missing')
        expected={d:hash_json(accepted[d]) for d in ROLES[role] if d in accepted}
        if len(expected)!=len(ROLES[role]) or r.get('dependencies')!=expected:errs.append('missing or stale dependencies')
        if r.get('status') not in ('PASS','FAIL','NOT_CHECKED','N/A'):errs.append('invalid status')
        if not required_string(r.get('summary')):errs.append('missing findings summary')
        refs=r.get('artifacts',[])
        if not isinstance(refs,list) or not refs:errs.append('no supporting artifact')
        else:
            for a in refs:
                try:
                    if digest_file(root,a['path'])!=a['sha256']:errs.append('supporting artifact hash mismatch')
                except (KeyError,ValueError,OSError,TypeError):errs.append('invalid supporting artifact')
        if r.get('status')=='N/A' and (role!='finance' or not required_string(r.get('reason'))):errs.append('invalid N/A')
        if r.get('status') not in ('PASS','N/A'):errs.append('role not passed')
        if errs:issues.extend(role+': '+e for e in errs);continue
        accepted[role]=r;actors[role]=(r['actor'],r['run_id'],r['mode']); findings.append({'role':role,'status':r['status'],'summary':r['summary']})
    for role in ROLES:
        if role not in accepted:issues.append(role+': no accepted result')
    # Separate execution is asserted by an adapter/operator, not proven by a role name.
    reviewer=actors.get('judicial');writer=actors.get('writer')
    separate=bool(reviewer and writer and reviewer[2]=='HUMAN' and reviewer[0]!=writer[0] and reviewer[1]!=writer[1])
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'findings':findings,'human_review_recorded':separate,'warning':'Execution receipts are recorded, not independently authenticated. No legal approval.'}
def next_jobs(ctx,results,root):
    identity(ctx);out=audit(ctx,results,root);ok={f['role'] for f in out['findings']}
    # Refuse ambiguous duplicates; rerun from corrected ledger instead.
    if len({r.get('role') for r in results})!=len(results):raise ValueError('duplicate result')
    by={r['role']:r for r in results if r.get('role') in ok}
    return [{**identity(ctx),'role':r,'dependencies':{d:hash_json(by[d]) for d in deps}} for r,deps in ROLES.items() if r not in ok and set(deps)<=ok]
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['plan','audit']);p.add_argument('root');p.add_argument('context');p.add_argument('results');a=p.parse_args();ctx=json.loads(Path(a.context).read_text());results=json.loads(Path(a.results).read_text());o=(next_jobs if a.action=='plan' else audit)(ctx,results,a.root);print(json.dumps(o,ensure_ascii=False,indent=2))
