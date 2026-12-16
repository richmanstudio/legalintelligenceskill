#!/usr/bin/env python3
"""Adversarial scenario checks, not a court prediction or independent review."""
import argparse,json
from pathlib import Path
from review_pipeline import required_string,hash_json,identity

KINDS={'FAVORABLE','ADVERSE','PROCEDURAL'}
def audit(simulation,strategy,graph,research,context):
    issues=[];ctx=identity(context)
    if simulation.get('context')!=ctx or simulation.get('strategy_sha256')!=hash_json(strategy):issues.append('stale strategy or draft binding')
    if simulation.get('mode') not in ('SELF','EXTERNAL_AGENT','HUMAN') or not required_string(simulation.get('actor')) or not required_string(simulation.get('run_id')):issues.append('execution metadata missing')
    if simulation.get('mode')!='SELF' and not required_string(simulation.get('execution_receipt')):issues.append('external execution receipt missing')
    req={x['id']:x for x in graph['requirements']};src={x['id']:x for x in research['sources']}
    objections={x['id']:x for x in strategy.get('objections',[])}
    seen=set();kinds=set();challenged=set();findings={}
    for s in simulation.get('scenarios',[]):
        sid=s.get('id');err=[]
        if not required_string(sid) or sid in seen:err.append('duplicate/invalid scenario')
        seen.add(sid);kind=s.get('kind')
        if kind not in KINDS:err.append('unknown scenario kind')
        kinds.add(kind)
        if s.get('option_id')!=strategy.get('selected_id'):err.append('scenario not tied to selected option')
        for k in ('assumptions','reasoning','possible_disposition','limitation'):
            if not required_string(s.get(k)):err.append('missing '+k)
        if any(k in s for k in ('probability','win_rate','confidence_percent')):err.append('unvalidated numerical prediction')
        ids=s.get('requirement_ids',[]);refs=s.get('source_ids',[])
        if not isinstance(ids,list) or not ids or not set(ids)<=req.keys():err.append('invalid scenario elements')
        if not isinstance(refs,list) or not refs or any(src.get(x,{}).get('status')!='VERIFIED' for x in refs):err.append('invalid scenario authority')
        if kind=='ADVERSE' and isinstance(ids,list):challenged.update(ids)
        if kind in ('ADVERSE','PROCEDURAL') and not s.get('findings'):err.append('negative scenario has no findings')
        for item in s.get('findings',[]):
            fid=item.get('id')
            if not required_string(fid) or fid in findings:err.append('duplicate/invalid finding')
            findings[fid]=item
            if item.get('requirement_id') not in ids:err.append('finding outside scenario')
            if item.get('severity') not in ('CRITICAL','MATERIAL','MINOR'):err.append('invalid severity')
            objection=objections.get(item.get('objection_id'),{})
            if not objection or objection.get('requirement_id')!=item.get('requirement_id') or objection.get('option_id')!=s.get('option_id'):err.append('finding not linked to scenario objection')
            for k in ('defect','repair'):
                if not required_string(item.get(k)):err.append('missing finding '+k)
        issues.extend(str(sid)+': '+x for x in err)
    if kinds!=KINDS:issues.append('favorable, adverse and procedural scenarios required')
    for id,r in req.items():
        if r.get('material') is True and id not in challenged:issues.append(id+': material element not challenged')
    resolved={}
    for r in simulation.get('resolutions',[]):
        id=r.get('finding_id')
        if id in resolved or id not in findings:issues.append('unknown/duplicate resolution');continue
        resolved[id]=r
        if r.get('status') not in ('FIXED','RESIDUAL','OPEN') or not required_string(r.get('reason')):issues.append(str(id)+': invalid resolution')
        if r.get('status')=='FIXED' and (r.get('artifact_sha256')!=ctx['artifact_sha256'] or not required_string(r.get('locator')) or not required_string(r.get('verification'))):issues.append(str(id)+': correction not bound to final draft')
    for id,x in findings.items():
        r=resolved.get(id,{})
        if x.get('severity') in ('CRITICAL','MATERIAL') and r.get('status')!='FIXED':issues.append(str(id)+': material finding unresolved')
        if not r:issues.append(str(id)+': finding has no disposition')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'scenario_count':len(seen),'findings':list(findings.values()),'warning':'Scenario analysis is not an adjudication; execution receipts and independence are not authenticated.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('simulation');p.add_argument('strategy');p.add_argument('reasoning');p.add_argument('research');p.add_argument('context');a=p.parse_args()
    r=audit(*(json.loads(Path(x).read_text()) for x in (a.simulation,a.strategy,a.reasoning,a.research,a.context)));print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(int(bool(r['issues'])))
