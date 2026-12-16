#!/usr/bin/env python3
"""Evidence graph and gap resolution over explicitly reviewed facts. No truth inference."""
import argparse,json
from collections import Counter
from pathlib import Path
from evidence_engine import audit as previous_audit, extract
from secure_workspace import safe_file, digest_file
from evidence_compare import compare
from review_pipeline import required_string

def audit(evidence,graph,research,root=None):
    issues=list(previous_audit(evidence)['issues']);gaps=[];matrix=[]
    facts={f['id']:f for f in evidence['facts']};documents={d['id']:d for d in evidence['documents']}
    qids={q['id'] for q in research['issues']};reqs=graph.get('requirements',[]);obs=graph.get('observations',[])
    participants={}
    if graph.get('kind') not in ('CASE','GENERAL_MEMO'):issues.append('graph kind required')
    for actor in graph.get('participants',[]):
        aid=actor.get('id');err=[]
        if not required_string(aid) or aid in participants:err.append('invalid/duplicate participant ID')
        if not required_string(actor.get('role')) or not required_string(actor.get('basis')):err.append('participant role/basis required')
        refs=actor.get('fact_ids',[])
        if not isinstance(refs,list) or any(x not in facts for x in refs):err.append('unknown participant fact')
        state=actor.get('status')
        if state=='ESTABLISHED' and (not refs or any(facts.get(x,{}).get('status')!='SUPPORTED' for x in refs)):err.append('participant not established')
        elif state=='ALLEGED' and not refs:err.append('alleged participant without source')
        elif state=='HYPOTHETICAL' and (graph.get('kind')!='GENERAL_MEMO' or refs or actor.get('name')):err.append('invalid hypothetical role')
        elif state not in ('ESTABLISHED','ALLEGED','HYPOTHETICAL'):err.append('invalid participant status')
        issues.extend(str(aid)+': '+e for e in err);participants[aid]=actor
    if not participants:issues.append('participant/role map absent')
    if root is not None:
        for d in documents.values():
            if d.get('status')!='EXTRACTED':continue
            try:
                original=safe_file(root,d['path'])
                if digest_file(root,d['path'])!=d.get('sha256'):raise ValueError('original hash changed')
                fresh=extract(original)
                keys=lambda units:[(u['locator'],u['sha256'],u['visual_required']) for u in units]
                if keys(fresh)!=keys(d['units']):raise ValueError('unit manifest differs from original extraction')
            except (ValueError,TypeError,KeyError,OSError,ImportError) as ex:issues.append(d['id']+': '+str(ex))
    if not reqs:issues.append('no legal element matrix')
    ids=set();used_facts=set();used_questions=set()
    for r in reqs:
        id=r.get('id');err=[]
        if not required_string(id) or id in ids:err.append('missing/duplicate element ID')
        ids.add(id)
        for k in ('claim','element','burden_party','burden_reason','assessment'):
            if not required_string(r.get(k)):err.append('missing '+k)
        if r.get('burden_participant_id') not in participants:err.append('burden not linked to participant')
        elif participants[r['burden_participant_id']].get('role')!=r.get('burden_party'):err.append('burden party/participant mismatch')
        if r.get('issue_id') not in qids:err.append('unknown legal issue')
        else:used_questions.add(r['issue_id'])
        if type(r.get('material')) is not bool:err.append('materiality required')
        refs=r.get('fact_ids',[]);against=r.get('counter_fact_ids',[])
        if not isinstance(refs,list) or not isinstance(against,list):raise ValueError('fact links must be arrays')
        if set(refs)&set(against) or any(x not in facts for x in refs+against):err.append('invalid or ambiguous fact links')
        used_facts.update(refs+against)
        supported=[x for x in refs if facts.get(x,{}).get('status')=='SUPPORTED']
        uncertain=[x for x in refs if facts.get(x,{}).get('status')!='SUPPORTED']
        counter=[x for x in against if x in facts]
        status=r.get('status')
        if status not in ('SUPPORTED','DISPUTED','MISSING','NOT_REQUIRED'):err.append('invalid element status')
        if status=='SUPPORTED' and (not supported or uncertain or (counter and not required_string(r.get('counter_analysis')))):err.append('unsupported positive assessment')
        if status=='NOT_REQUIRED' and (r.get('material') is not False or not required_string(r.get('reason'))):err.append('invalid exemption')
        if status in ('MISSING','DISPUTED') or (r.get('material') is True and status!='SUPPORTED'):
            req=r.get('gap_request',{})
            if not all(required_string(req.get(k)) for k in ('document_or_action','holder','purpose','lawful_route','why_unavailable')):err.append('concrete gap request required')
            gaps.append({'element_id':id,'status':status,'request':req})
            if r.get('material') is True:err.append('material element unresolved')
        matrix.append({'id':id,'claim':r.get('claim'),'element':r.get('element'),'status':status,
                       'burden_party':r.get('burden_party'),'supporting_facts':supported,'uncertain_facts':uncertain,'counter_facts':counter})
        issues.extend(str(id)+': '+e for e in err)
    for id,q in ((q['id'],q) for q in research['issues']):
        if id not in used_questions:issues.append(id+': no requirement/element mapping')
    for id,f in facts.items():
        if f.get('material') is True and id not in used_facts:issues.append(id+': material fact not mapped')
    # Observation values are reviewer-normalized; verify their literal basis.
    for o in obs:
        refs=facts.get(o.get('fact_id'),{}).get('refs',[])
        match=next((r for r in refs if r['document']==o.get('document') and r['locator']==o.get('locator') and r.get('quote')==o.get('quote')),None)
        if not match or not required_string(o.get('normalization_reason')) or not required_string(o.get('reviewer')):issues.append(str(o.get('id'))+': unbound observation')
    comp=compare(obs)
    resolutions=graph.get('conflict_resolutions',[])
    known={frozenset(c['observation_ids']) for c in comp['conflict_candidates']}
    seen=set()
    for c in resolutions:
        key=frozenset(c.get('observation_ids',[]))
        if key in seen or key not in known:issues.append('unknown or duplicate conflict resolution')
        seen.add(key)
    for c in comp['conflict_candidates']:
        res=next((x for x in resolutions if frozenset(x.get('observation_ids',[]))==frozenset(c['observation_ids'])),{})
        refs=res.get('resolution_fact_ids',[])
        if res.get('status')!='RESOLVED' or not required_string(res.get('reason')) or not refs or any(facts.get(x,{}).get('status')!='SUPPORTED' for x in refs):
            issues.append('unresolved observation conflict: '+','.join(c['observation_ids']))
            gaps.append({'conflict':c,'request':res.get('gap_request',{})})
    pages=Counter()
    for d in documents.values():
        for u in d.get('units',[]):
            pages['units']+=1
            if u.get('review')=='VERIFIED' and (not u.get('visual_required') or u.get('visual_verified') is True):pages['reviewed_units']+=1
        if d['required'] and d['status'] not in ('EXTRACTED','DUPLICATE'):
            gaps.append({'document':d['id'],'request':{'document_or_action':d['path'],'holder':d.get('origin'),'purpose':'Recover expected original','lawful_route':'Request via authorized lawyer or connector','why_unavailable':d['status']}})
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'matrix':matrix,'gaps':gaps,'chronology':comp['chronology'],
            'conflicts':comp['conflict_candidates'],'participants':list(participants.values()),'coverage':dict(pages),'original_units_rechecked':root is not None,'warning':'Recorded assessments only. No automatic finding of authenticity, truth, admissibility or burden of proof.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('evidence');p.add_argument('graph');p.add_argument('research');p.add_argument('--root',required=True);a=p.parse_args()
    r=audit(*(json.loads(Path(x).read_text()) for x in (a.evidence,a.graph,a.research)),root=a.root);print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(int(bool(r['issues'])))
