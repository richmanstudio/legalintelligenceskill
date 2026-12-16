#!/usr/bin/env python3
"""Validate a traceable strategy, alternatives, remedy and counterarguments.
Recorded legal judgments are not independently established by this program."""
import argparse,json
from pathlib import Path
from review_pipeline import required_string,hash_json
from knowledge_engine import day

STAGES={'PRETRIAL','FIRST_INSTANCE','APPEAL','FIRST_CASSATION','SUPREME_CASSATION','ENFORCEMENT','GENERAL_MEMO'}
def audit(strategy,evidence,research,graph):
    issues=[]; matrix=[]
    facts={x['id']:x for x in evidence['facts']}
    questions={x['id']:x for x in research['issues']}
    sources={x['id']:x for x in research['sources']}
    requirements={x['id']:x for x in graph['requirements']}
    participants={x['id']:x for x in graph['participants']}
    stage=strategy.get('stage')
    if stage not in STAGES:issues.append('unknown procedural stage')
    for k in ('objective','scope','jurisdiction','decision_limit','client_interest'):
        if not required_string(strategy.get(k)):issues.append('missing '+k)
    if strategy.get('represented_participant') not in participants:issues.append('represented party missing')
    if strategy.get('input_hashes')!={'evidence':hash_json(evidence),'research':hash_json(research),'reasoning':hash_json(graph)}:issues.append('stale strategy inputs')
    options={};covered=set()
    for o in strategy.get('options',[]):
        id=o.get('id');err=[]
        if not required_string(id) or id in options:err.append('invalid/duplicate option')
        options[id]=o
        if o.get('kind') not in ('PRIMARY','ALTERNATIVE','REJECTED'):err.append('invalid option kind')
        if o.get('status') not in ('FEASIBLE','CONDITIONAL','UNAVAILABLE'):err.append('invalid option status')
        for k in ('theory','reason','relief','tradeoffs','next_action'):
            if not required_string(o.get(k)):err.append('missing '+k)
        if o.get('kind')=='REJECTED' and o.get('status')!='UNAVAILABLE':err.append('rejected option must be unavailable')
        if o.get('kind')!='REJECTED' and o.get('status')=='UNAVAILABLE':err.append('unavailable option not rejected')
        req=o.get('requirement_ids',[])
        if not isinstance(req,list) or not req or len(req)!=len(set(req)) or not set(req)<=requirements.keys():err.append('invalid element links');req=[]
        linked={requirements[x]['issue_id'] for x in req}
        for a in o.get('arguments',[]):
            q=questions.get(a.get('issue_id'));fid=a.get('fact_ids',[]);sid=a.get('source_ids',[])
            if not q or a.get('issue_id') not in linked:err.append('argument outside legal issue')
            if not required_string(a.get('application')) or not required_string(a.get('conclusion')):err.append('argument lacks application')
            if not isinstance(fid,list) or not fid or any(x not in facts for x in fid):err.append('invalid fact links')
            elif any(x not in {f for r in requirements.values() if r['issue_id']==a.get('issue_id') for f in r.get('fact_ids',[])+r.get('counter_fact_ids',[])} for x in fid):err.append('fact outside argument issue')
            if not isinstance(sid,list) or not sid or not q or any(x not in sources or sources[x].get('status')!='VERIFIED' or x not in q.get('law_refs',[])+q.get('judgment_refs',[]) for x in sid):err.append('invalid authority links')
            if o.get('status')=='FEASIBLE' and isinstance(fid,list) and any(facts.get(x,{}).get('status')!='SUPPORTED' for x in fid):err.append('feasible option assumes disputed facts')
        if {a.get('issue_id') for a in o.get('arguments',[])}!=linked:err.append('uncovered option issue')
        if o.get('status')=='FEASIBLE' and any(requirements[x].get('material') is True and requirements[x].get('status')!='SUPPORTED' for x in req):err.append('feasible option has missing material element')
        if o.get('kind')=='PRIMARY':covered.update(req)
        steps=o.get('conditions',[])
        if o.get('status')=='CONDITIONAL' and not steps:err.append('conditional option lacks preconditions')
        seen=set()
        for c in steps:
            cid=c.get('id')
            if not required_string(cid) or cid in seen:err.append('invalid condition ID')
            seen.add(cid)
            for k in ('action','responsible','legal_basis','consequence'):
                if not required_string(c.get(k)):err.append('condition lacks '+k)
            if c.get('status') not in ('MET','OPEN','UNKNOWN'):err.append('invalid condition status')
            if c.get('status')=='MET' and (not c.get('fact_ids') or any(facts.get(x,{}).get('status')!='SUPPORTED' for x in c['fact_ids'])):err.append('condition not evidenced')
            if o.get('status')=='FEASIBLE' and c.get('status')!='MET':err.append('unmet feasible condition')
        issues.extend(str(id)+': '+x for x in err)
        matrix.append({'id':id,'kind':o.get('kind'),'status':o.get('status'),'requirements':req})
    primary=[o for o in options.values() if o.get('kind')=='PRIMARY']
    if len(primary)!=1 or not primary or strategy.get('selected_id')!=primary[0].get('id'):issues.append('exactly one selected primary option required')
    if primary and primary[0].get('status')!='FEASIBLE':issues.append('primary option not yet feasible')
    if len(options)<2 and not required_string(strategy.get('no_alternative_reason')):issues.append('alternative not considered')
    for id,r in requirements.items():
        if r.get('material') is True and id not in covered:issues.append(id+': omitted material element')
    objections={};challenged=set()
    for o in strategy.get('objections',[]):
        id=o.get('id');err=[]
        if not required_string(id) or id in objections:err.append('invalid objection ID')
        objections[id]=o
        if o.get('option_id') not in options:err.append('unknown challenged option')
        req=o.get('requirement_id')
        if req not in requirements or req not in options.get(o.get('option_id'),{}).get('requirement_ids',[]):err.append('unknown challenged element')
        if o.get('option_id')==strategy.get('selected_id'):challenged.add(req)
        for k in ('argument','response','residual_risk'):
            if not required_string(o.get(k)):err.append('missing '+k)
        if type(o.get('material')) is not bool:err.append('materiality required')
        if o.get('status') not in ('ADDRESSED','OPEN'):err.append('invalid objection status')
        if o.get('material') is True and o.get('status')=='OPEN':err.append('material objection open')
        refs=o.get('source_ids',[]);fid=o.get('fact_ids',[])
        q=questions.get(requirements.get(req,{}).get('issue_id'),{})
        if not isinstance(refs,list) or not refs or any(x not in sources or sources[x].get('status')!='VERIFIED' or x not in q.get('law_refs',[])+q.get('judgment_refs',[]) for x in refs):err.append('unverified or unrelated objection authority')
        if not isinstance(fid,list) or any(x not in facts for x in fid):err.append('unknown objection fact')
        issues.extend(str(id)+': '+x for x in err)
    for id in covered:
        if requirements[id].get('material') is True and id not in challenged:issues.append(id+': no adversarial challenge')
    for q in questions.values():
        for sid in q.get('judgment_refs',[]):
            if sources.get(sid,{}).get('direction')=='ADVERSE' and not any(sid in o.get('source_ids',[]) for o in objections.values()):issues.append(sid+': adverse practice unaddressed')
    limits=strategy.get('procedure',{})
    for k in ('forum','standing','available_remedy','deadline_analysis','costs','filing_requirements'):
        if not required_string(limits.get(k)):issues.append('procedure lacks '+k)
    if limits.get('status')!='CHECKED':issues.append('procedure not checked')
    refs=limits.get('source_ids',[])
    if not isinstance(refs,list) or not refs or any(sources.get(x,{}).get('status')!='VERIFIED' for x in refs):issues.append('procedure authority missing')
    if limits.get('deadline_status') not in ('MET','NOT_APPLICABLE'):issues.append('deadline unresolved')
    if limits.get('deadline_status')=='MET':
        if not limits.get('deadline') or day(limits['deadline'])<day(research['as_of']):issues.append('deadline elapsed or absent')
    elif limits.get('deadline_status')=='NOT_APPLICABLE' and not required_string(limits.get('deadline_reason')):issues.append('deadline exemption unexplained')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'options':matrix,'strategy_sha256':hash_json(strategy),'warning':'Recorded strategy only; no prediction or legal certification.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('strategy');p.add_argument('evidence');p.add_argument('research');p.add_argument('reasoning');a=p.parse_args()
    r=audit(*(json.loads(Path(x).read_text()) for x in (a.strategy,a.evidence,a.research,a.reasoning)));print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(int(bool(r['issues'])))
