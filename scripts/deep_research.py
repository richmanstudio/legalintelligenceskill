#!/usr/bin/env python3
"""Plan source retrieval and audit recorded searches. Never calls a web service."""
import argparse,json
from pathlib import Path
from secure_workspace import public_query
from review_pipeline import required_string
from knowledge_engine import day,validate,interval
from research_registry import audit as previous_audit

CHANNELS={'LAW':('official-law','legal-reference'),'HISTORY':('official-amendments','legal-reference'),
          'SUPPORT':('supreme-court','case-database'),'ADVERSE':('supreme-court','case-database'),
          'HISTORY_OF_CASE':('case-database','court-site')}
CORE=('LAW','HISTORY','SUPPORT','ADVERSE')

def plan(issues,private_terms):
    if not isinstance(issues,list) or not issues:raise ValueError('legal questions required')
    tasks=[];seen=set()
    for q in issues:
        if not required_string(q.get('id')) or q['id'] in seen or not required_string(q.get('topic')):raise ValueError('unique issue and generic topic required')
        seen.add(q['id'])
        if day(q['from'])>day(q['to']):raise ValueError('invalid period')
        directions={'LAW':'норма применимая редакция','HISTORY':'изменения вступление в силу переходные положения','SUPPORT':'удовлетворено правовая позиция','ADVERSE':'отказ отмена противоположная позиция'}
        for mode in CORE:
            for channel in CHANNELS[mode]:
                query=public_query(q['topic']+' '+directions[mode]+' '+q['from']+' '+q['to'],private_terms)['query']
                tasks.append({'id':q['id']+':'+mode+':'+channel,'issue_id':q['id'],'mode':mode,'channel':channel,
                              'query':query,'status':'MANUAL_QUERY_REVIEW_REQUIRED'})
    return tasks

def history_plan(reg,private_terms):
    """Plan public judgment-history checks; no automatic query submission."""
    out=[];sources={s['id']:s for s in reg['sources']}
    for q in reg['issues']:
        for ref in q.get('judgment_refs',[]):
            s=sources[ref]
            if s['kind']!='judgment':raise ValueError('history requires judgment')
            query=public_query(s['court']+' '+s['case_or_act_number']+' '+s['decision_date']+' отмена изменение пересмотр',private_terms)['query']
            for channel in CHANNELS['HISTORY_OF_CASE']:
                out.append({'id':q['id']+':HISTORY_OF_CASE:'+channel+':'+ref,'issue_id':q['id'],'mode':'HISTORY_OF_CASE','channel':channel,'query':query,'judgment_id':ref,'status':'MANUAL_QUERY_REVIEW_REQUIRED'})
    return out

def audit(reg,ledger,root,allowed,as_of,max_age=30):
    """A complete log plus actual local snapshots, not a proof of search exhaustiveness."""
    issues=[];now=day(as_of)
    if type(max_age) is not int or not 0<=max_age<=365:raise ValueError('invalid freshness')
    if reg.get('as_of')!=as_of:issues.append('research date mismatch')
    old=previous_audit(reg);issues.extend(old['issues'])
    source={s['id']:s for s in reg['sources']}
    for s in source.values():
        try:
            validate(s,root,allowed,as_of)
            if (now-day(s['accessed'])).days>max_age:raise ValueError('stale source')
            if s['kind']=='judgment' and (now-day(s['history_checked_at'])).days>max_age:raise ValueError('stale subsequent history')
        except (ValueError,TypeError,KeyError,OSError) as e:issues.append(s['id']+': '+str(e))
    attempts=ledger.get('attempts',[]);seen=set();by={}
    qids={q['id'] for q in reg['issues']}
    if len(qids)!=len(reg['issues']):issues.append('duplicate issue IDs')
    if not isinstance(attempts,list):raise ValueError('attempt list required')
    for a in attempts:
        try:
            id=a['id'];key=(a['issue_id'],a['mode'],a['channel'])
            if not required_string(id) or id in seen:raise ValueError('duplicate attempt')
            seen.add(id)
            if key[0] not in qids or key[1] not in CHANNELS or key[2] not in CHANNELS[key[1]]:raise ValueError('unknown scope or search channel')
            if a.get('query_reviewed') is not True or not required_string(a.get('query')) or not required_string(a.get('receipt')):raise ValueError('missing execution record')
            if not 0<=(now-day(a['accessed'])).days<=max_age:raise ValueError('stale/future attempt')
            refs=a.get('source_ids',[])
            if not isinstance(refs,list) or any(r not in source for r in refs):raise ValueError('unknown source references')
            state=a.get('outcome')
            if state not in ('FOUND','NO_MATCH','UNAVAILABLE') or not required_string(a.get('summary')):raise ValueError('invalid search outcome')
            if (state=='FOUND')!=bool(refs):raise ValueError('search result mismatch')
            if state=='FOUND':
                expected='law' if key[1] in ('LAW','HISTORY') else 'judgment'
                if any(source[r]['kind']!=expected for r in refs):raise ValueError('source type mismatch')
                if key[1]=='SUPPORT' and not any(source[r].get('direction')=='SUPPORTS' for r in refs):raise ValueError('support direction mismatch')
                if key[1]=='ADVERSE' and not any(source[r].get('direction') in ('ADVERSE','DISTINGUISHES','NEUTRAL') for r in refs):raise ValueError('adverse direction mismatch')
            by.setdefault(key,[]).append(a)
        except (ValueError,TypeError,KeyError) as e:issues.append(str(e))
    for q in reg['issues']:
        id=q['id']
        for mode in CORE:
            for channel in CHANNELS[mode]:
                if (id,mode,channel) not in by:issues.append(id+': unattempted '+mode+'/'+channel)
            valid=[a for channel in CHANNELS[mode] for a in by.get((id,mode,channel),[]) if a['outcome']!='UNAVAILABLE']
            if not valid:issues.append(id+': no accessible '+mode+' search')
            if mode in ('LAW','HISTORY') and not any(set(a['source_ids'])&set(q['law_refs']) for a in valid):issues.append(id+': no linked '+mode+' source')
        # Don't allow a supporting case to masquerade as an adverse search.
        for ref in q.get('judgment_refs',[]):
            s=source.get(ref,{})
            mode='SUPPORT' if s.get('direction')=='SUPPORTS' else 'ADVERSE'
            if not any(ref in a['source_ids'] for c in CHANNELS[mode] for a in by.get((id,mode,c),[]) if a['outcome']=='FOUND'):
                issues.append(id+': judgment not linked to balanced search '+ref)
            if not any(ref in a['source_ids'] for c in CHANNELS['HISTORY_OF_CASE'] for a in by.get((id,'HISTORY_OF_CASE',c),[]) if a['outcome']=='FOUND'):
                issues.append(id+': subsequent history search absent '+ref)
        for group in q.get('required_rules',[]):
            laws=[source[r] for r in group['refs'] if r in source]
            for i,a in enumerate(laws):
                for b in laws[i+1:]:
                    lo,hi=interval(a);l2,h2=interval(b)
                    if max(lo,l2,day(q['from']))<=min(hi,h2,day(q['to'])) and a.get('snapshot_sha256')!=b.get('snapshot_sha256'):
                        issues.append(id+': competing versions '+group['rule_key'])
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'attempt_count':len(attempts),
            'warning':'Recorded searches and snapshots only; legal relevance, authority and completeness need substantive review.'}

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['plan','history-plan','audit']);p.add_argument('input');p.add_argument('--root',default='.')
    a=p.parse_args();d=json.loads(Path(a.input).read_text())
    out=plan(d['issues'],d['private_terms']) if a.action=='plan' else history_plan(d['registry'],d['private_terms']) if a.action=='history-plan' else audit(d['registry'],d['ledger'],a.root,set(d['allowed_hosts']),d['as_of'],d.get('max_age',30))
    print(json.dumps(out,ensure_ascii=False,indent=2))
    return int(isinstance(out,dict) and out['status']=='BLOCKED')
if __name__=='__main__':raise SystemExit(main())
