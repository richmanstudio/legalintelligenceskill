#!/usr/bin/env python3
"""Validate research audit records; cannot verify a law or judgment by itself."""
import argparse,json,hashlib
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

def dt(s): return date.fromisoformat(s)
def audit(reg):
    issues=[];sources={}; checks=reg.get('issues',[]); asof=dt(reg['as_of'])
    for s in reg.get('sources',[]):
        id=s['id'];kind=s['kind'];err=[]
        if id in sources: err.append('duplicate ID')
        sources[id]=s
        u=urlparse(s.get('url',''))
        if u.scheme!='https' or not u.hostname or u.username or u.password: err.append('invalid URL')
        for k in ('title','locator','excerpt','accessed','reviewer','applicability','limitations'):
            if not isinstance(s.get(k),str) or not s[k].strip():err.append('missing '+k)
        if s.get('full_text_reviewed') is not True or s.get('status')!='VERIFIED':err.append('not verified from full text')
        if s.get('excerpt_sha256')!=hashlib.sha256(s.get('excerpt','').encode()).hexdigest():err.append('excerpt hash mismatch')
        try:
            if dt(s['accessed'])>asof:err.append('future access date')
            if kind=='law':
                start=dt(s['effective_from']);end=dt(s['effective_to']) if s.get('effective_to') else None
                if end and end<start:err.append('invalid effective interval')
                for k in ('amendments_checked','transitions_checked','special_rules_checked','constitutional_review_checked'):
                    if s.get(k) is not True:err.append(k+' incomplete')
            elif kind=='judgment':
                if dt(s['decision_date'])>asof:err.append('future decision')
                for k in ('court','case_or_act_number','instance','facts_comparison','holding','subsequent_history','direction'):
                    if not s.get(k):err.append('missing '+k)
                if s.get('direction') not in ('SUPPORTS','ADVERSE','DISTINGUISHES','NEUTRAL'):err.append('invalid direction')
                if s.get('history_status') not in ('VERIFIED','NOT_APPLICABLE'):err.append('subsequent history not verified')
            else:err.append('unknown source type')
        except (KeyError,ValueError,TypeError):err.append('invalid/missing dates')
        issues.extend(f'{id}: {x}' for x in err)
    if not checks:issues.append('no legal issue matrix')
    for q in checks:
        id=q['id'];start=dt(q['from']);end=dt(q['to']); refs=q.get('law_refs',[])
        if start>end or end>asof:issues.append(f'{id}: invalid applicable period')
        if not refs or not q.get('conclusion') or not q.get('transition_analysis'):issues.append(f'{id}: incomplete law analysis')
        intervals=[]
        for ref in refs:
            s=sources.get(ref,{})
            if s.get('kind')!='law':issues.append(f'{id}: unknown law {ref}');continue
            try: intervals.append((dt(s['effective_from']),dt(s['effective_to']) if s.get('effective_to') else date.max))
            except (KeyError,ValueError,TypeError):continue
        # Coverage of each required rule must be checked separately, not union of unrelated norms.
        for group in q.get('required_rules',[]):
            cursor=start.toordinal();stop=end.toordinal()
            spans=[]
            for ref in group['refs']:
                s=sources.get(ref,{})
                if ref not in refs or s.get('kind')!='law' or s.get('rule_key')!=group['rule_key']:issues.append(f'{id}: mismatched rule {ref}');continue
                try:spans.append((dt(s['effective_from']).toordinal(),dt(s['effective_to']).toordinal() if s.get('effective_to') else date.max.toordinal()))
                except (KeyError,ValueError,TypeError):continue
            for a,b in sorted(spans):
                if a<=cursor<=b:cursor=b+1
            if cursor<=stop:issues.append(f'{id}: temporal gap in {group["rule_key"]}')
        if not q.get('required_rules'):issues.append(f'{id}: no rule-specific coverage')
        for ref in q.get('judgment_refs',[]):
            if sources.get(ref,{}).get('kind')!='judgment':issues.append(f'{id}: unknown judgment {ref}')
        if not q.get('search_log') or not q.get('adverse_search') or not q.get('practice_conclusion'):issues.append(f'{id}: incomplete balanced practice search')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'warning':'Validates recorded evidence only; not a legal database or independent verification.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('registry');a=p.parse_args();print(json.dumps(audit(json.loads(Path(a.registry).read_text(encoding='utf-8'))),ensure_ascii=False,indent=2))
