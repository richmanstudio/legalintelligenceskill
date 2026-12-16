#!/usr/bin/env python3
"""Compare reviewed structured observations; flags inconsistencies, never resolves them automatically."""
import argparse,json,unicodedata
from collections import defaultdict
from datetime import date
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

def normalize(value,kind):
    if kind=='date':return date.fromisoformat(value).isoformat()
    if kind=='decimal':
        n=Decimal(value)
        if not n.is_finite():raise ValueError('nonfinite observation')
        return str(Fraction(n)) if n else '0'
    if kind=='text':return ' '.join(unicodedata.normalize('NFKC',value).casefold().split())
    raise ValueError('unknown observation type')
def compare(observations):
    groups=defaultdict(list);events=[];ids=set()
    for o in observations:
        id=o['id'];key=o['entity'],o['field'],o.get('period',''),o['kind'],o.get('unit','')
        if id in ids or not all(o.get(k) for k in ('entity','field','fact_id','document','locator')):raise ValueError('duplicate or untraceable observation')
        ids.add(id);v=normalize(o['value'],o['kind']);groups[key].append((v,id))
        if o.get('event_date'):events.append({'date':date.fromisoformat(o['event_date']).isoformat(),'observation':id,'entity':o['entity'],'field':o['field']})
    conflicts=[]
    for key,rows in groups.items():
        if len(set(v for v,_ in rows))>1:conflicts.append({'entity':key[0],'field':key[1],'period':key[2],'observation_ids':[id for _,id in rows],'status':'REVIEW_REQUIRED'})
    return {'chronology':sorted(events,key=lambda e:e['date']),'conflict_candidates':conflicts,'warning':'Group only comparable facts; candidates are not established contradictions.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('observations');a=p.parse_args();print(json.dumps(compare(json.loads(Path(a.observations).read_text(encoding='utf-8'))),ensure_ascii=False,indent=2))
