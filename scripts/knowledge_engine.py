#!/usr/bin/env python3
"""Private, operator-populated public-law cache. No scraping or certification."""
import argparse, hashlib, json, os, sqlite3
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit
from secure_workspace import safe_file
from review_pipeline import hash_json, required_string

def day(value):
    if not isinstance(value,str):raise ValueError('ISO date required')
    d=date.fromisoformat(value)
    if d.isoformat()!=value:raise ValueError('canonical ISO date required')
    return d

def interval(record):
    a=day(record['effective_from']);b=day(record['effective_to']) if record.get('effective_to') else date.max
    if b<a:raise ValueError('reversed interval')
    return a,b

def source_host(url,allowed):
    p=urlsplit(url)
    if p.scheme!='https' or not p.hostname or p.username or p.password or p.port not in (None,443) or p.hostname.lower() not in allowed:
        raise ValueError('source host not explicitly allowed')
    return p.hostname.lower()

def validate(record,root,allowed,as_of):
    """Check a local text snapshot and review metadata, not remote authenticity."""
    asof=day(as_of);r=record
    if r.get('classification')!='PUBLIC_LAW' or r.get('contains_case_data') is not False:
        raise ValueError('public-law material only')
    for k in ('id','title','rule_key','url','locator','excerpt','reviewer','review_note','snapshot_path'):
        if not required_string(r.get(k)):raise ValueError('missing '+k)
    source_host(r['url'],allowed)
    if r.get('kind') not in ('law','judgment'):raise ValueError('invalid kind')
    if r.get('status')!='VERIFIED' or r.get('full_text_reviewed') is not True:
        raise ValueError('source not reviewed')
    if day(r['accessed'])>asof:raise ValueError('future access')
    if r['kind']=='law':
        interval(r)
        for k in ('amendments_checked','transitions_checked','special_rules_checked','constitutional_review_checked'):
            if r.get(k) is not True:raise ValueError('missing '+k)
    else:
        if day(r['decision_date'])>day(r['accessed']):raise ValueError('future decision')
        for k in ('court','case_or_act_number','instance','holding','subsequent_history'):
            if not required_string(r.get(k)):raise ValueError('missing '+k)
        if r.get('history_status') not in ('VERIFIED','NOT_APPLICABLE') or not r.get('history_checked_at') or not day(r['decision_date'])<=day(r['history_checked_at'])<=asof:
            raise ValueError('history unverified')
    data=safe_file(root,r['snapshot_path']).read_bytes()
    if hashlib.sha256(data).hexdigest()!=r.get('snapshot_sha256'):raise ValueError('snapshot changed')
    if r['excerpt'] not in data.decode('utf-8'):raise ValueError('excerpt absent from snapshot')
    if hashlib.sha256(r['excerpt'].encode()).hexdigest()!=r.get('excerpt_sha256'):raise ValueError('excerpt hash mismatch')
    return hash_json(r)

class Knowledge:
    def __init__(self,path):
        if str(path)!=':memory:':
            p=Path(path).absolute()
            if p.is_symlink() or any(q.is_symlink() for q in p.parents):raise ValueError('unsafe DB path')
            p.parent.mkdir(parents=True,exist_ok=True)
            fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600);os.close(fd);os.chmod(p,0o600)
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS knowledge(digest TEXT PRIMARY KEY, source_id TEXT NOT NULL, rule_key TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL)')
        self.db.execute('CREATE INDEX IF NOT EXISTS knowledge_rule ON knowledge(rule_key,kind)')
        self.db.commit()
    def close(self):self.db.close()
    def add(self,r,root,allowed,as_of):
        digest=validate(r,root,allowed,as_of)
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO knowledge VALUES(?,?,?,?,?)',(digest,r['id'],r['rule_key'],r['kind'],json.dumps(r,ensure_ascii=False,sort_keys=True)))
        return digest
    def lookup(self,rule_key,start,end,as_of,root,allowed,max_age=30):
        a,b,now=day(start),day(end),day(as_of)
        if a>b or b>now or type(max_age) is not int or not 0<=max_age<=365:raise ValueError('invalid period or freshness')
        rows=[];stale=[];invalid=[];conflicts=[]
        for digest,payload in self.db.execute('SELECT digest,payload FROM knowledge WHERE rule_key=? AND kind=?',(rule_key,'law')):
            r=json.loads(payload)
            try:
                lo,hi=interval(r)
                if hi<a or lo>b:continue
                if validate(r,root,allowed,as_of)!=digest:raise ValueError('record changed')
                if (now-day(r['accessed'])).days>max_age:stale.append(r['id']);continue
                rows.append((max(a,lo),min(b,hi),r))
            except (ValueError,TypeError,KeyError,OSError) as exc:invalid.append({'id':r.get('id'),'reason':str(exc)})
        for i,(l,h,r) in enumerate(rows):
            for l2,h2,s in rows[i+1:]:
                if max(l,l2)<=min(h,h2) and r['snapshot_sha256']!=s['snapshot_sha256']:
                    conflicts.append([r['id'],s['id']])
        cursor=a.toordinal();stop=b.toordinal();gaps=[]
        for l,h,_ in sorted(rows,key=lambda x:(x[0],x[1])):
            if l.toordinal()>cursor:gaps.append([date.fromordinal(cursor).isoformat(),date.fromordinal(l.toordinal()-1).isoformat()])
            cursor=max(cursor,h.toordinal()+1)
        if cursor<=stop:gaps.append([date.fromordinal(cursor).isoformat(),b.isoformat()])
        return {'status':'RECHECK_REQUIRED' if gaps or conflicts or invalid else 'CACHE_CANDIDATE',
                'records':[r for _,_,r in rows],'gaps':gaps,'conflicts':conflicts,'stale_ids':stale,'invalid':invalid,
                'warning':'Cache candidates require case-specific temporal and substantive revalidation; not authoritative law.'}
    def judgments(self,rule_key,as_of,root,allowed,max_age=30):
        now=day(as_of)
        if type(max_age) is not int or not 0<=max_age<=365:raise ValueError('invalid freshness')
        usable=[];recheck=[]
        for digest,payload in self.db.execute('SELECT digest,payload FROM knowledge WHERE rule_key=? AND kind=?',(rule_key,'judgment')):
            r=json.loads(payload)
            try:
                if validate(r,root,allowed,as_of)!=digest:raise ValueError('record changed')
                if any((now-day(r[k])).days>max_age for k in ('accessed','history_checked_at')):raise ValueError('stale judgment/history')
                usable.append(r)
            except (ValueError,TypeError,KeyError,OSError) as exc:recheck.append({'id':r.get('id'),'reason':str(exc)})
        return {'status':'RECHECK_REQUIRED' if recheck or not usable else 'CACHE_CANDIDATE','records':usable,'recheck':recheck}

def main():
    p=argparse.ArgumentParser();p.add_argument('db');p.add_argument('root');p.add_argument('config');p.add_argument('action',choices=['add','lookup','judgments']);p.add_argument('input')
    a=p.parse_args();cfg=json.loads(Path(a.config).read_text());data=json.loads(Path(a.input).read_text());k=Knowledge(a.db)
    try:
        hosts=set(cfg['allowed_hosts'])
        if a.action=='add':r={'digest':k.add(data,a.root,hosts,cfg['as_of'])}
        elif a.action=='lookup':r=k.lookup(**data,as_of=cfg['as_of'],root=a.root,allowed=hosts)
        else:r=k.judgments(**data,as_of=cfg['as_of'],root=a.root,allowed=hosts)
        print(json.dumps(r,ensure_ascii=False,indent=2))
    finally:k.close()
if __name__=='__main__':main()
