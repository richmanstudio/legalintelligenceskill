#!/usr/bin/env python3
"""Local approval-controlled preference learning. Not model training or a legal-rule updater."""
import argparse,hashlib,hmac,json,os,sqlite3
from pathlib import Path
from review_pipeline import hash_json,required_string,is_sha
from knowledge_engine import day
from secure_workspace import public_query
KINDS={'STYLE','FORMAT','WORKFLOW','CHECKLIST'}
def validate(rule):
    allowed={'id','profile','kind','instruction','scope','proposer','feedback_hashes','test_cases','privacy_reviewed','created','expires'}
    if set(rule)!=allowed:raise ValueError('unexpected or missing rule fields')
    for k in ('id','profile','instruction','scope','proposer'):
        if not required_string(rule[k]):raise ValueError('missing '+k)
    if rule['kind'] not in KINDS or rule['privacy_reviewed'] is not True:raise ValueError('only privacy-reviewed preferences')
    if len(rule['instruction'])>2000 or len(rule['scope'])>500:raise ValueError('rule too long')
    if public_query(rule['instruction'],[])['query']!=rule['instruction']:raise ValueError('possible private identifier')
    refs=rule['feedback_hashes']
    if not isinstance(refs,list) or len(set(refs))<2 or not all(is_sha(x) for x in refs):raise ValueError('two distinct feedback records required')
    tests=rule['test_cases']
    if not isinstance(tests,list) or len({t.get('id') for t in tests})<2 or any(t.get('status')!='PASS' or not required_string(t.get('summary')) or not is_sha(t.get('artifact_sha256')) for t in tests):raise ValueError('two regression records required')
    if day(rule['created'])>day(rule['expires']):raise ValueError('invalid rule dates')
    return hash_json(rule)

def approval(rule,reviewer,key):
    if not required_string(reviewer) or reviewer==rule['proposer'] or not isinstance(key,bytes) or len(key)<32:raise ValueError('separate operator approval required')
    payload={'rule_sha256':validate(rule),'reviewer':reviewer,'purpose':'PREFERENCE_ONLY'}
    return {**payload,'mac':hmac.new(key,hash_json(payload).encode(),hashlib.sha256).hexdigest()}

def verify(rule,a,key):
    try:
        x=approval(rule,a['reviewer'],key)
        return set(x)==set(a) and all(x[k]==a[k] for k in x if k!='mac') and hmac.compare_digest(x['mac'],a['mac'])
    except (ValueError,TypeError,KeyError):return False

def feedback_diff(root,before,after):
    """Private comparison for human classification; never automatically creates rules."""
    from difflib import SequenceMatcher
    from professional_writing import read_units
    from secure_workspace import digest_file
    old=digest_file(root,before);new=digest_file(root,after)
    if old==new:raise ValueError('no changed document')
    a=read_units(root,before);b=read_units(root,after)
    matcher=SequenceMatcher(None,[u['text'] for u in a],[u['text'] for u in b],autojunk=False)
    changes=[{'operation':op,'before':a[i:j],'after':b[k:l]} for op,i,j,k,l in matcher.get_opcodes() if op!='equal']
    return {'before_sha256':old,'after_sha256':new,'changes':changes,'status':'PRIVATE_REVIEW_REQUIRED','warning':'Contains case text. Do not publish or infer approved legal rules.'}

class Learning:
    def __init__(self,path):
        if str(path)!=':memory:':
            p=Path(path).absolute()
            if p.is_symlink() or any(q.is_symlink() for q in p.parents):raise ValueError('unsafe DB path')
            p.parent.mkdir(parents=True,exist_ok=True)
            fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600);os.close(fd);os.chmod(p,0o600)
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS rules(digest TEXT PRIMARY KEY,id TEXT NOT NULL,profile TEXT NOT NULL,payload TEXT NOT NULL,attestation TEXT,state TEXT NOT NULL)')
        self.db.commit()
    def close(self):self.db.close()
    def propose(self,rule):
        digest=validate(rule)
        with self.db:self.db.execute('INSERT OR IGNORE INTO rules VALUES(?,?,?,?,NULL,?)',(digest,rule['id'],rule['profile'],json.dumps(rule,ensure_ascii=False),'PROPOSED'))
        return digest
    def activate(self,digest,a,key,as_of):
        now=day(as_of)
        with self.db:
            row=self.db.execute('SELECT payload,state FROM rules WHERE digest=?',(digest,)).fetchone()
            if not row or row[1]!='PROPOSED':raise ValueError('proposal not pending')
            rule=json.loads(row[0])
            if validate(rule)!=digest or not verify(rule,a,key) or not day(rule['created'])<=now<=day(rule['expires']):raise ValueError('invalid approval or expired proposal')
            self.db.execute("UPDATE rules SET state='REVOKED' WHERE profile=? AND id=? AND state='ACTIVE'",(rule['profile'],rule['id']))
            self.db.execute("UPDATE rules SET state='ACTIVE',attestation=? WHERE digest=?",(json.dumps(a),digest))
    def revoke(self,digest):
        with self.db:
            if self.db.execute("UPDATE rules SET state='REVOKED' WHERE digest=? AND state='ACTIVE'",(digest,)).rowcount!=1:raise ValueError('rule not active')
    def active(self,profile,as_of,key):
        now=day(as_of);usable=[];blocked=[]
        for digest,payload,att in self.db.execute("SELECT digest,payload,attestation FROM rules WHERE profile=? AND state='ACTIVE'",(profile,)):
            try:
                rule=json.loads(payload)
                if validate(rule)!=digest or not verify(rule,json.loads(att),key) or not day(rule['created'])<=now<=day(rule['expires']):raise ValueError('invalid or stale rule')
                usable.append({'rule':rule,'digest':digest,'status':'APPROVED_PREFERENCE_CANDIDATE'})
            except (ValueError,KeyError,TypeError):blocked.append(digest)
        return {'candidates':usable,'blocked':blocked,'warning':'Never override law, evidence, confidentiality, authorization or G1–G20. Recheck applicability per task.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('db');p.add_argument('action',choices=['propose','activate','revoke','active','diff']);p.add_argument('input');p.add_argument('--key');a=p.parse_args()
    d=json.loads(Path(a.input).read_text())
    if a.action=='diff':
        print(json.dumps(feedback_diff(d['root'],d['before'],d['after']),ensure_ascii=False,indent=2));raise SystemExit(0)
    store=Learning(a.db)
    try:
        if a.action=='propose':out={'digest':store.propose(d)}
        elif a.action=='revoke':store.revoke(d['digest']);out={'status':'REVOKED'}
        else:
            from review_sign import read_key
            key=read_key(a.key)
            if a.action=='activate':store.activate(d['digest'],d['attestation'],key,d['as_of']);out={'status':'ACTIVE'}
            else:out=store.active(d['profile'],d['as_of'],key)
        print(json.dumps(out,ensure_ascii=False,indent=2))
    finally:store.close()
