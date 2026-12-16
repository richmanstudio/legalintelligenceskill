#!/usr/bin/env python3
"""Local-only SQLite registry; no fetching, sending or law/attorney approval inference."""
import argparse, hashlib, json, os, re, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager
from gate_review import verify_attestation, hash_json, audit as audit_packet
from secure_workspace import digest_file

STATES={'NEW':{'IN_PROGRESS','BLOCKED'},'IN_PROGRESS':{'BLOCKED','DRAFTED'},'BLOCKED':{'IN_PROGRESS'},'DRAFTED':{'IN_PROGRESS','BLOCKED','REVIEW_REQUIRED'},'REVIEW_REQUIRED':{'IN_PROGRESS','BLOCKED','APPROVED'},'APPROVED':{'IN_PROGRESS','SEND_PENDING'},'SEND_PENDING':{'SENT','SEND_UNCERTAIN'},'SEND_UNCERTAIN':{'SENT','APPROVED'},'SENT':{'IN_PROGRESS'}}
SCHEMA='''
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, label TEXT NOT NULL, owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, sender TEXT NOT NULL, thread_id TEXT NOT NULL, received_at TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), message_id TEXT NOT NULL REFERENCES messages(id), item TEXT NOT NULL, title TEXT NOT NULL, state TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0, deadline TEXT, UNIQUE(message_id,item));
CREATE TABLE IF NOT EXISTS attachments(task_id TEXT NOT NULL REFERENCES tasks(id), attachment_id TEXT NOT NULL, name TEXT NOT NULL, required INTEGER NOT NULL CHECK(required IN (0,1)), status TEXT NOT NULL, digest TEXT, PRIMARY KEY(task_id,attachment_id));
CREATE TABLE IF NOT EXISTS revisions(task_id TEXT NOT NULL REFERENCES tasks(id), version INTEGER NOT NULL, digest TEXT NOT NULL, filename TEXT NOT NULL, PRIMARY KEY(task_id,version));
CREATE TABLE IF NOT EXISTS reviews(task_id TEXT NOT NULL, version INTEGER NOT NULL, reviewer TEXT NOT NULL, evidence TEXT NOT NULL, approved INTEGER NOT NULL, PRIMARY KEY(task_id,version), FOREIGN KEY(task_id,version) REFERENCES revisions(task_id,version));
CREATE TABLE IF NOT EXISTS deliveries(task_id TEXT NOT NULL, version INTEGER NOT NULL, recipient TEXT NOT NULL, authorization TEXT NOT NULL, receipt TEXT UNIQUE, state TEXT NOT NULL, PRIMARY KEY(task_id,version), FOREIGN KEY(task_id,version) REFERENCES revisions(task_id,version));
CREATE TABLE IF NOT EXISTS release_reviews(task_id TEXT NOT NULL, version INTEGER NOT NULL, packet_digest TEXT NOT NULL, reviewer TEXT NOT NULL, PRIMARY KEY(task_id,version), FOREIGN KEY(task_id,version) REFERENCES revisions(task_id,version));
CREATE TABLE IF NOT EXISTS delivery_manifests(task_id TEXT NOT NULL, version INTEGER NOT NULL, bundle_digest TEXT NOT NULL, manifest TEXT NOT NULL, PRIMARY KEY(task_id,version), FOREIGN KEY(task_id,version) REFERENCES deliveries(task_id,version));
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id), at TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
'''
def require(v,label):
    if not isinstance(v,str) or not v.strip() or v!=v.strip() or len(v)>4096:raise ValueError(f'{label}: nonempty string required')
    return v

def email(v):
    v=require(v,'email').lower()
    if not re.fullmatch(r'[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+',v):raise ValueError('single exact email required')
    return v

def digest(v):
    if not isinstance(v,str) or not re.fullmatch(r'[0-9a-f]{64}',v):raise ValueError('sha256 required')
    return v

def timestamp(v):
    try:d=datetime.fromisoformat(require(v,'timestamp').replace('Z','+00:00'))
    except (ValueError,TypeError) as e:raise ValueError('ISO timestamp required') from e
    if d.tzinfo is None:raise ValueError('timezone required')
    return d.astimezone(timezone.utc).isoformat()

def now():return datetime.now(timezone.utc).isoformat()
def stable(*v):return hashlib.sha256(json.dumps(v,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
class Registry:
    def __init__(self,path,*,allow_legacy=False):
        self.allow_legacy=allow_legacy
        if str(path)!=':memory:':
            p=Path(path);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            if p.is_symlink() or any(q.is_symlink() for q in p.parents):raise ValueError('registry symlink denied')
            fd=os.open(p,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600);os.close(fd);os.chmod(p,0o600)
        self.db=sqlite3.connect(path);self.db.row_factory=sqlite3.Row;self.db.execute('PRAGMA foreign_keys=ON');self.db.executescript(SCHEMA)
    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:yield;self.db.commit()
        except BaseException:self.db.rollback();raise
    def close(self):self.db.close()
    def event(self,t,a,d):self.db.execute('INSERT INTO events(task_id,at,action,detail) VALUES(?,?,?,?)',(t,now(),a,d))
    def task(self,t):
        row=self.db.execute('SELECT * FROM tasks WHERE id=?',(t,)).fetchone()
        if row is None:raise ValueError('unknown task')
        return dict(row)
    def import_message(self,record,allowed):
        """Explicit item->case assignments are required. No fuzzy matching or automatic sender trust."""
        sender=email(record['sender']);owner=allowed.get(sender)
        if not owner:raise ValueError('sender not allowlisted')
        m=require(record['id'],'message id');thread=require(record['thread_id'],'thread id');at=timestamp(record['received_at']);items=record['items']
        if not isinstance(items,list) or not items:raise ValueError('nonempty items required')
        if len({i['item'] for i in items})!=len(items):raise ValueError('duplicate task index')
        fingerprint=stable(sender,thread,at,items);ids=[]
        with self.transaction():
            old=self.db.execute('SELECT digest FROM messages WHERE id=?',(m,)).fetchone()
            if old:
                if old[0]!=fingerprint:raise ValueError('message conflict; preserve original and review separately')
                return [x[0] for x in self.db.execute('SELECT id FROM tasks WHERE message_id=? ORDER BY item',(m,))]
            self.db.execute('INSERT INTO messages VALUES(?,?,?,?,?)',(m,sender,thread,at,fingerprint))
            for i in items:
                item=require(i['item'],'item');case=require(i['case_id'],'case ID');title=require(i['title'],'task title');label=require(i['case_label'],'case label');t=stable(m,item)
                prior=self.db.execute('SELECT owner,label FROM cases WHERE id=?',(case,)).fetchone()
                if prior and tuple(prior)!=(owner,label):raise ValueError('case owner/label conflict')
                self.db.execute('INSERT OR IGNORE INTO cases VALUES(?,?,?)',(case,label,owner));deadline=timestamp(i['deadline']) if i.get('deadline') else None
                self.db.execute('INSERT INTO tasks(id,case_id,message_id,item,title,state,deadline) VALUES(?,?,?,?,?,?,?)',(t,case,m,item,title,'NEW',deadline));self.event(t,'import','explicit assignment');ids.append(t)
                for a in i.get('attachments',[]):
                    req=a.get('required',True)
                    if type(req) is not bool:raise ValueError('required must be bool')
                    self.db.execute('INSERT INTO attachments VALUES(?,?,?,?,?,NULL)',(t,require(a['id'],'attachment ID'),require(a['name'],'filename'),int(req),'MISSING'))
        return ids
    def attachment(self,t,a,status,sha=None):
        if status not in ('MISSING','FETCHED','REVIEWED','UNREADABLE'):raise ValueError('bad attachment status')
        if status in ('FETCHED','REVIEWED'):digest(sha)
        elif sha is not None:raise ValueError('missing/unreadable cannot carry verified digest')
        with self.transaction():
            task=self.task(t)
            if task['state'] not in ('NEW','IN_PROGRESS','BLOCKED'):raise ValueError('reopen task before changing evidence')
            cur=self.db.execute('UPDATE attachments SET status=?,digest=? WHERE task_id=? AND attachment_id=?',(status,sha,t,a))
            if cur.rowcount!=1:raise ValueError('unknown attachment')
            self.event(t,'attachment',status)
    def transition(self,t,state):
        with self.transaction():
            old=self.task(t)['state']
            if state not in STATES[old] or state in ('DRAFTED','APPROVED','SEND_PENDING','SENT','SEND_UNCERTAIN'):raise ValueError('use dedicated action or valid transition')
            if old in ('SEND_PENDING','SEND_UNCERTAIN'):raise ValueError('reconcile delivery first')
            self.db.execute('UPDATE tasks SET state=? WHERE id=?',(state,t));self.event(t,'state',state)
    def draft(self,t,filename,sha):
        digest(sha);require(filename,'filename')
        if '/' in filename or '\\' in filename:raise ValueError('basename only')
        with self.transaction():
            row=self.task(t)
            if row['state']!='IN_PROGRESS':raise ValueError('task must be in progress')
            v=row['revision']+1;self.db.execute('INSERT INTO revisions VALUES(?,?,?,?)',(t,v,sha,filename));self.db.execute('UPDATE tasks SET revision=?,state=? WHERE id=?',(v,'DRAFTED',t));self.event(t,'draft',str(v));return v
    def approve(self,t,reviewer,evidence):
        if not self.allow_legacy:raise ValueError('legacy approval disabled; use approve_verified')
        require(reviewer,'reviewer');require(evidence,'review evidence')
        with self.transaction():
            row=self.task(t)
            if row['state']!='REVIEW_REQUIRED' or not row['revision']:raise ValueError('review required')
            if self.db.execute("SELECT 1 FROM attachments WHERE task_id=? AND required=1 AND status!='REVIEWED'",(t,)).fetchone():raise ValueError('mandatory attachments not reviewed')
            self.db.execute('INSERT INTO reviews VALUES(?,?,?,?,1)',(t,row['revision'],reviewer,evidence));self.db.execute("UPDATE tasks SET state='APPROVED' WHERE id=?",(t,));self.event(t,'approved',str(row['revision']))
    def approve_verified(self,t,packet,root,attestation,key):
        if not verify_attestation(packet,root,attestation,key):raise ValueError('invalid review packet or attestation')
        ctx=packet['context'];reviewer=attestation['reviewer'];pd=hash_json(packet);originals=set(audit_packet(packet,root)['original_hashes'])
        with self.transaction():
            row=self.task(t)
            if row['state']!='REVIEW_REQUIRED' or not row['revision'] or ctx['task_id']!=t or ctx['case_id']!=row['case_id'] or ctx['revision']!=row['revision']:raise ValueError('review scope mismatch')
            rev=self.db.execute('SELECT digest FROM revisions WHERE task_id=? AND version=?',(t,row['revision'])).fetchone()
            if rev[0]!=ctx['artifact_sha256']:raise ValueError('reviewed artifact mismatch')
            if self.db.execute("SELECT 1 FROM attachments WHERE task_id=? AND required=1 AND status!='REVIEWED'",(t,)).fetchone():raise ValueError('mandatory attachments not reviewed')
            required={x[0] for x in self.db.execute('SELECT digest FROM attachments WHERE task_id=? AND required=1',(t,))}
            if not required<=originals:raise ValueError('required attachment digest absent from evidence packet')
            self.db.execute('INSERT INTO reviews VALUES(?,?,?,?,1)',(t,row['revision'],reviewer,pd))
            self.db.execute('INSERT INTO release_reviews VALUES(?,?,?,?)',(t,row['revision'],pd,reviewer))
            self.db.execute("UPDATE tasks SET state='APPROVED' WHERE id=?",(t,));self.event(t,'approved_verified',str(row['revision']))
    def prepare_delivery(self,t,recipient,authorization,sha,*,packet=None,root=None,attestation=None,key=None):
        recipient=email(recipient);require(authorization,'explicit authorization');digest(sha)
        with self.transaction():
            row=self.task(t);expected=self.db.execute('SELECT sender FROM messages WHERE id=?',(row['message_id'],)).fetchone()[0]
            if row['state']!='APPROVED' or recipient!=expected:raise ValueError('approval and original exact recipient required')
            v=row['revision'];rev=self.db.execute('SELECT digest FROM revisions WHERE task_id=? AND version=?',(t,v)).fetchone()
            if rev[0]!=sha:raise ValueError('approved artifact hash mismatch')
            manifest=None
            if not self.allow_legacy:
                review=self.db.execute('SELECT packet_digest,reviewer FROM release_reviews WHERE task_id=? AND version=?',(t,v)).fetchone()
                if not review or not isinstance(packet,dict) or not isinstance(attestation,dict) or root is None:raise ValueError('verified packet and attestation required at delivery')
                if hash_json(packet)!=review[0] or attestation.get('reviewer')!=review[1] or not verify_attestation(packet,root,attestation,key):raise ValueError('stale or invalid approved packet')
                ctx=packet['context']
                if (ctx['task_id'],ctx['case_id'],ctx['revision'],ctx['artifact_sha256'])!=(t,row['case_id'],v,sha):raise ValueError('delivery scope mismatch')
                if Path(packet['artifact_path']).name!=self.db.execute('SELECT filename FROM revisions WHERE task_id=? AND version=?',(t,v)).fetchone()[0]:raise ValueError('artifact filename mismatch')
                manifest=[{'path':x['path'],'sha256':x['sha256']} for x in packet['bundle']]
                if len({Path(x['path']).name.casefold() for x in manifest})!=len(manifest):raise ValueError('ambiguous attachment filenames')
                if any(digest_file(root,x['path'])!=x['sha256'] for x in manifest):raise ValueError('delivery bytes changed')
            self.db.execute('INSERT INTO deliveries VALUES(?,?,?,?,NULL,?)',(t,v,recipient,authorization,'PENDING'))
            result={'task':t,'version':v,'recipient':recipient,'sha256':sha,'status':'RESERVED_NOT_SENT'}
            if manifest is not None:
                bd=hash_json(manifest)
                self.db.execute('INSERT INTO delivery_manifests VALUES(?,?,?,?)',(t,v,bd,json.dumps(manifest,ensure_ascii=False)))
                result.update(bundle=manifest,bundle_sha256=bd)
            self.db.execute("UPDATE tasks SET state='SEND_PENDING' WHERE id=?",(t,));self.event(t,'delivery_reserved',str(v));return result
    def delivery_manifest(self,t):
        """Return the persisted strict reservation only while delivery is pending."""
        row=self.task(t)
        if row['state']!='SEND_PENDING':raise ValueError('active delivery reservation required')
        v=row['revision']
        data=self.db.execute('SELECT d.recipient,m.bundle_digest,m.manifest,r.digest FROM deliveries d JOIN delivery_manifests m ON d.task_id=m.task_id AND d.version=m.version JOIN revisions r ON r.task_id=d.task_id AND r.version=d.version WHERE d.task_id=? AND d.version=? AND d.state=?',(t,v,'PENDING')).fetchone()
        if not data:raise ValueError('strict delivery manifest missing')
        manifest=json.loads(data[2])
        if hash_json(manifest)!=data[1]:raise ValueError('stored delivery manifest inconsistent')
        return {'task':t,'version':v,'recipient':data[0],'sha256':data[3],'status':'RESERVED_NOT_SENT','bundle':manifest,'bundle_sha256':data[1]}
    def delivery_result(self,t,receipt=None):
        with self.transaction():
            row=self.task(t)
            if row['state'] not in ('SEND_PENDING','SEND_UNCERTAIN'):raise ValueError('no reserved delivery')
            v=row['revision'];state='SENT' if receipt is not None else 'SEND_UNCERTAIN'
            if receipt is not None:
                if not self.allow_legacy:
                    reserved=self.db.execute('SELECT d.recipient,m.bundle_digest FROM deliveries d JOIN delivery_manifests m ON d.task_id=m.task_id AND d.version=m.version WHERE d.task_id=? AND d.version=?',(t,v)).fetchone()
                    if not reserved or not isinstance(receipt,dict) or set(receipt)!={'provider','message_id','recipient','bundle_sha256'}:raise ValueError('structured provider receipt required; reconcile legacy records manually')
                    if email(receipt['recipient'])!=reserved[0] or receipt['bundle_sha256']!=reserved[1]:raise ValueError('receipt scope mismatch')
                    provider=require(receipt['provider'],'provider');message=require(receipt['message_id'],'provider message id')
                    receipt=json.dumps([provider,message],ensure_ascii=False,separators=(',',':'))
                else:require(receipt,'provider receipt')
            self.db.execute('UPDATE deliveries SET state=?,receipt=? WHERE task_id=? AND version=?',(state,receipt,t,v));self.db.execute('UPDATE tasks SET state=? WHERE id=?',(state,t));self.event(t,'delivery_result',state)
    def list_tasks(self):return [dict(x) for x in self.db.execute('SELECT * FROM tasks ORDER BY deadline IS NULL,deadline,id')]
    def audit(self,t):return {'task':self.task(t),'attachments':[dict(x) for x in self.db.execute('SELECT * FROM attachments WHERE task_id=?',(t,))],'events':[dict(x) for x in self.db.execute('SELECT * FROM events WHERE task_id=? ORDER BY seq',(t,))]}

def main():
    p=argparse.ArgumentParser();p.add_argument('db');p.add_argument('action',choices=['import','list','audit','transition','attachment','draft','approve_verified','prepare_delivery','delivery_result']);p.add_argument('data',nargs='?');a=p.parse_args();d=json.loads(Path(a.data).read_text(encoding='utf-8')) if a.data else {};reg=Registry(a.db)
    try:
        if a.action=='import':out=reg.import_message(d['message'],{email(k):require(v,'owner') for k,v in d['allowlist'].items()})
        elif a.action=='list':out=reg.list_tasks()
        elif a.action in ('approve_verified','prepare_delivery'):
            from review_sign import read_key
            key=read_key(d.pop('key_path'));out=getattr(reg,a.action)(**d,key=key)
        else:out=getattr(reg,a.action)(**d)
        print(json.dumps(out,ensure_ascii=False,indent=2))
    finally:reg.close()
if __name__=='__main__':main()
