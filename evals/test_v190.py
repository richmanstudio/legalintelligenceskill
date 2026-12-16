import copy, hashlib, json, os, random, sys, tempfile, unittest, zipfile
from datetime import date,timedelta
from decimal import Decimal, ROUND_HALF_UP, localcontext
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'scripts'))
from secure_workspace import safe_file,digest_file,archive_check,release_audit,public_query
from review_pipeline import ROLES,audit as role_audit,next_jobs,hash_json
from gate_review import GATES,STRUCT,NA,audit,make_attestation,verify_attestation
from role_adapter import run_job
from case_registry import Registry
from evidence_engine import inventory
from legal_calculators import calculate
from review_sign import read_key
KEY=b'synthetic-test-key-only-not-for-use-1234'

def make_packet(root,case='case-demo',task='task-demo',version=1):
    root=Path(root);(root/'draft.txt').write_text('Synthetic draft');(root/'a.txt').write_text('Synthetic evidence amount 500');(root/'notes.txt').write_text('Synthetic review and findings')
    def ref(p):return {'path':p,'sha256':digest_file(root,p)}
    ctx={'case_id':case,'task_id':task,'revision':version,'artifact_sha256':digest_file(root,'draft.txt')}
    evidence=inventory(root,[{'path':'a.txt','required':True,'origin':'synthetic'}]);evidence['documents'][0]['units'][0]['review']='VERIFIED';evidence['facts']=[{'id':'F1','status':'SUPPORTED','material':True,'refs':[{'document':'E0001','locator':'line:1','quote':'500'}]}]
    law={'id':'L1','kind':'law','rule_key':'test','title':'synthetic','url':'https://example.invalid','locator':'p1','excerpt':'text','excerpt_sha256':hashlib.sha256(b'text').hexdigest(),'accessed':'2026-12-16','reviewer':'synthetic','applicability':'synthetic','limitations':'synthetic','full_text_reviewed':True,'status':'VERIFIED','effective_from':'2026-01-01','effective_to':None,'amendments_checked':True,'transitions_checked':True,'special_rules_checked':True,'constitutional_review_checked':True}
    research={'as_of':'2026-12-16','sources':[law],'issues':[{'id':'Q','from':'2026-02-01','to':'2026-03-01','law_refs':['L1'],'required_rules':[{'rule_key':'test','refs':['L1']}],'search_log':['test'],'adverse_search':['test'],'practice_conclusion':'test','conclusion':'test','transition_analysis':'test'}]}
    calculations=[{'mode':'reduction333','parameters':{'calculated':'100','claimed':'80','awarded':'50','source':'test'},'legal_basis_refs':['L1'],'assumptions':['synthetic']}]
    registries={}
    for k,obj in [('evidence',evidence),('research',research),('calculations',calculations)]:
        name=k+'.json';(root/name).write_text(json.dumps(obj));registries[k]=ref(name)
    results=[];by={}
    for role,deps in ROLES.items():
        human=role=='judicial';r={**ctx,'role':role,'actor':'reviewer-demo' if human else 'model-demo','mode':'HUMAN' if human else 'SELF','run_id':role+'-run','execution_receipt':'synthetic-human-receipt' if human else '', 'dependencies':{d:hash_json(by[d]) for d in deps},'status':'PASS','summary':'synthetic findings','artifacts':[ref('notes.txt')]};results.append(r);by[role]=r
    gates=[{**ctx,'id':g,'status':'PASS','reviewer':'reviewer-demo' if g=='G19' else 'model-demo','reason':'synthetic check','evidence':[{**ref('notes.txt'),'locator':'line:1'}],**({'structural_check':STRUCT[g]} if g in STRUCT else {})} for g in GATES]
    return {'context':ctx,'artifact_path':'draft.txt','bundle':[ref('draft.txt')],'registries':registries,'roles':results,'gates':gates}

class PacketTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.p=make_packet(self.root)
    def tearDown(self):self.tmp.cleanup()
    def test_valid(self):self.assertEqual(audit(self.p,self.root)['status'],'ELIGIBLE_FOR_HUMAN_APPROVAL')
    def test_missing_original(self):(self.root/'a.txt').unlink();self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_changed_original(self):(self.root/'a.txt').write_text('changed');self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_missing_bundle(self):self.p['bundle']=[];self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_bad_bundle(self):self.p['bundle'].append({'path':'../escape','sha256':'a'*64});self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_bad_registry(self):self.p['registries']['evidence']['sha256']='a'*64;self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_fake_preflight(self):
        f=self.root/'research.json';r=json.loads(f.read_text());r['issues'][0]['adverse_search']=[];f.write_text(json.dumps(r));self.p['registries']['research']['sha256']=digest_file(self.root,'research.json');self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_attestation(self):
        a=make_attestation(self.p,self.root,'reviewer-demo',KEY);self.assertTrue(verify_attestation(self.p,self.root,a,KEY));a['revision']=2;self.assertFalse(verify_attestation(self.p,self.root,a,KEY))
    def test_tamper(self):
        a=make_attestation(self.p,self.root,'reviewer-demo',KEY);self.p['gates'][0]['reason']='changed';self.assertFalse(verify_attestation(self.p,self.root,a,KEY))
    def test_wrong_key(self):
        a=make_attestation(self.p,self.root,'reviewer-demo',KEY);self.assertFalse(verify_attestation(self.p,self.root,a,b'x'*32))
    def test_same_reviewer(self):
        r=self.p['roles'];j=next(x for x in r if x['role']=='judicial');j['actor']='model-demo';r[-1]['dependencies']['judicial']=hash_json(j);self.assertFalse(role_audit(self.p['context'],r,self.root)['human_review_recorded']);self.assertEqual(audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_plan(self):
        self.assertEqual([x['role'] for x in next_jobs(self.p['context'],[],self.root)],['manager']);self.assertEqual([x['role'] for x in next_jobs(self.p['context'],self.p['roles'][:1],self.root)],['evidence','research'])
    def test_dependency_changed(self):self.p['roles'][0]['summary']='different';self.assertEqual(role_audit(self.p['context'],self.p['roles'],self.root)['status'],'BLOCKED')
    def test_adapter_denied(self):self.assertRaises(ValueError,run_job,self.p['context'],[],self.root,'manager',[sys.executable])
    def test_adapter_separate_process(self):
        r=self.p['roles'][0];r['mode']='EXTERNAL_AGENT';r['execution_receipt']='synthetic-runner';out=run_job(self.p['context'],[],self.root,'manager',[sys.executable,'-c','import json; print('+repr(json.dumps(r))+')'],authorized=True);self.assertEqual(out,r)
    def test_adapter_wrong_scope(self):
        r=self.p['roles'][0];r['task_id']='other';self.assertRaises(ValueError,run_job,self.p['context'],[],self.root,'manager',[sys.executable,'-c','print('+repr(json.dumps(r))+')'],authorized=True)
    def test_adversarial_200(self):
        # 20 gates × 10 distinct bad record mutations. All must block release.
        for i in range(20):
            for k in range(10):
                p=copy.deepcopy(self.p);g=p['gates'][i];gid=g['id']
                if k==0:p['gates'].pop(i)
                elif k==1:p['gates'].append(copy.deepcopy(g))
                elif k==2:g['status']='FAIL'
                elif k==3:g['status']='NOT_CHECKED'
                elif k==4:g['revision']=2
                elif k==5:g['task_id']='other'
                elif k==6:g['reviewer']=''
                elif k==7:g['reason']=''
                elif k==8:g['evidence']=[]
                else:g['evidence'][0]['sha256']='0'*64
                with self.subTest(gate=gid,mutation=k):self.assertEqual(audit(p,self.root)['status'],'REVIEW_REQUIRED')
    def test_forbidden_na(self):
        for g in self.p['gates']:
            if g['id'] not in NA:
                p=copy.deepcopy(self.p);next(x for x in p['gates'] if x['id']==g['id'])['status']='N/A';self.assertEqual(audit(p,self.root)['status'],'REVIEW_REQUIRED')

class SecurityTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);(self.root/'a.txt').write_text('ok')
    def tearDown(self):self.tmp.cleanup()
    def test_paths(self):
        for p in ('../a.txt','/etc/passwd','a\\b','./a.txt','C:/test','//foo','a//b',''):
            with self.subTest(p=p):self.assertRaises(ValueError,safe_file,self.root,p)
    def test_symlink(self):
        (self.root/'link').symlink_to(self.root/'a.txt');self.assertRaises(ValueError,safe_file,self.root,'link')
    def test_archive(self):
        p=self.root/'a.zip'
        with zipfile.ZipFile(p,'w') as z:z.writestr('folder/a.txt','ok')
        self.assertEqual(archive_check(p)['status'],'STRUCTURAL_PASS')
    def test_zip_slip(self):
        p=self.root/'bad.zip'
        with zipfile.ZipFile(p,'w') as z:z.writestr('../outside','bad')
        self.assertRaises(ValueError,archive_check,p)
    def test_zip_duplicate(self):
        p=self.root/'bad.zip'
        with zipfile.ZipFile(p,'w') as z:z.writestr('a.txt','a');z.writestr('A.txt','b')
        self.assertRaises(ValueError,archive_check,p)
    def test_zip_bomb(self):
        p=self.root/'bad.zip'
        with zipfile.ZipFile(p,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('a.txt','0'*2_000_000)
        self.assertRaises(ValueError,archive_check,p)
    def test_release(self):
        self.assertEqual(release_audit(self.root,['a.txt'])['status'],'STRUCTURAL_PASS');(self.root/'private').mkdir();(self.root/'private/a.txt').write_text('secret');self.assertEqual(release_audit(self.root,['private/a.txt'])['status'],'BLOCKED')
    def test_credential(self):
        (self.root/'a.txt').write_text('ghp_'+'a'*36);self.assertEqual(release_audit(self.root,['a.txt'])['status'],'BLOCKED')
    def test_redact(self):
        q=public_query('Test Person test@example.invalid +7 900 000 00 00',['Test Person']);self.assertNotIn('Test Person',q['query']);self.assertNotIn('test@example.invalid',q['query']);self.assertEqual(q['status'],'MANUAL_REVIEW_REQUIRED')
    @unittest.skipUnless(os.name=='posix','POSIX permissions')
    def test_key_permission(self):
        p=self.root/'secret.key';p.write_bytes(KEY);p.chmod(0o644);self.assertRaises(ValueError,read_key,p);p.chmod(0o600);self.assertEqual(read_key(p),KEY)

class StrictRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.r=Registry(':memory:');data=json.loads((ROOT/'assets/mail-import.example.json').read_text());self.t=self.r.import_message(data['message'],data['allowlist'])[0];row=self.r.task(self.t);self.p=make_packet(self.root,row['case_id'],self.t);self.r.attachment(self.t,'a1','REVIEWED',digest_file(self.root,'a.txt'));self.r.transition(self.t,'IN_PROGRESS');self.r.draft(self.t,'draft.txt',self.p['context']['artifact_sha256']);self.r.transition(self.t,'REVIEW_REQUIRED')
    def tearDown(self):self.r.close();self.tmp.cleanup()
    def test_legacy_denied(self):self.assertRaises(ValueError,self.r.approve,self.t,'reviewer','free text')
    def test_strict_delivery(self):
        a=make_attestation(self.p,self.root,'reviewer-demo',KEY);self.r.approve_verified(self.t,self.p,self.root,a,KEY);v=self.r.prepare_delivery(self.t,'lawyer@example.invalid','synthetic authorization',self.p['context']['artifact_sha256'],packet=self.p,root=self.root,attestation=a,key=KEY);self.assertEqual(v['status'],'RESERVED_NOT_SENT');self.r.delivery_result(self.t,{'provider':'synthetic','message_id':'synthetic receipt','recipient':v['recipient'],'bundle_sha256':v['bundle_sha256']});self.assertEqual(self.r.task(self.t)['state'],'SENT')
    def test_unrelated_task(self):
        p=make_packet(self.root,'other','other');a=make_attestation(p,self.root,'reviewer-demo',KEY);self.assertRaises(ValueError,self.r.approve_verified,self.t,p,self.root,a,KEY)
    def test_unrelated_attachment(self):
        self.r.transition(self.t,'IN_PROGRESS');self.r.attachment(self.t,'a1','REVIEWED','b'*64);self.r.draft(self.t,'draft.txt',self.p['context']['artifact_sha256']);self.r.transition(self.t,'REVIEW_REQUIRED');p=make_packet(self.root,self.p['context']['case_id'],self.t,2);a=make_attestation(p,self.root,'reviewer-demo',KEY);self.assertRaises(ValueError,self.r.approve_verified,self.t,p,self.root,a,KEY)
    def test_legacy_migration_block(self):
        self.r.allow_legacy=True;self.r.approve(self.t,'legacy','note');self.r.allow_legacy=False;self.assertRaises(ValueError,self.r.prepare_delivery,self.t,'lawyer@example.invalid','auth',self.p['context']['artifact_sha256'])

class MathStressTests(unittest.TestCase):
    def test_random_10000(self):
        rng=random.Random(190);start=date(2024,1,1)
        with localcontext() as ctx:
            ctx.prec=60
            for i in range(10000):
                mode=rng.choice(['penalty','interest395','wage236','ddu']);n=rng.randint(2,100);pivot=rng.randrange(1,n);p0=rng.randint(10,10000000);pay=rng.randrange(p0);r1=rng.randrange(0,30);r2=rng.randrange(0,30);ch=start+timedelta(days=pivot);end=start+timedelta(days=n-1)
                def rate(a,b,r):return {'start':str(a),'end':str(b),'percent':str(r),'denominator':300,'source':'synthetic'}
                p={'start':str(start),'end':str(end),'principal':str(p0),'rates':[rate(start,ch-timedelta(days=1),r1),rate(ch,end,r2)],'changes':[{'effective':str(ch),'type':'payment','amount':str(pay),'source':'synthetic'}]};den={'penalty':1,'interest395':366,'wage236':150,'ddu':300}[mode]
                # Independent closed-form Decimal oracle, not the module's Fraction implementation.
                expected=(Decimal(p0*r1*pivot+(p0-pay)*r2*(n-pivot))/Decimal(100*den)).quantize(Decimal('.01'),rounding=ROUND_HALF_UP)
                result=calculate({'mode':mode,'parameters':p,'legal_basis_refs':['synthetic'],'assumptions':['synthetic']})['result']['total'];self.assertEqual(Decimal(result),expected)
if __name__=='__main__':unittest.main()
