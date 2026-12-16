import copy,json,unittest,zipfile
from pathlib import Path
from test_v260 import Release260Tests,put
from review_pipeline import hash_json
from secure_workspace import digest_file
from professional_writing import audit as writing_audit,scan,read_units
from legal_red_team import audit as red_audit,CATEGORIES
from continuous_learning import Learning,approval,feedback_diff
from gate_review import audit as gate_audit

KEY=b'synthetic-test-key-for-preferences-only-123'
TODAY='2026-12-16'

class Release290Tests(Release260Tests):
    def setUp(self):
        super().setUp()
        self.calc=json.loads((self.root/'calculations.json').read_text())
        self.w={'context':self.p['context'],'input_hashes':{k:hash_json(v) for k,v in [('evidence',self.e),('research',self.r),('reasoning',self.graph),('strategy',self.s),('calculations',self.calc)]},
                'audience':'LAWYER','purpose':'synthetic','style_reason':'synthetic','reviewer':'fixture','relief_check':'synthetic','layout_check':'synthetic','finalization':'CHECKED','units':[]}
        u=read_units(self.root,'draft.txt')[0]
        self.w['units']=[{'locator':u['locator'],'text_sha256':u['sha256'],'kind':'APPLICATION','assessment':'synthetic','reviewed':True,'fact_ids':['F1'],'source_ids':['L1'],'requirement_ids':['R1'],'calculation_indices':[],'numbers':[]}]
        self.red={'context':self.p['context'],'writing_sha256':hash_json(self.w),'mode':'EXTERNAL_AGENT','reviewer':'separate-fixture','run_id':'fixture-red','execution_receipt':'synthetic fixture only','checks':[{'category':c,'challenge':'synthetic','method':'synthetic','result':'synthetic','status':'NO_DEFECT_FOUND','findings':[]} for c in CATEGORIES],'resolutions':[]}
        self.learning=Learning(':memory:')
        self.rule={'id':'rule1','profile':'profile1','kind':'STYLE','instruction':'Use concise headings','scope':'memos','proposer':'fixture','feedback_hashes':['a'*64,'b'*64],'test_cases':[{'id':'one','status':'PASS','summary':'synthetic','artifact_sha256':'c'*64},{'id':'two','status':'PASS','summary':'synthetic','artifact_sha256':'d'*64}],'privacy_reviewed':True,'created':'2026-12-01','expires':'2027-01-01'}
    def tearDown(self):
        self.learning.close();super().tearDown()
    def write_audit(self):return writing_audit(self.w,self.e,self.r,self.graph,self.s,self.calc,self.p,self.root)
    def red_audit(self):return red_audit(self.red,self.w,self.p,self.root)
    def final_packet(self):
        super().advanced()
        self.p['schema_version']='2.9';put(self.root,self.p,'writing',self.w);put(self.root,self.p,'red_team',self.red);put(self.root,self.p,'learning_usage',{'mode':'NONE','rules':[]})
        return gate_audit(self.p,self.root)
    def finding(self):
        p=self.root/'before.txt';p.write_text('Synthetic incorrect draft')
        c=self.red['checks'][0];c['status']='FINDINGS';c['findings']=[{'id':'RT1','severity':'MATERIAL','defect':'synthetic','impact':'synthetic','required_fix':'synthetic','before':{'path':'before.txt','sha256':digest_file(self.root,'before.txt'),'locator':'line:1','quote':'incorrect'}}]
        self.red['resolutions']=[{'finding_id':'RT1','status':'FIXED','reason':'synthetic','verification':'synthetic','artifact_sha256':self.p['context']['artifact_sha256'],'locator':'line:1','quote':'Synthetic draft'}]
    def activate(self):
        d=self.learning.propose(self.rule);self.learning.activate(d,approval(self.rule,'operator',KEY),KEY,TODAY);return d
    def test_write_valid(self):self.assertEqual(self.write_audit()['status'],'STRUCTURAL_PASS')
    def test_write_missing_unit(self):
        self.w['units']=[];self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_wrong_source(self):
        self.w['units'][0]['source_ids']=['unknown'];self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_wrong_fact(self):
        self.w['units'][0]['fact_ids']=['unknown'];self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_stale_hash(self):
        self.w['input_hashes']['strategy']='0'*64;self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_unreviewed(self):
        self.w['units'][0]['reviewed']=False;self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_missing_element(self):
        self.w['units'][0]['requirement_ids']=[];self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_court_no_relief(self):
        self.w['audience']='COURT';self.assertEqual(self.write_audit()['status'],'BLOCKED')
    def test_write_numeric_coverage(self):
        (self.root/'draft.txt').write_text('Synthetic draft 500')
        self.p['context']['artifact_sha256']=digest_file(self.root,'draft.txt');self.w['context']=self.p['context']
        self.w['units'][0]['text_sha256']=read_units(self.root,'draft.txt')[0]['sha256']
        self.assertEqual(self.write_audit()['status'],'BLOCKED')
        self.w['units'][0]['numbers']=[{'literal':'500','kind':'FACT','basis':'synthetic','ref':'F1'}]
        self.assertEqual(self.write_audit()['status'],'STRUCTURAL_PASS')
    def test_scan_placeholder(self):
        (self.root/'draft.txt').write_text('[УТОЧНИТЬ сумму]')
        self.assertTrue(scan(self.root,'draft.txt')['issues'])
    def test_scan_docx(self):
        from docx import Document
        d=Document();d.add_paragraph('Synthetic final document');d.save(self.root/'sample.docx')
        self.assertFalse(scan(self.root,'sample.docx')['issues'])
        d.add_paragraph('[TODO]');d.save(self.root/'sample.docx')
        self.assertTrue(scan(self.root,'sample.docx')['issues'])
    def test_scan_hidden_text(self):
        from docx import Document
        d=Document();d.add_paragraph().add_run('Hidden synthetic text').font.hidden=True;d.save(self.root/'hidden.docx')
        self.assertTrue(any('hidden' in x for x in scan(self.root,'hidden.docx')['issues']))
    def test_red_valid(self):self.assertEqual(self.red_audit()['status'],'STRUCTURAL_PASS')
    def test_red_self(self):
        self.red['mode']='SELF';self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_writer(self):
        self.red['reviewer']=next(x['actor'] for x in self.p['roles'] if x['role']=='writer');self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_missing_category(self):
        self.red['checks'].pop();self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_stale_writing(self):
        self.w['purpose']='changed';self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_fixed(self):
        self.finding();self.assertEqual(self.red_audit()['status'],'STRUCTURAL_PASS')
    def test_red_open(self):
        self.finding();self.red['resolutions'][0]['status']='OPEN';self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_fake_quote(self):
        self.finding();self.red['resolutions'][0]['quote']='absent';self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_red_changed_baseline(self):
        self.finding();(self.root/'before.txt').write_text('changed');self.assertEqual(self.red_audit()['status'],'BLOCKED')
    def test_learning_proposed_not_active(self):
        self.learning.propose(self.rule);self.assertFalse(self.learning.active('profile1',TODAY,KEY)['candidates'])
    def test_learning_active(self):
        d=self.activate();self.assertEqual(self.learning.active('profile1',TODAY,KEY)['candidates'][0]['digest'],d)
    def test_learning_scope(self):
        self.activate();self.assertFalse(self.learning.active('other',TODAY,KEY)['candidates'])
    def test_learning_expired(self):
        d=self.activate();self.assertEqual(self.learning.active('profile1','2027-01-02',KEY)['blocked'],[d])
    def test_learning_revoked(self):
        d=self.activate();self.learning.revoke(d);self.assertFalse(self.learning.active('profile1',TODAY,KEY)['candidates'])
    def test_learning_wrong_key(self):
        d=self.learning.propose(self.rule)
        with self.assertRaises(ValueError):self.learning.activate(d,approval(self.rule,'operator',KEY),b'x'*32,TODAY)
    def test_learning_self_approve(self):
        with self.assertRaises(ValueError):approval(self.rule,'fixture',KEY)
    def test_learning_legal_override(self):
        self.rule['kind']='LAW'
        with self.assertRaises(ValueError):self.learning.propose(self.rule)
    def test_learning_one_example(self):
        self.rule['feedback_hashes'].pop()
        with self.assertRaises(ValueError):self.learning.propose(self.rule)
    def test_learning_replacement(self):
        old=self.activate();self.rule['instruction']='Use short headings';new=self.activate()
        self.assertNotEqual(old,new);self.assertEqual([x['digest'] for x in self.learning.active('profile1',TODAY,KEY)['candidates']],[new])
    def test_feedback_diff(self):
        (self.root/'before.txt').write_text('Synthetic old');d=feedback_diff(self.root,'before.txt','draft.txt')
        self.assertEqual(d['status'],'PRIVATE_REVIEW_REQUIRED');self.assertEqual(d['changes'][0]['operation'],'replace')
    def test_final_valid(self):self.assertEqual(self.final_packet()['status'],'ELIGIBLE_FOR_HUMAN_APPROVAL')
    def test_final_missing_writing(self):
        self.final_packet();del self.p['registries']['writing'];self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_final_downgrade(self):
        self.final_packet();self.p['schema_version']='2.6';self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_final_bad_preferences(self):
        self.final_packet();put(self.root,self.p,'learning_usage',{'mode':'REVIEWED_PREFERENCES','rules':[{'digest':'a'*64,'profile':'profile1','application':'synthetic','human_checked':False}]})
        self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_final_red_self(self):
        self.red['mode']='SELF';self.assertEqual(self.final_packet()['status'],'REVIEW_REQUIRED')

for _name in dir(Release260Tests):
    if _name.startswith('test_'):setattr(Release290Tests,_name,None)
del Release260Tests
if __name__=='__main__':unittest.main()
