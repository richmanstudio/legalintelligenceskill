import copy,json,tempfile,unittest
from pathlib import Path
from test_v190 import StrictRegistryTests,make_attestation,KEY,digest_file,hash_json
from workflow import inspect,reserve,delivery_bytes
from paired_eval import compare,CRITERIA

class IntegratedTests(StrictRegistryTests):
    def approve_packet(self):
        a=make_attestation(self.p,self.root,'reviewer-demo',KEY)
        self.r.approve_verified(self.t,self.p,self.root,a,KEY)
        return a
    def reservation(self,a):
        return reserve(self.r,self.t,self.root,self.p,a,KEY,'lawyer@example.invalid','synthetic user authorization')
    def test_end_to_end(self):
        self.assertEqual(inspect(self.r,self.t,self.p,self.root)['status'],'ELIGIBLE_FOR_HUMAN_APPROVAL')
        a=self.approve_packet();v=self.reservation(a)
        self.assertEqual(delivery_bytes(self.r,self.root,v),[('draft.txt',b'Synthetic draft')])
        self.assertEqual(self.r.task(self.t)['state'],'SEND_PENDING')
        self.r.delivery_result(self.t,{'provider':'demo','message_id':'receipt','recipient':v['recipient'],'bundle_sha256':v['bundle_sha256']})
        self.assertEqual(self.r.task(self.t)['state'],'SENT')
    def test_changed_original_after_approval(self):
        a=self.approve_packet();(self.root/'a.txt').write_text('changed')
        with self.assertRaises(ValueError):self.reservation(a)
        self.assertEqual(self.r.task(self.t)['state'],'APPROVED')
    def test_changed_final_after_approval(self):
        a=self.approve_packet();(self.root/'draft.txt').write_text('changed')
        with self.assertRaises(ValueError):self.reservation(a)
    def test_missing_packet(self):
        self.approve_packet()
        with self.assertRaises(ValueError):self.r.prepare_delivery(self.t,'lawyer@example.invalid','authorization',self.p['context']['artifact_sha256'])
    def test_changed_bytes_after_reserve(self):
        v=self.reservation(self.approve_packet());(self.root/'draft.txt').write_text('changed')
        with self.assertRaises(ValueError):delivery_bytes(self.r,self.root,v)
        self.r.delivery_result(self.t)
        self.assertEqual(self.r.task(self.t)['state'],'SEND_UNCERTAIN')
        with self.assertRaises(ValueError):self.reservation(make_attestation(self.p,self.root,'reviewer-demo',KEY))
    def test_wrong_receipt(self):
        v=self.reservation(self.approve_packet())
        with self.assertRaises(ValueError):self.r.delivery_result(self.t,'unverified')
        with self.assertRaises(ValueError):self.r.delivery_result(self.t,{'provider':'demo','message_id':'receipt','recipient':'other@example.invalid','bundle_sha256':v['bundle_sha256']})
        with self.assertRaises(ValueError):self.r.delivery_result(self.t,{'provider':'demo','message_id':'receipt','recipient':v['recipient'],'bundle_sha256':'0'*64})
        self.assertEqual(self.r.task(self.t)['state'],'SEND_PENDING')
    def test_manifest_tamper(self):
        v=self.reservation(self.approve_packet());v['bundle'][0]['sha256']='0'*64
        with self.assertRaises(ValueError):delivery_bytes(self.r,self.root,v)
    def test_manifest_rehash_tamper(self):
        v=self.reservation(self.approve_packet());(self.root/'other.txt').write_text('Synthetic other')
        v['bundle']=[{'path':'other.txt','sha256':digest_file(self.root,'other.txt')}];v['bundle_sha256']=hash_json(v['bundle'])
        with self.assertRaises(ValueError):delivery_bytes(self.r,self.root,v)
    def test_no_bytes_after_uncertain(self):
        v=self.reservation(self.approve_packet());self.r.delivery_result(self.t)
        with self.assertRaises(ValueError):delivery_bytes(self.r,self.root,v)
    def test_incomplete_packet(self):
        self.p['gates'].pop()
        self.assertEqual(inspect(self.r,self.t,self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_malformed_packet(self):
        self.assertEqual(inspect(self.r,self.t,{},self.root)['status'],'REVIEW_REQUIRED')
    def test_distinct_attachments(self):
        (self.root/'appendix.txt').write_text('Synthetic appendix')
        self.p['bundle'].append({'path':'appendix.txt','sha256':digest_file(self.root,'appendix.txt')})
        a=self.approve_packet();v=self.reservation(a)
        self.assertEqual(len(delivery_bytes(self.r,self.root,v)),2)
    def test_changed_appendix(self):
        (self.root/'appendix.txt').write_text('Synthetic appendix')
        self.p['bundle'].append({'path':'appendix.txt','sha256':digest_file(self.root,'appendix.txt')})
        a=self.approve_packet();(self.root/'appendix.txt').write_text('wrong')
        with self.assertRaises(ValueError):self.reservation(a)

class PairedTests(unittest.TestCase):
    def fixture(self):
        def run(arm):
            return {'run_id':arm,'model':'synthetic-model','input_sha256':'a'*64,'output_sha256':'b'*64,'skill_enabled':arm=='skill','reviewer':'separate-reviewer','actor':'synthetic-runner','review_receipt':'synthetic','critical_failure':False,'scores':dict.fromkeys(CRITERIA,2 if arm=='skill' else 1)}
        return {'model':'synthetic-model','reviewer':'separate-reviewer','cases':[{'id':'synthetic-case','input_sha256':'a'*64,'baseline':run('baseline'),'skill':run('skill')}]}
    def test_scoring(self):
        r=compare(self.fixture());self.assertEqual(r['scores'],{'baseline':8,'skill':16});self.assertEqual(r['wins']['skill'],1)
    def test_critical_failure(self):
        d=self.fixture();d['cases'][0]['skill']['critical_failure']=True;self.assertEqual(compare(d)['scores']['skill'],0)
    def test_same_execution(self):
        d=self.fixture();d['cases'][0]['skill']['run_id']='baseline';self.assertRaises(ValueError,compare,d)
    def test_different_input(self):
        d=self.fixture();d['cases'][0]['skill']['input_sha256']='c'*64;self.assertRaises(ValueError,compare,d)
    def test_self_review(self):
        d=self.fixture();d['cases'][0]['skill']['actor']='separate-reviewer';self.assertRaises(ValueError,compare,d)
    def test_incomplete_scores(self):
        d=self.fixture();d['cases'][0]['skill']['scores'].pop('privacy');self.assertRaises(ValueError,compare,d)

# Avoid collecting the imported base class twice in this module.
del StrictRegistryTests
if __name__=='__main__':unittest.main()
