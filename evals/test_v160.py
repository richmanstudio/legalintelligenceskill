import copy,json,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'scripts'))
from case_registry import Registry
from document_engine import render,catalog,markdown,docx
A='lawyer@example.invalid';SHA='a'*64
class RegistryTests(unittest.TestCase):
 def setUp(self):
  self.reg=Registry(':memory:',allow_legacy=True);self.data=json.loads((ROOT/'assets/mail-import.example.json').read_text());self.m=self.data['message'];self.allowed=self.data['allowlist'];self.t=self.reg.import_message(self.m,self.allowed)[0]
 def tearDown(self):self.reg.close()
 def test_idempotent(self):self.assertEqual(self.reg.import_message(self.m,self.allowed),[self.t]);self.assertEqual(len(self.reg.list_tasks()),1)
 def test_conflict(self):
  m=copy.deepcopy(self.m);m['items'][0]['title']='different';self.assertRaises(ValueError,self.reg.import_message,m,self.allowed)
 def test_sender(self):
  m=copy.deepcopy(self.m);m['sender']='other@example.invalid';self.assertRaises(ValueError,self.reg.import_message,m,self.allowed)
 def test_case_isolation(self):
  m=copy.deepcopy(self.m);m['id']='other';m['sender']='other@example.invalid';self.assertRaises(ValueError,self.reg.import_message,m,{m['sender']:'other'});self.assertEqual(len(self.reg.list_tasks()),1)
 def test_two_items(self):
  m=copy.deepcopy(self.m);m['id']='second';i=copy.deepcopy(m['items'][0]);i['item']='2';i['case_id']='case-two';m['items'].append(i);ids=self.reg.import_message(m,self.allowed);self.assertEqual(len(set(ids)),2)
 def test_missing_blocks_approval(self):
  self.reg.transition(self.t,'IN_PROGRESS');self.reg.draft(self.t,'a.docx',SHA);self.reg.transition(self.t,'REVIEW_REQUIRED');self.assertRaises(ValueError,self.reg.approve,self.t,'reviewer','note')
 def ready(self):
  self.reg.attachment(self.t,'a1','REVIEWED',SHA);self.reg.transition(self.t,'IN_PROGRESS');self.reg.draft(self.t,'a.docx',SHA);self.reg.transition(self.t,'REVIEW_REQUIRED');self.reg.approve(self.t,'reviewer','review record')
 def test_delivery(self):
  self.ready();v=self.reg.prepare_delivery(self.t,A,'explicit instruction',SHA);self.assertEqual(v['status'],'RESERVED_NOT_SENT');self.reg.delivery_result(self.t,'provider-id');self.assertEqual(self.reg.task(self.t)['state'],'SENT');self.assertRaises(ValueError,self.reg.prepare_delivery,self.t,A,'again',SHA)
 def test_wrong_recipient(self):
  self.ready();self.assertRaises(ValueError,self.reg.prepare_delivery,self.t,'other@example.invalid','instruction',SHA)
 def test_wrong_hash(self):
  self.ready();self.assertRaises(ValueError,self.reg.prepare_delivery,self.t,A,'instruction','b'*64)
 def test_uncertain(self):
  self.ready();self.reg.prepare_delivery(self.t,A,'instruction',SHA);self.reg.delivery_result(self.t);self.assertEqual(self.reg.task(self.t)['state'],'SEND_UNCERTAIN');self.assertRaises(ValueError,self.reg.prepare_delivery,self.t,A,'again',SHA);self.reg.delivery_result(self.t,'confirmed');self.assertEqual(self.reg.task(self.t)['state'],'SENT')
 def test_revision_invalidates_approval(self):
  self.ready();self.reg.transition(self.t,'IN_PROGRESS');self.reg.draft(self.t,'b.docx','b'*64);self.assertRaises(ValueError,self.reg.prepare_delivery,self.t,A,'instruction','b'*64)
 def test_unknown_attachment(self):self.assertRaises(ValueError,self.reg.attachment,self.t,'no','REVIEWED',SHA)
 def test_attachment_immutable_while_approved(self):self.ready();self.assertRaises(ValueError,self.reg.attachment,self.t,'a1','MISSING')
 def test_bad_timestamp(self):
  m=copy.deepcopy(self.m);m['id']='other';m['received_at']='2026-01-01';self.assertRaises(ValueError,self.reg.import_message,m,self.allowed)
 def test_bad_transition(self):self.assertRaises(ValueError,self.reg.transition,self.t,'SENT')
 def test_rollback(self):
  m=copy.deepcopy(self.m);m['id']='new';m['items'][0]['attachments'].append(m['items'][0]['attachments'][0]);self.assertRaises(Exception,self.reg.import_message,m,self.allowed);self.assertEqual(len(self.reg.list_tasks()),1)
class TemplateTests(unittest.TestCase):
 def test_all_templates(self):
  self.assertEqual(len(catalog()),20)
  for k,v in catalog().items():
   x=render({'template':k,'fields':{f:'Синтетическое значение' for f in v['fields']}});self.assertEqual(x['status'],'STRUCTURAL_PASS_REQUIRES_SUBSTANTIVE_REVIEW');self.assertIn(v['title'],markdown(x))
 def test_incomplete(self):self.assertEqual(render({'template':'claim','fields':{}})['status'],'REVIEW_REQUIRED')
 def test_placeholder(self):self.assertIn('legal_basis',render(json.loads((ROOT/'assets/document.example.json').read_text()))['missing_or_placeholder'])
 def test_unknown(self):self.assertRaises(ValueError,render,{'template':'x','fields':{}})
 def test_extra(self):self.assertRaises(ValueError,render,{'template':'claim','fields':{'bogus':'x'}})
 def test_judgment_marked(self):self.assertIn('НЕ судебный акт',render({'template':'judgment-proposal','fields':{}})['title'])
 def test_docx(self):
  from docx import Document
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'draft.docx';docx(render({'template':'claim','fields':{'court':'Синтетический суд'}}),p);x=Document(p);self.assertEqual(x.core_properties.author,'');self.assertIn('Синтетический суд',' '.join(y.text for y in x.paragraphs))
 def test_area_routes(self):
  idx=json.loads((ROOT/'assets/area-index.json').read_text());self.assertEqual(len(idx),20)
  for v in idx.values():self.assertTrue((ROOT/v['path']).is_file())
if __name__=='__main__':unittest.main()
