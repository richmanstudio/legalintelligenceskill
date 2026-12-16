import copy,hashlib,json,tempfile,unittest
from datetime import date,timedelta
from pathlib import Path
from test_v190 import make_packet,digest_file
from knowledge_engine import Knowledge,validate
from deep_research import plan,history_plan,audit as deep_audit
from evidence_reasoning import audit as reason_audit
from gate_review import audit as gate_audit
from evidence_engine import inventory

NOW='2026-12-16'
HOSTS={'example.invalid'}
def sha(s):return hashlib.sha256(s.encode()).hexdigest()
def attach(root,r):
    r.update(classification='PUBLIC_LAW',contains_case_data=False,review_note='Synthetic fixture only',
             snapshot_path=r['id']+'.txt')
    text='Synthetic full text: '+r['excerpt']
    (root/r['snapshot_path']).write_text(text,encoding='utf-8')
    r['snapshot_sha256']=sha(text)
    return r
def put(root,p,name,data):
    path=name+'.json';(root/path).write_text(json.dumps(data),encoding='utf-8')
    p['registries'][name]={'path':path,'sha256':digest_file(root,path)}

class Release230Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.p=make_packet(self.root)
        self.r=json.loads((self.root/'research.json').read_text())
        self.e=json.loads((self.root/'evidence.json').read_text())
        self.l=attach(self.root,self.r['sources'][0])
        self.ledger={'attempts':[]}
        for t in plan([{'id':'Q','topic':'synthetic issue','from':'2026-02-01','to':'2026-03-01'}],[]):
            found=t['mode'] in ('LAW','HISTORY')
            self.ledger['attempts'].append({**t,'query_reviewed':True,'accessed':NOW,'receipt':'synthetic receipt',
                                            'outcome':'FOUND' if found else 'NO_MATCH',
                                            'source_ids':['L1'] if found else [],'summary':'synthetic test'})
        self.graph={'kind':'CASE','participants':[{'id':'P1','role':'claimant','status':'ESTABLISHED','basis':'synthetic','fact_ids':['F1']}],'requirements':[{'id':'R1','claim':'synthetic claim','element':'amount','issue_id':'Q','material':True,
                       'burden_party':'claimant','burden_participant_id':'P1','burden_reason':'synthetic basis','assessment':'synthetic finding',
                       'fact_ids':['F1'],'counter_fact_ids':[],'status':'SUPPORTED'}],
                    'observations':[{'id':'O1','entity':'account','field':'amount','period':'period1','kind':'decimal','unit':'RUB',
                       'value':'500','fact_id':'F1','document':'E0001','locator':'line:1','quote':'500','reviewer':'synthetic',
                       'normalization_reason':'literal amount','event_date':'2026-02-01'}],'conflict_resolutions':[]}
        self.k=Knowledge(':memory:')
    def tearDown(self):
        self.k.close();self.tmp.cleanup()
    def deep(self):return deep_audit(self.r,self.ledger,self.root,HOSTS,NOW)
    def reason(self):return reason_audit(self.e,self.graph,self.r)
    def lookup(self,start='2026-02-01',end='2026-03-01',age=30):
        return self.k.lookup('test',start,end,NOW,self.root,HOSTS,age)
    def add(self,r=None):return self.k.add(self.l if r is None else r,self.root,HOSTS,NOW)
    def packet(self):
        self.p['schema_version']='2.3'
        put(self.root,self.p,'research',self.r)
        put(self.root,self.p,'evidence',self.e)
        put(self.root,self.p,'deep_research',{'ledger':self.ledger,'allowed_hosts':list(HOSTS)})
        put(self.root,self.p,'reasoning',self.graph)
        return gate_audit(self.p,self.root)
    def test_cache(self):
        h=self.add();self.assertEqual(h,self.add());self.assertEqual(self.lookup()['status'],'CACHE_CANDIDATE')
    def test_wrong_host(self):
        self.l['url']='https://example.invalid.evil.invalid/law';self.assertRaises(ValueError,self.add)
    def test_private_data(self):
        self.l['contains_case_data']=True;self.assertRaises(ValueError,self.add)
    def test_changed_snapshot(self):
        self.add();(self.root/self.l['snapshot_path']).write_text('changed')
        self.assertEqual(self.lookup()['status'],'RECHECK_REQUIRED')
    def test_excerpt_not_in_snapshot(self):
        self.l['excerpt']='absent';self.l['excerpt_sha256']=sha('absent');self.assertRaises(ValueError,self.add)
    def test_stale(self):
        self.l['accessed']='2026-10-01';self.add();self.assertEqual(self.lookup()['stale_ids'],['L1'])
    def test_historical_gap(self):
        self.l['effective_to']='2026-02-10';self.add()
        self.assertEqual(self.lookup()['gaps'],[['2026-02-11','2026-03-01']])
    def test_adjacent_revisions(self):
        self.l['effective_to']='2026-02-10';self.add()
        r=copy.deepcopy(self.l);r.update(id='L2',effective_from='2026-02-11',effective_to=None,excerpt='new fictional text',excerpt_sha256=sha('new fictional text'))
        self.add(attach(self.root,r));self.assertEqual(self.lookup()['status'],'CACHE_CANDIDATE')
    def test_overlapping_revisions(self):
        self.add();r=copy.deepcopy(self.l);r.update(id='L2',excerpt='different fictional text',excerpt_sha256=sha('different fictional text'))
        self.add(attach(self.root,r));self.assertEqual(self.lookup()['status'],'RECHECK_REQUIRED')
    def test_plan_redaction(self):
        p=plan([{'id':'Q','topic':'Private Person contract','from':'2026-01-01','to':'2026-02-01'}],['Private Person'])
        self.assertEqual(len(p),8);self.assertTrue(all('Private Person' not in x['query'] for x in p))
    def test_deep_success(self):self.assertEqual(self.deep()['status'],'STRUCTURAL_PASS')
    def test_unattempted_adverse(self):
        self.ledger['attempts']=[a for a in self.ledger['attempts'] if a['mode']!='ADVERSE']
        self.assertEqual(self.deep()['status'],'BLOCKED')
    def test_unavailable_both_channels(self):
        for a in self.ledger['attempts']:
            if a['mode']=='ADVERSE':a['outcome']='UNAVAILABLE'
        self.assertEqual(self.deep()['status'],'BLOCKED')
    def test_unreviewed_query(self):
        self.ledger['attempts'][0]['query_reviewed']=False;self.assertEqual(self.deep()['status'],'BLOCKED')
    def test_found_without_source(self):
        self.ledger['attempts'][0]['source_ids']=[];self.assertEqual(self.deep()['status'],'BLOCKED')
    def test_judgment_history(self):
        j=copy.deepcopy(self.l);j.update(id='J1',kind='judgment',decision_date='2026-05-01',court='Synthetic court',case_or_act_number='synthetic',
            instance='synthetic',holding='synthetic',subsequent_history='synthetic history',history_status='VERIFIED',history_checked_at=NOW,
            direction='SUPPORTS',facts_comparison='synthetic')
        self.r['sources'].append(attach(self.root,j));self.r['issues'][0]['judgment_refs']=['J1'];self.assertEqual(len(history_plan(self.r,[])),2)
        a=next(x for x in self.ledger['attempts'] if x['mode']=='SUPPORT')
        a.update(outcome='FOUND',source_ids=['J1'])
        self.assertEqual(self.deep()['status'],'BLOCKED')
        self.ledger['attempts'].append({'id':'history','issue_id':'Q','mode':'HISTORY_OF_CASE','channel':'court-site','query':'synthetic',
            'query_reviewed':True,'accessed':NOW,'receipt':'synthetic','outcome':'FOUND','source_ids':['J1'],'summary':'synthetic'})
        self.assertEqual(self.deep()['status'],'STRUCTURAL_PASS')
        self.add(j);self.assertEqual(self.k.judgments('test',NOW,self.root,HOSTS)['status'],'CACHE_CANDIDATE')
    def test_reason_success(self):self.assertEqual(self.reason()['status'],'STRUCTURAL_PASS')
    def test_missing_element(self):
        self.graph['requirements'][0].update(status='MISSING',fact_ids=[],gap_request={'document_or_action':'invoice','holder':'party','purpose':'amount','lawful_route':'request','why_unavailable':'missing'})
        out=self.reason();self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['gaps'][0]['request']['holder'],'party')
    def test_unmapped_material(self):
        self.graph['requirements'][0]['fact_ids']=[];self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_bad_locator(self):
        self.graph['observations'][0]['locator']='line:2';self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_unresolved_conflict(self):
        o=copy.deepcopy(self.graph['observations'][0]);o.update(id='O2',value='600')
        self.graph['observations'].append(o);self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_missing_page(self):
        self.e['documents'][0]['units'][0]['review']='NOT_CHECKED';self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_300_review_units(self):
        (self.root/'long.txt').write_text('\n'.join('Synthetic line '+str(i) for i in range(300)))
        e=inventory(self.root,[{'path':'long.txt','origin':'synthetic','required':True}])
        for u in e['documents'][0]['units']:u['review']='VERIFIED'
        e['facts']=[{'id':'F1','status':'SUPPORTED','material':True,'refs':[{'document':'E0001','locator':'line:1','quote':'Synthetic line 0'}]}]
        self.graph['observations']=[]
        out=reason_audit(e,self.graph,self.r);self.assertEqual(out['coverage']['reviewed_units'],300)
        self.assertEqual(out['status'],'STRUCTURAL_PASS')
        e['documents'][0]['units'][-1]['review']='NOT_CHECKED'
        out=reason_audit(e,self.graph,self.r);self.assertEqual(out['coverage']['reviewed_units'],299);self.assertEqual(out['status'],'BLOCKED')
    def test_omitted_unit_from_manifest(self):
        (self.root/'long.txt').write_text('Synthetic line 0\nSynthetic line 1')
        e=inventory(self.root,[{'path':'long.txt','origin':'synthetic','required':True}])
        for u in e['documents'][0]['units']:u['review']='VERIFIED'
        e['facts']=[{'id':'F1','status':'SUPPORTED','material':True,'refs':[{'document':'E0001','locator':'line:1','quote':'Synthetic line 0'}]}]
        self.graph['observations']=[];e['documents'][0]['units'].pop()
        self.assertEqual(reason_audit(e,self.graph,self.r,root=self.root)['status'],'BLOCKED')
    def test_burden_wrong_participant(self):
        self.graph['requirements'][0]['burden_participant_id']='missing'
        self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_participant_unknown_fact(self):
        self.graph['participants'][0]['fact_ids']=['unknown']
        self.assertEqual(self.reason()['status'],'BLOCKED')
    def test_packet_success(self):self.assertEqual(self.packet()['status'],'ELIGIBLE_FOR_HUMAN_APPROVAL')
    def test_packet_blocked(self):
        self.ledger['attempts'].pop();self.assertEqual(self.packet()['status'],'REVIEW_REQUIRED')
    def test_packet_no_graph(self):
        self.p['schema_version']='2.3';self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_packet_snapshot_tamper(self):
        self.packet();(self.root/self.l['snapshot_path']).write_text('changed')
        self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_packet_downgrade(self):
        self.packet();self.p['schema_version']='2.0';self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')

if __name__=='__main__':unittest.main()
