import unittest,tempfile,sys,hashlib,copy,random
from pathlib import Path
from datetime import date,timedelta
from fractions import Fraction
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from legal_calculators import calculate, money
from evidence_engine import inventory,audit as ea
from evidence_compare import compare
from research_registry import audit as ra

def calc(m,p):return calculate({'mode':m,'parameters':p,'legal_basis_refs':['SYNTHETIC'],'assumptions':['synthetic']})['result']
def rates(a='2024-02-28',b='2024-03-01',r='15'):
    return {'start':a,'end':b,'percent':r,'source':'test'}
def accr():return {'principal':'100000','start':'2024-02-28','end':'2024-03-01','rates':[rates()]}
class CalcTests(unittest.TestCase):
    def test_penalty(self):self.assertEqual(calc('penalty',accr())['total'],'45000.00')
    def test_interest_leap(self):self.assertEqual(calc('interest395',accr())['total'],money(Fraction(100000*15*3,36600)))
    def test_year_boundary(self):
        p=accr();p.update(start='2024-12-31',end='2025-01-01',rates=[rates('2024-12-31','2025-01-01')]);self.assertEqual(calc('interest395',p)['total'],money(Fraction(15000,366)+Fraction(15000,365)))
    def test_wage(self):self.assertEqual(calc('wage236',accr())['total'],'300.00')
    def test_ddu(self):
        p=accr();p['rates'][0].update(denominator=300,multiplier='2');self.assertEqual(calc('ddu',p)['total'],'300.00')
    def test_payment(self):
        p=accr();p['changes']=[{'effective':'2024-02-29','amount':'40000','type':'payment','source':'test'}];self.assertEqual(calc('penalty',p)['total'],'33000.00')
    def test_gap(self):
        p=accr();p['rates'][0]['end']='2024-02-29'
        with self.assertRaises(ValueError):calc('interest395',p)
    def test_overlap(self):
        p=accr();p['rates'].append(rates())
        with self.assertRaises(ValueError):calc('interest395',p)
    def test_cap(self):
        p=accr();p.update(cap='1000',cap_source='test');self.assertEqual(calc('penalty',p)['total'],'1000.00')
    def test_overpay(self):
        p=accr();p['changes']=[{'effective':p['start'],'type':'payment','amount':'100001','source':'test'}]
        with self.assertRaises(ValueError):calc('penalty',p)
    def test_fee(self):self.assertEqual(calc('fee',{'claim':'7495000','source':'test','bands':[{'lower':'0','upper':'100000','base':'10000','percent':'0'},{'lower':'100000','upper':'1000000','base':'10000','percent':'5'},{'lower':'1000000','upper':None,'base':'55000','percent':'3'}]})['total'],'249850.00')
    def test_fixed_fee(self):self.assertEqual(calc('fee',{'claim':'0','fixed':'1500','source':'test'})['total'],'1500.00')
    def test_deadline(self):self.assertEqual(calc('deadline',{'trigger':'2024-01-31','count':1,'unit':'months','source':'test'})['candidate'],'2024-02-29')
    def test_limit(self):self.assertEqual(calc('limitation',{'trigger':'2024-02-29','count':3,'unit':'years','source':'test'})['candidate'],'2027-02-28')
    def test_working_days(self):
        p={'trigger':'2024-03-01','count':2,'unit':'working_days','source':'test','calendar':{'start':'2024-03-01','end':'2024-03-10','nonworking':['2024-03-04'],'working_overrides':[],'source':'test'}};self.assertEqual(calc('deadline',p)['candidate'],'2024-03-06')
        p['calendar']['end']='2024-03-05'
        with self.assertRaises(ValueError):calc('deadline',p)
    def test_ledger(self):self.assertEqual(calc('ledger',{'entries':[{'id':'1','date':'2024-01-01','type':'charge','amount':'100','source':'test'},{'id':'2','date':'2024-01-02','type':'payment','amount':'20','source':'test'}]})['total'],'80.00')
    def test_items(self):
        p={'items':[{'id':'x','quantity':'5','unit_price':'12.50','credit':'2.50','source':'test'}]}
        for mode in ('losses','defects'):self.assertEqual(calc(mode,p)['total'],'60.00')
        p['items']*=2
        with self.assertRaises(ValueError):calc('defects',p)
    def test_support(self):self.assertEqual(calc('alimony',{'periods':[{'period':'2024-01','mode':'share','income':'10000','share_percent':'25','paid':'500','source':'test'},{'period':'2024-02','mode':'fixed','amount':'1000','index_factor':'1.1','source':'test'}]})['total'],'3100.00')
    def test_settlement(self):self.assertTrue(calc('settlement',{'principal':'100','payments':[{'date':'2024-01-01','amount':'40','source':'test'},{'date':'2024-02-01','amount':'60','source':'test'}]})['complete'])
    def test_compare333(self):self.assertEqual(calc('reduction333',{'calculated':'92000','claimed':'60000','awarded':'20000','source':'test'})['difference'],'40000.00')
    def test_random_2000(self):
        rng=random.Random(130);start=date(2024,1,1)
        for i in range(2000):
            mode=rng.choice(['penalty','interest395','wage236','ddu']);n=rng.randint(2,100);pivot=rng.randrange(1,n);p0=rng.randint(10,10000000);pay=rng.randrange(p0);r1=rng.randrange(0,30);r2=rng.randrange(0,30);end=start+timedelta(days=n-1);ch=start+timedelta(days=pivot)
            rs=[rates(str(start),str(ch-timedelta(days=1)),str(r1)),rates(str(ch),str(end),str(r2))]
            for r in rs:r['denominator']=300
            p={'start':str(start),'end':str(end),'principal':str(p0),'rates':rs,'changes':[{'effective':str(ch),'type':'payment','amount':str(pay),'source':'test'}]};den={'penalty':1,'interest395':366,'wage236':150,'ddu':300}[mode];expected=Fraction(p0*r1*pivot+(p0-pay)*r2*(n-pivot),100*den)
            self.assertEqual(calc(mode,p)['total'],money(expected))
class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);(self.root/'a.txt').write_text('Amount 500 rub',encoding='utf-8');self.man=[{'path':'a.txt','required':True,'origin':'test'}]
    def tearDown(self):self.tmp.cleanup()
    def reg(self):
        r=inventory(self.root,self.man);r['documents'][0]['units'][0]['review']='VERIFIED';r['facts']=[{'id':'F1','status':'SUPPORTED','material':True,'refs':[{'document':'E0001','locator':'line:1','quote':'500'}]}];return r
    def test_good(self):self.assertEqual(ea(self.reg())['status'],'STRUCTURAL_PASS')
    def test_missing(self):self.man.append({'path':'b.txt','required':True,'origin':'test'});self.assertEqual(ea(self.reg())['status'],'BLOCKED')
    def test_quote(self):
        r=self.reg();r['facts'][0]['refs'][0]['quote']='600';self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_visual(self):
        r=self.reg();r['documents'][0]['units'][0]['visual_required']=True;self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_conflict(self):
        r=self.reg();r['conflicts']=[{'id':'C1','material':True,'status':'OPEN'}];self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_unsafe(self):self.assertEqual(inventory(self.root,[{'path':'../a.txt','origin':'test','required':True}])['documents'][0]['status'],'BLOCKED')
    def test_duplicates(self):
        (self.root/'b.txt').write_bytes((self.root/'a.txt').read_bytes());self.man.append({'path':'b.txt','origin':'test','required':True});self.assertEqual(self.reg()['documents'][1]['status'],'DUPLICATE');self.assertEqual(ea(self.reg())['status'],'STRUCTURAL_PASS')
    def test_pdf(self):
        import fitz
        d=fitz.open();d.new_page();d.save(self.root/'a.pdf');d.close();r=inventory(self.root,[{'path':'a.pdf','origin':'test','required':True}]);self.assertTrue(r['documents'][0]['units'][0]['visual_required']);self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_compare(self):
        a={'entity':'x','field':'amount','kind':'decimal','fact_id':'f','document':'E1','locator':'page:1','value':'5.00','id':'1'};b=dict(a,id='2',value='5');self.assertFalse(compare([a,b])['conflict_candidates']);b['value']='6';self.assertEqual(len(compare([a,b])['conflict_candidates']),1)
class ResearchTests(unittest.TestCase):
    def reg(self):
        s={'id':'L1','kind':'law','rule_key':'test','title':'test','url':'https://example.invalid','locator':'p1','excerpt':'text','excerpt_sha256':hashlib.sha256(b'text').hexdigest(),'accessed':'2026-12-16','reviewer':'synthetic','applicability':'synthetic','limitations':'synthetic','full_text_reviewed':True,'status':'VERIFIED','effective_from':'2026-01-01','effective_to':None,'amendments_checked':True,'transitions_checked':True,'special_rules_checked':True,'constitutional_review_checked':True};q={'id':'Q','from':'2026-02-01','to':'2026-03-01','law_refs':['L1'],'required_rules':[{'rule_key':'test','refs':['L1']}],'search_log':['test'],'adverse_search':['test'],'practice_conclusion':'test','conclusion':'test','transition_analysis':'test'};return {'as_of':'2026-12-16','sources':[s],'issues':[q]}
    def test_ok(self):self.assertEqual(ra(self.reg())['status'],'STRUCTURAL_PASS')
    def test_gap(self):
        r=self.reg();r['sources'][0]['effective_to']='2026-02-15';self.assertEqual(ra(r)['status'],'BLOCKED')
    def test_fake_quote(self):
        r=self.reg();r['sources'][0]['excerpt']='other';self.assertEqual(ra(r)['status'],'BLOCKED')
    def test_not_verified(self):
        r=self.reg();r['sources'][0]['full_text_reviewed']=False;self.assertEqual(ra(r)['status'],'BLOCKED')
    def test_adverse(self):
        r=self.reg();r['issues'][0]['adverse_search']=[];self.assertEqual(ra(r)['status'],'BLOCKED')
    def test_wrong_rule(self):
        r=self.reg();r['issues'][0]['required_rules'][0]['rule_key']='other';self.assertEqual(ra(r)['status'],'BLOCKED')
    def test_history(self):
        r=self.reg();j=dict(r['sources'][0],id='J1',kind='judgment',decision_date='2026-01-01',court='test',case_or_act_number='test',instance='test',facts_comparison='test',holding='test',subsequent_history='unknown',direction='SUPPORTS',history_status='UNKNOWN');r['sources'].append(j);r['issues'][0]['judgment_refs']=['J1'];self.assertEqual(ra(r)['status'],'BLOCKED')
class AdditionalTests(unittest.TestCase):
    def test_limit_effects(self):
        p={'trigger':'2021-01-01','count':3,'unit':'years','source':'test','restarts':[{'date':'2023-01-01','source':'test','legal_reason':'synthetic reset'}],'extensions':[{'new_expiry':'2026-03-01','source':'test','legal_reason':'synthetic extension'}],'outer_limit':'2026-02-01','outer_limit_source':'test'}
        r=calc('limitation',p);self.assertEqual(r['candidate'],'2026-02-01');self.assertEqual(len(r['effects']),3)
    def test_limit_unknown_reason(self):
        p={'trigger':'2021-01-01','count':3,'unit':'years','source':'test','restarts':[{'date':'2023-01-01','source':'test'}]}
        with self.assertRaises(ValueError):calc('limitation',p)
    def test_docx_adapter(self):
        from docx import Document
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);d=Document();d.add_paragraph('Synthetic contract');table=d.add_table(rows=1,cols=2);table.cell(0,0).text='hours';table.cell(0,1).text='445';d.save(p/'a.docx')
            r=inventory(p,[{'path':'a.docx','required':True,'origin':'test'}]);u=r['documents'][0]['units'];self.assertEqual(u[0]['text'],'Synthetic contract');self.assertEqual(u[1]['tables'],[['hours','445']]);self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_xlsx_adapter(self):
        import openpyxl
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);w=openpyxl.Workbook();w.active.append(['hours',445,'=B1*3000']);w.save(p/'a.xlsx');w.close()
            r=inventory(p,[{'path':'a.xlsx','required':True,'origin':'test'}]);self.assertEqual(r['documents'][0]['units'][0]['tables'],[['hours','445','=B1*3000']]);self.assertEqual(ea(r)['status'],'BLOCKED')
    def test_preflight(self):
        from quality_preflight import run
        e={'documents':[],'facts':[],'conflicts':[]};r=ResearchTests().reg();c={'mode':'reduction333','legal_basis_refs':['MISSING'],'assumptions':['synthetic'],'parameters':{'source':'test','calculated':'100','claimed':'50','awarded':'25'}}
        a=run(e,r,[c]);self.assertEqual(a['status'],'REVIEW_REQUIRED');self.assertTrue(a['issues'])
