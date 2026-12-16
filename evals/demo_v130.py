"""End-to-end synthetic smoke test. Never uses private case files."""
import sys,tempfile,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from evidence_engine import inventory,audit
from evidence_compare import compare
from legal_calculators import calculate
from research_registry import audit as research

def run():
    with tempfile.TemporaryDirectory() as t:
        p=Path(t);(p/'report.txt').write_text('Synthetic report: 445 hours',encoding='utf-8');(p/'invoice.txt').write_text('Synthetic invoice: 445 hours, 1 335 000 руб.',encoding='utf-8');manifest=[{'path':x,'required':True,'origin':'synthetic'} for x in ('report.txt','invoice.txt','missing.pdf')]
        reg=inventory(p,manifest)
        for d in reg['documents']:
            for u in d['units']:u['review']='VERIFIED'
        reg['facts']=[{'id':'F1','status':'SUPPORTED','material':True,'refs':[{'document':x,'locator':'line:1','quote':'445 hours'} for x in ['E0001','E0002']]}]
        e=audit(reg);assert e['status']=='BLOCKED'
        example=Path(__file__).resolve().parents[1]/'assets/research-registry.example.json';r=research(json.loads(example.read_text()));assert r['status']=='BLOCKED'
        c=calculate({'mode':'losses','legal_basis_refs':['SYNTHETIC'],'assumptions':['synthetic arithmetic only'],'parameters':{'items':[{'id':'hours','quantity':'445','unit_price':'3000','source':'F1'}]}});assert c['result']['total']=='1335000.00'
        result={'evidence':e,'research':r,'calculation':c,'overall':'REVIEW_REQUIRED','expected':'Missing evidence and unverified law block delivery even when arithmetic is correct.'}
        return result
if __name__=='__main__':print(json.dumps(run(),ensure_ascii=False,indent=2))
