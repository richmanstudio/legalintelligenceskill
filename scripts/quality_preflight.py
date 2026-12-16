#!/usr/bin/env python3
"""Combine structural checks. Never grants legal or filing approval."""
import argparse,json
from pathlib import Path
from evidence_engine import audit as evidence_audit
from research_registry import audit as research_audit
from legal_calculators import calculate

def run(evidence,research,calculations):
    e=evidence_audit(evidence);r=research_audit(research);out=[];issues=[]
    refs={s['id'] for s in research.get('sources',[]) if s.get('status')=='VERIFIED' and s.get('kind')=='law'}
    for i,c in enumerate(calculations,1):
        if not set(c.get('legal_basis_refs',[]))<=refs:issues.append(f'calculation {i}: unknown or unverified legal basis')
        try:out.append(calculate(c))
        except (ValueError,TypeError,KeyError,OverflowError) as ex:issues.append(f'calculation {i}: {ex}')
    return {'status':'REVIEW_REQUIRED' if e['status']!='STRUCTURAL_PASS' or r['status']!='STRUCTURAL_PASS' or issues else 'STRUCTURAL_PASS_REQUIRES_SUBSTANTIVE_REVIEW','evidence':e,'research':r,'calculations':out,'issues':issues,'warning':'No automatic legal PASS, approval, or delivery. Verify inputs, sources, independent arithmetic and all G1–G20 checks.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('evidence');p.add_argument('research');p.add_argument('calculations');a=p.parse_args();print(json.dumps(run(*(json.loads(Path(v).read_text(encoding='utf-8')) for v in [a.evidence,a.research,a.calculations])),ensure_ascii=False,indent=2))
