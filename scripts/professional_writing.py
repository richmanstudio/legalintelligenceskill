#!/usr/bin/env python3
"""Review actual document text and provenance; no automated finding of legal truth."""
import argparse,json,re,zipfile
from pathlib import Path
from evidence_engine import extract
from secure_workspace import safe_file,digest_file,archive_check
from review_pipeline import identity,required_string,hash_json
from collections import Counter

PLACEHOLDER=re.compile(r'\[\s*(?:УТОЧНИТЬ|ВСТАВИТЬ|TODO|TBD|ФИО|ДАТА|СУММА)\b|\{\{|\b(?:TODO|TBD)\b',re.I)
INTERNAL=re.compile(r'\b(?:G1[0-9]|G20|REVIEW_REQUIRED|STRUCTURAL_PASS|PROMPT)\b|как (?:языковая модель|искусственный интеллект)',re.I)
NUMBER=re.compile(r'(?<!\w)\d+(?:[.,:/-]\d+)*')
KINDS={'FACT','LAW','APPLICATION','RELIEF','PROCEDURE','STRUCTURAL','CALCULATION','ALLEGATION'}
def read_units(root,name):
    p=safe_file(root,name)
    if p.suffix.lower() not in ('.docx','.pdf','.txt','.md'):raise ValueError('unsupported final document')
    if p.suffix.lower()=='.docx':archive_check(p)
    return extract(p)

def scan(root,name):
    p=safe_file(root,name);units=read_units(root,name);issues=[];warnings=[]
    if p.suffix.lower()=='.docx':
        import xml.etree.ElementTree as ET
        w='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        with zipfile.ZipFile(p) as z:
            names=z.namelist()
            if any(n.startswith('word/comments') or n.startswith('word/embeddings/') or n.endswith('vbaProject.bin') for n in names):issues.append('comments, embedded objects or macros present')
            for n in names:
                if n.startswith('word/') and n.endswith('.xml'):
                    x=ET.fromstring(z.read(n))
                    if any(e.tag in {w+'ins',w+'del',w+'moveFrom',w+'moveTo',w+'vanish'} for e in x.iter()):issues.append('revision or hidden text: '+n)
                if n.endswith('.rels'):
                    if any(e.get('TargetMode')=='External' and not e.get('Type','').endswith('/hyperlink') for e in ET.fromstring(z.read(n))):issues.append('external non-hyperlink relationship')
    counts=Counter()
    for u in units:
        t=u['text'];loc=u['locator']
        if PLACEHOLDER.search(t):issues.append(loc+': unresolved placeholder')
        if INTERNAL.search(t):issues.append(loc+': internal marker')
        if len(t.split())>180:warnings.append(loc+': long text unit; review readability')
        if len(t.strip())>100:counts[' '.join(t.split()).casefold()]+=1
    if not any(u['text'].strip() for u in units):issues.append('no readable document text')
    if any(n>1 for n in counts.values()):warnings.append('repeated long text; check unnecessary repetition')
    return {'units':units,'issues':issues,'warnings':warnings}

def audit(record,evidence,research,graph,strategy,calculations,packet,root):
    ctx=identity(packet['context']);name=packet['artifact_path'];issues=[]
    if record.get('context')!=ctx or digest_file(root,name)!=ctx['artifact_sha256']:issues.append('final revision mismatch')
    if record.get('input_hashes')!={k:hash_json(v) for k,v in [('evidence',evidence),('research',research),('reasoning',graph),('strategy',strategy),('calculations',calculations)]}:issues.append('stale writing inputs')
    if record.get('audience') not in ('COURT','LAWYER','CLIENT','COUNTERPARTY','AUTHORITY'):issues.append('unknown audience')
    for k in ('purpose','style_reason','reviewer','relief_check','layout_check'):
        if not required_string(record.get(k)):issues.append('missing '+k)
    s=scan(root,name);issues.extend(s['issues']);units={u['locator']:u for u in s['units']}
    facts={x['id']:x for x in evidence['facts']};sources={x['id']:x for x in research['sources']};req={x['id']:x for x in graph['requirements']}
    seen=set();covered=set();reliefs=0
    for a in record.get('units',[]):
        loc=a.get('locator');u=units.get(loc);err=[]
        if loc in seen or not u:issues.append('duplicate/unknown text unit '+str(loc));continue
        seen.add(loc)
        if a.get('text_sha256')!=u['sha256']:err.append('text unit changed')
        if not required_string(a.get('assessment')) or a.get('reviewed') is not True:err.append('unit not reviewed')
        if u.get('visual_required') and a.get('visual_verified') is not True:err.append('visual check missing')
        kind=a.get('kind')
        if kind not in KINDS:err.append('unknown text classification')
        fid=a.get('fact_ids',[]);sid=a.get('source_ids',[]);rid=a.get('requirement_ids',[]);cid=a.get('calculation_indices',[])
        if not all(isinstance(v,list) for v in (fid,sid,rid,cid)):raise ValueError('links must be arrays')
        if any(x not in facts for x in fid):err.append('unknown fact')
        if any(sources.get(x,{}).get('status')!='VERIFIED' for x in sid):err.append('unverified authority')
        if any(x not in req for x in rid):err.append('unknown requirement')
        if any(type(x) is not int or not 0<=x<len(calculations) for x in cid):err.append('unknown calculation')
        if kind in ('FACT','APPLICATION') and (not fid or any(facts.get(x,{}).get('status')!='SUPPORTED' for x in fid)):err.append('unsupported factual assertion')
        if kind=='ALLEGATION' and (not fid or not required_string(a.get('attribution'))):err.append('allegation not attributed')
        if kind in ('LAW','APPLICATION','PROCEDURE','RELIEF') and not sid:err.append('legal basis missing')
        if kind=='CALCULATION' and not cid:err.append('calculation link missing')
        if kind in ('APPLICATION','RELIEF') and not rid:err.append('element links missing')
        if kind=='RELIEF':reliefs+=1
        if kind in ('APPLICATION','RELIEF','FACT','LAW','CALCULATION'):covered.update(rid)
        # Each numeric occurrence is checked by the reviewer, including dates, sums and identifiers.
        tokens=NUMBER.findall(u['text'])
        checks=a.get('numbers',[])
        if not isinstance(checks,list) or [c.get('literal') for c in checks]!=tokens:err.append('numeric token coverage mismatch')
        else:
            for c in checks:
                if c.get('kind') not in ('FACT','LAW','CALCULATION','STRUCTURAL') or not required_string(c.get('basis')):err.append('numeric basis missing')
                if c.get('kind')=='FACT' and c.get('ref') not in fid:err.append('numeric fact not linked')
                if c.get('kind')=='LAW' and c.get('ref') not in sid:err.append('numeric law not linked')
                if c.get('kind')=='CALCULATION' and c.get('ref') not in cid:err.append('numeric calculation not linked')
        issues.extend(str(loc)+': '+x for x in err)
    if seen!=set(units):issues.append('not all document units reviewed')
    if any(r.get('material') is True and id not in covered for id,r in req.items()):issues.append('material element absent from draft mapping')
    if record.get('audience') in ('COURT','AUTHORITY','COUNTERPARTY') and not reliefs:issues.append('no mapped requested relief')
    if record.get('finalization')!='CHECKED':issues.append('document finalization not checked')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'warnings':s['warnings'],'reviewed_units':len(seen),'total_units':len(units),'warning':'Recorded provenance and editorial checks only; semantic correctness requires professional review.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('document');a=p.parse_args()
    print(json.dumps(scan(a.root,a.document),ensure_ascii=False,indent=2))
