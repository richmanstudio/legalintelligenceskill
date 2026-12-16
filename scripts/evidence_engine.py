#!/usr/bin/env python3
"""Local, read-only inventory/extraction. Text availability is not legal review."""
import argparse, hashlib, json, re, stat, zipfile
from pathlib import Path
from datetime import date
import xml.etree.ElementTree as ET
MAX_FILE=100*1024*1024
MAX_PAGES=2000
W='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'

def sha(b): return hashlib.sha256(b).hexdigest()
def unit(locator,text,visual=False,tables=None):
    return {'locator':locator,'text':text,'sha256':sha(text.encode()),'review':'PENDING','visual_required':visual,'tables':tables or [],'candidates':candidates(text)}
def extract(path):
    s=path.suffix.lower()
    if s=='.pdf':
        import fitz
        with fitz.open(path) as doc:
            if doc.needs_pass: raise ValueError('encrypted PDF')
            if len(doc)>MAX_PAGES: raise ValueError('page limit')
            # Even born-digital PDFs may contain signatures/tables/images; every page needs visual review.
            return [unit(f'page:{i+1}',p.get_text(sort=True),True) for i,p in enumerate(doc)]
    if s=='.docx':
        with zipfile.ZipFile(path) as z:
            if sum(x.file_size for x in z.infolist())>MAX_FILE: raise ValueError('expanded OOXML limit')
            root=ET.fromstring(z.read('word/document.xml')); body=root.find(W+'body'); out=[]
            for i,node in enumerate(body):
                if node.tag==W+'p': out.append(unit(f'body:{i+1}', ''.join(t.text or '' for t in node.iter(W+'t')), True))
                elif node.tag==W+'tbl':
                    rows=[[''.join(t.text or '' for t in c.iter(W+'t')) for c in r.findall(W+'tc')] for r in node.findall(W+'tr')]
                    out.append(unit(f'body:{i+1}', '\n'.join('\t'.join(r) for r in rows), True,rows))
            # Headers, footers, footnotes, comments, tracked changes and embedded media are not certified by body extraction.
            for n in z.namelist():
                if re.fullmatch(r'word/(header\d+|footer\d+|footnotes|endnotes|comments)\.xml',n):
                    r=ET.fromstring(z.read(n));out.append(unit(n,'\n'.join(''.join(t.text or '' for t in p.iter(W+'t')) for p in r.iter(W+'p')),True))
            return out or [unit('body:empty','',True)]
    if s in ('.txt','.md','.csv','.json'): return [unit('line:'+str(i+1),t) for i,t in enumerate(path.read_text(encoding='utf-8-sig').splitlines())] or [unit('line:1','')]
    if s in ('.png','.jpg','.jpeg','.tif','.tiff','.webp'): return [unit('image:1','',True)]
    if s=='.xlsx':
        import openpyxl
        with zipfile.ZipFile(path) as z:
            if sum(x.file_size for x in z.infolist())>MAX_FILE: raise ValueError('expanded OOXML limit')
        wb=openpyxl.load_workbook(path,read_only=True,data_only=False,keep_links=False)
        try:
            out=[]
            for ws in wb:
                if (ws.max_row or 0)*(ws.max_column or 0)>200000: raise ValueError('sheet size limit')
                for i,row in enumerate(ws.iter_rows(values_only=True),1):
                    vals=['' if v is None else str(v) for v in row];out.append(unit(f'sheet:{ws.title}:row:{i}','\t'.join(vals),True,[vals]))
            return out
        finally: wb.close()
    raise ValueError('unsupported format: inspect with authorised viewer; no automatic conversion')

def inventory(root,expected):
    root=Path(root).resolve(); docs=[]; hashes={}; seen=set()
    if not isinstance(expected,list) or not expected: raise ValueError('nonempty expected attachment manifest required')
    for i,item in enumerate(expected,1):
        name=item['path']; path=root/name; id=f'E{i:04d}'; entry={'id':id,'path':name,'required':item['required'],'origin':item['origin'],'version':item.get('version','unknown'),'status':'MISSING','units':[]}
        if not isinstance(item['required'],bool) or not isinstance(name,str) or not isinstance(item['origin'],str): raise ValueError('invalid manifest')
        if name in seen: raise ValueError('duplicate manifest path')
        seen.add(name)
        try:
            if Path(name).is_absolute() or '..' in Path(name).parts or not path.resolve().is_relative_to(root) or any(p.is_symlink() for p in [path,*path.parents] if p!=root and p.is_relative_to(root)): raise ValueError('unsafe path')
            if not path.exists(): docs.append(entry);continue
            if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size>MAX_FILE: raise ValueError('not a regular file or size limit')
            h=sha(path.read_bytes());entry['sha256']=h
            if h in hashes: entry.update(status='DUPLICATE',duplicate_of=hashes[h]);docs.append(entry);continue
            entry['units']=extract(path);entry['status']='EXTRACTED';hashes[h]=id
        except Exception as e: entry.update(status='BLOCKED',error=str(e))
        docs.append(entry)
    return {'documents':docs,'facts':[],'conflicts':[],'review_note':'Private local output. EXTRACTED is not REVIEWED.'}

def candidates(text):
    # Candidates only, never inferred facts. Locale ambiguous numbers must be reviewed.
    return {'dates':re.findall(r'(?<!\d)\d{2}[./]\d{2}[./]\d{4}(?!\d)',text),'money':re.findall(r'(?<!\d)\d[\d \u00a0]*(?:[,.]\d{1,2})?\s*(?:руб\.?|₽)',text,flags=re.I)}

def audit(reg):
    issues=[];docs={d['id']:d for d in reg['documents']};locs={}
    if not docs or len(docs)!=len(reg['documents']): issues.append('empty or duplicate document IDs')
    for id,d in docs.items():
        if d['status']=='DUPLICATE':
            other=docs.get(d.get('duplicate_of'),{});valid=bool(d.get('sha256') and d['sha256']==other.get('sha256') and other.get('status')=='EXTRACTED' and other.get('units') and all(u.get('review')=='VERIFIED' and (not u.get('visual_required') or u.get('visual_verified') is True) for u in other['units']))
            if not valid and d['required']: issues.append(f'{id}: duplicate original not verified')
        elif d['required'] and (d['status']!='EXTRACTED' or not d['units']): issues.append(f'{id}: missing/unreadable required material')
        for u in d['units']:
            k=(id,u['locator']);
            if k in locs: issues.append(f'{id}: duplicate locator')
            locs[k]=u
            if d['required'] and (u.get('review')!='VERIFIED' or (u['visual_required'] and u.get('visual_verified') is not True)): issues.append(f'{id}/{u["locator"]}: review incomplete')
            if sha(u['text'].encode())!=u['sha256']: issues.append(f'{id}/{u["locator"]}: text hash mismatch')
    if not any(d.get('required') for d in docs.values()): issues.append('no required evidence declared')
    if not reg.get('facts'): issues.append('no reviewed fact matrix')
    ids=set()
    for f in reg.get('facts',[]):
        if not f.get('id') or f['id'] in ids: issues.append('missing/duplicate fact ID')
        ids.add(f.get('id'))
        if f.get('status') not in ('SUPPORTED','DISPUTED','ALLEGED','UNKNOWN'): issues.append(f'{f.get("id")}: invalid fact status')
        if f.get('material') is True and f.get('status')!='SUPPORTED': issues.append(f'{f.get("id")}: material fact not established')
        if f.get('status')!='UNKNOWN' and not f.get('refs'): issues.append(f'{f.get("id")}: no provenance')
        for r in f.get('refs',[]):
            u=locs.get((r['document'],r['locator'])); quote=r.get('quote','')
            if not u or u.get('review')!='VERIFIED' or (u.get('visual_required') and u.get('visual_verified') is not True) or not quote or (quote not in u['text'] and not (u.get('visual_verified') is True and quote in u.get('visual_transcription',''))): issues.append(f'{f.get("id")}: invalid/unverified locator or excerpt')
    for c in reg.get('conflicts',[]):
        if c.get('material') and (c.get('status')!='RESOLVED' or not c.get('reason') or not c.get('fact_ids') or not set(c['fact_ids'])<=ids): issues.append(f'{c.get("id")}: unresolved material conflict')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'warning':'Human/model source review required; no authenticity or completeness guarantee.'}

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('inventory');a.add_argument('root');a.add_argument('manifest');a=sub.add_parser('audit');a.add_argument('registry');a=sub.add_parser('render-page');a.add_argument('pdf');a.add_argument('page',type=int);a.add_argument('output');args=p.parse_args()
    if args.cmd=='inventory': result=inventory(args.root,json.loads(Path(args.manifest).read_text(encoding='utf-8')))
    elif args.cmd=='audit': result=audit(json.loads(Path(args.registry).read_text(encoding='utf-8')))
    else:
        import fitz
        with fitz.open(args.pdf) as d:
            if not 1<=args.page<=len(d): raise ValueError('page out of range')
            d[args.page-1].get_pixmap(dpi=180).save(args.output)
        return
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__': main()
