#!/usr/bin/env python3
"""Local boundary checks; not encryption, sandboxing or a malware scanner."""
import argparse, hashlib, json, os, re, stat, zipfile
from pathlib import Path, PurePosixPath
MAX_BYTES=64*1024*1024
MAX_FILES=2000
MAX_EXPANDED=128*1024*1024
PRIVATE_PARTS={'private','cases','output','client','clients','inbox','attachments','secrets','credentials','workspace'}
BLOCKED_SUFFIXES={'.db','.sqlite','.sqlite3','.pdf','.doc','.docx','.xls','.xlsx','.eml','.msg','.pem','.key','.pfx','.p12','.zip','.png','.jpg','.jpeg','.7z','.rar'}
SECRET_PATTERNS=[re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),re.compile(r'\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|sk-proj-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b')]

def safe_file(root, name, maximum=MAX_BYTES):
    root=Path(root).absolute()
    if root.is_symlink() or not root.is_dir():raise ValueError('invalid root')
    if not isinstance(name,str) or not name or '\\' in name or '\x00' in name:raise ValueError('invalid path')
    parts=name.split('/')
    if any(p in ('','.','..') for p in parts) or ':' in parts[0]:raise ValueError('unsafe path')
    path=root.joinpath(*parts)
    if any(p.is_symlink() for p in [path,*path.parents] if p!=root and p.is_relative_to(root)):raise ValueError('symlink denied')
    if not path.resolve().is_relative_to(root.resolve()):raise ValueError('outside workspace')
    st=path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size>maximum:raise ValueError('not regular or exceeds limit')
    return path

def digest_file(root,name):
    path=safe_file(root,name); h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
    return h.hexdigest()

def archive_check(path):
    """Inspect only; do not extract, execute or fetch anything."""
    with zipfile.ZipFile(path) as z:
        entries=z.infolist();total=0;names=set()
        if len(entries)>MAX_FILES:raise ValueError('archive entry limit')
        for e in entries:
            name=e.filename.rstrip('/'); parts=name.split('/')
            if not name or any(x in ('','.','..') for x in parts) or '\\' in name or ':' in parts[0]:raise ValueError('unsafe archive entry')
            key=name.casefold()
            if key in names:raise ValueError('duplicate archive path')
            names.add(key); mode=e.external_attr>>16
            if stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('archive special file')
            if e.flag_bits&1:raise ValueError('encrypted archive')
            total+=e.file_size
            if total>MAX_EXPANDED or e.file_size>MAX_BYTES or (e.file_size>1024*1024 and e.file_size>200*max(1,e.compress_size)):raise ValueError('archive expansion limit')
        return {'entries':len(entries),'expanded_bytes':total,'status':'STRUCTURAL_PASS'}

def release_audit(root,paths):
    issues=[]
    if not paths or len(paths)!=len(set(paths)):issues.append('empty or duplicate release manifest')
    for name in paths:
        try:
            p=safe_file(root,name);parts=[x.casefold() for x in PurePosixPath(name).parts];base=parts[-1]
            if set(parts)&PRIVATE_PARTS or base.startswith('.env') or '.local.' in base or p.suffix.lower() in BLOCKED_SUFFIXES:raise ValueError('private/binary file denied')
            if p.stat().st_size>1024*1024:raise ValueError('unexpected large release file')
            s=p.read_text(encoding='utf-8')
            if any(x.search(s) for x in SECRET_PATTERNS):raise ValueError('credential-like content')
        except (ValueError,OSError,UnicodeError) as e:issues.append(f'{name}: {e}')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'warning':'Heuristic only; manual confidential-data review required.'}

def public_query(text,private_terms):
    """Explicit substitution, not automatic anonymization or authority to transmit."""
    if not isinstance(text,str) or not text.strip() or not isinstance(private_terms,list):raise ValueError('invalid query')
    for term in sorted(private_terms,key=len,reverse=True):
        if not isinstance(term,str) or not term.strip():raise ValueError('invalid private term')
        text=re.sub(re.escape(term),'[REDACTED]',text,flags=re.I)
    text=re.sub(r'\b[\w.+-]+@[\w.-]+\.[A-Za-zА-Яа-я]{2,}\b','[EMAIL]',text)
    text=re.sub(r'(?<!\d)\+?\d[\d ()-]{8,}\d(?!\d)','[IDENTIFIER]',text)
    return {'query':text,'status':'MANUAL_REVIEW_REQUIRED','warning':'Names, case IDs and indirect identifiers may remain.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True);a=sub.add_parser('release');a.add_argument('root');a.add_argument('manifest');a=sub.add_parser('archive');a.add_argument('archive');a=sub.add_parser('query');a.add_argument('input');args=p.parse_args()
    if args.cmd=='release':r=release_audit(args.root,Path(args.manifest).read_text().splitlines())
    elif args.cmd=='archive':r=archive_check(args.archive)
    else:r=public_query(**json.loads(Path(args.input).read_text()))
    print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(1 if r['status']=='BLOCKED' else 0)
