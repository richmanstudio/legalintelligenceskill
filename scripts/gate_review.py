#!/usr/bin/env python3
"""G1–G20 evidence-bound release control. Attestations are not proof of legal truth."""
import argparse, hashlib, hmac, json
from pathlib import Path
from review_pipeline import identity,hash_json,required_string,is_sha,audit as pipeline_audit
from secure_workspace import digest_file,safe_file
from quality_preflight import run as preflight
from knowledge_preflight import run as knowledge_preflight
from strategy_preflight import run as strategy_preflight
from editorial_preflight import run as editorial_preflight
GATES={
 'G1':'scope','G2':'evidence','G3':'law','G4':'practice','G5':'logic','G6':'math','G7':'procedure','G8':'artifact','G9':'privacy',
 'G10':'attachments','G11':'traceability','G12':'conflicts','G13':'adverse_practice','G14':'client_interest','G15':'burden','G16':'deadlines','G17':'double_count','G18':'profile','G19':'independent_review','G20':'final_bundle'}
NA={'G4','G6','G13','G16','G17','G18'}
STRUCT={'G2':'evidence','G3':'research','G4':'research','G6':'calculations','G10':'evidence','G11':'evidence','G12':'evidence','G13':'research','G17':'calculations'}
def audit(packet,root):
    ctx=identity(packet['context']);issues=[];seen=set();gates=packet.get('gates',[])
    try:
        if digest_file(root,packet['artifact_path'])!=ctx['artifact_sha256']:issues.append('final artifact hash mismatch')
    except (OSError,ValueError,KeyError,TypeError):issues.append('missing/unsafe final artifact')
    checks={}; original_hashes=[]
    try:
        bundle=packet['bundle'];paths=set()
        if not isinstance(bundle,list) or not bundle:raise ValueError('empty bundle')
        for entry in bundle:
            name=entry['path']
            if name in paths or digest_file(root,name)!=entry['sha256']:raise ValueError('bundle mismatch')
            paths.add(name)
        if packet['artifact_path'] not in paths:raise ValueError('final artifact absent from bundle')
    except (ValueError,TypeError,OSError,KeyError):issues.append('missing/invalid final bundle')
    try:
        registry=packet['registries']; payload={}
        for k in ('evidence','research','calculations'):
            r=registry[k]
            if digest_file(root,r['path'])!=r['sha256']:raise ValueError('registry hash mismatch')
            payload[k]=json.loads(safe_file(root,r['path']).read_text())
        for doc in payload['evidence']['documents']:
            if doc['required'] or doc['status'] in ('EXTRACTED','DUPLICATE'):
                if digest_file(root,doc['path'])!=doc.get('sha256'):raise ValueError('original evidence hash mismatch')
                original_hashes.append(doc['sha256'])
        if not isinstance(payload['calculations'],list):raise ValueError('calculations must be a list')
        report=preflight(payload['evidence'],payload['research'],payload['calculations'])
        issues.extend(knowledge_preflight(packet,root,payload))
        issues.extend(strategy_preflight(packet,root,payload))
        issues.extend(editorial_preflight(packet,root,payload))
        checks={'evidence':report['evidence']['status']=='STRUCTURAL_PASS','research':report['research']['status']=='STRUCTURAL_PASS','calculations':not report['issues'] and bool(payload['calculations']) and len(report['calculations'])==len(payload['calculations'])}
        if not checks['evidence'] or not checks['research'] or report['issues']:issues.append('structural preflight blocked')
    except (ValueError,TypeError,OSError,KeyError,AttributeError):issues.append('missing/invalid bound registries')
    pipeline=pipeline_audit(ctx,packet.get('roles',[]),root)
    if pipeline['status']!='STRUCTURAL_PASS':issues.append('role pipeline incomplete')
    if not pipeline['human_review_recorded']:issues.append('separate human review not recorded')
    for g in gates:
        gid=g.get('id');err=[]
        if gid not in GATES:issues.append('unknown gate');continue
        if gid in seen:issues.append(gid+': duplicate gate');continue
        seen.add(gid);status=g.get('status')
        if any(g.get(k)!=v for k,v in ctx.items()):err.append('case/revision mismatch')
        if status not in ('PASS','N/A'):err.append('not passed')
        if not required_string(g.get('reviewer')) or not required_string(g.get('reason')):err.append('missing reviewer or reasoning')
        if status=='N/A' and gid not in NA:err.append('mandatory gate cannot be N/A')
        if status=='N/A' and gid in ('G6','G17') and checks.get('calculations'):err.append('calculation registry exists; review required')
        if status=='PASS' and gid in STRUCT:
            # Structured reports must be referenced and verified by a reviewer; not a legal certification.
            if g.get('structural_check')!=STRUCT[gid] or not checks.get(STRUCT[gid]):err.append('structural check missing/failed')
        if gid=='G19' and (not pipeline['human_review_recorded'] or g.get('reviewer')!=next((r['actor'] for r in packet.get('roles',[]) if r.get('role')=='judicial'),None)):err.append('independent reviewer mismatch')
        refs=g.get('evidence',[])
        if not isinstance(refs,list) or not refs:err.append('no evidence artifacts')
        else:
            for r in refs:
                try:
                    if not required_string(r.get('locator')) or digest_file(root,r['path'])!=r['sha256']:err.append('invalid reference')
                except (KeyError,ValueError,OSError,TypeError):err.append('missing/unsafe reference')
        issues.extend(gid+': '+e for e in err)
    issues.extend(g+': absent' for g in GATES if g not in seen)
    return {'status':'REVIEW_REQUIRED' if issues else 'ELIGIBLE_FOR_HUMAN_APPROVAL','issues':issues,'packet_sha256':hash_json(packet),'context':ctx,'original_hashes':sorted(set(original_hashes)),'warning':'No filing or sending approval. Verify all recorded judgments and authority.'}
def make_attestation(packet,root,reviewer,key):
    result=audit(packet,root)
    if result['issues'] or not required_string(reviewer) or reviewer!=next((g['reviewer'] for g in packet['gates'] if g['id']=='G19'),None):raise ValueError('complete independent review required')
    if not isinstance(key,bytes) or len(key)<32:raise ValueError('private review key must be at least 32 bytes')
    payload={**result['context'],'packet_sha256':result['packet_sha256'],'reviewer':reviewer,'purpose':'LAWYER_APPROVAL'}
    return {**payload,'mac':hmac.new(key,hash_json(payload).encode(),hashlib.sha256).hexdigest()}
def verify_attestation(packet,root,attestation,key):
    try:
        expected=make_attestation(packet,root,attestation['reviewer'],key)
        return set(expected)==set(attestation) and all(expected[k]==attestation[k] for k in expected if k!='mac') and hmac.compare_digest(expected['mac'],attestation['mac'])
    except (KeyError,ValueError,TypeError,OSError):return False
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('packet');a=p.parse_args();r=audit(json.loads(Path(a.packet).read_text()),a.root);print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(1 if r['issues'] else 0)
