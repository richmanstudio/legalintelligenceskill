#!/usr/bin/env python3
"""Integrated private workflow. No external API, automatic sending or legal certification."""
import argparse, hashlib, json
from pathlib import Path
from case_registry import Registry
from gate_review import audit
from review_pipeline import next_jobs, hash_json
from secure_workspace import safe_file, MAX_BYTES

def inspect(reg, task_id, packet, root):
    """Report actionable blockers for the current registry revision."""
    task=reg.task(task_id)
    problems=[]
    if task['state'] in ('SEND_PENDING','SEND_UNCERTAIN'):
        problems.append('Reconcile provider delivery before further work')
    try:
        ctx=packet['context']
        if (ctx['case_id'],ctx['task_id'],ctx['revision'])!=(task['case_id'],task_id,task['revision']):
            raise ValueError('packet does not belong to current task revision')
        rev=reg.db.execute('SELECT digest,filename FROM revisions WHERE task_id=? AND version=?',(task_id,task['revision'])).fetchone()
        if not rev or ctx['artifact_sha256']!=rev[0] or Path(packet['artifact_path']).name!=rev[1]:
            raise ValueError('registered artifact mismatch')
        report=audit(packet,root)
        problems.extend(report['issues'])
        required=[a for a in reg.audit(task_id)['attachments'] if a['required']]
        for a in required:
            if a['status']!='REVIEWED' or a['digest'] not in report['original_hashes']:
                problems.append('Required attachment not reviewed or absent from packet: '+a['attachment_id'])
        jobs=next_jobs(ctx,packet.get('roles',[]),root)
    except (ValueError,TypeError,KeyError,OSError,AttributeError,IndexError):
        return {'status':'REVIEW_REQUIRED','task_state':task['state'],'issues':['Invalid or mismatched review packet',*problems],'next_roles':[]}
    return {'status':'REVIEW_REQUIRED' if problems else 'ELIGIBLE_FOR_HUMAN_APPROVAL',
            'task_state':task['state'],'issues':problems,'next_roles':[j['role'] for j in jobs],
            'packet_sha256':report['packet_sha256'],'warning':'Structural report only; no permission to send.'}

def delivery_bytes(reg,root,reservation):
    """Read the exact approved attachment bytes; caller must send THESE bytes, not reopen paths."""
    if reservation.get('status')!='RESERVED_NOT_SENT' or reservation!=reg.delivery_manifest(reservation.get('task')):raise ValueError('stored active reservation required')
    manifest=reservation['bundle']
    if not isinstance(manifest,list) or not manifest or hash_json(manifest)!=reservation['bundle_sha256']:
        raise ValueError('invalid reservation manifest')
    if len({Path(x['path']).name.casefold() for x in manifest})!=len(manifest):
        raise ValueError('ambiguous attachment names')
    output=[];total=0
    for entry in manifest:
        p=safe_file(root,entry['path'])
        with p.open('rb') as stream:data=stream.read(MAX_BYTES+1)
        total+=len(data)
        if total>MAX_BYTES or hashlib.sha256(data).hexdigest()!=entry['sha256']:
            raise ValueError('approved bytes changed or total size exceeded')
        output.append((p.name,data))
    return output

def reserve(reg,task_id,root,packet,attestation,key,recipient,authorization):
    """Reserve only after full revalidation; never call a mail provider."""
    if reg.allow_legacy:raise ValueError('legacy registry not permitted')
    if inspect(reg,task_id,packet,root)['status']!='ELIGIBLE_FOR_HUMAN_APPROVAL':
        raise ValueError('review packet blocked')
    reservation=reg.prepare_delivery(task_id,recipient,authorization,packet['context']['artifact_sha256'],
                                     packet=packet,root=root,attestation=attestation,key=key)
    try: delivery_bytes(reg,root,reservation)
    except (ValueError,OSError,TypeError,KeyError):
        reg.delivery_result(task_id)
        raise ValueError('delivery bytes invalid; reconcile reservation; do not retry')
    return reservation

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('db');p.add_argument('root');p.add_argument('packet');p.add_argument('task')
    a=p.parse_args()
    reg=Registry(a.db)
    try:
        out=inspect(reg,a.task,json.loads(Path(a.packet).read_text(encoding='utf-8')),a.root)
        print(json.dumps(out,ensure_ascii=False,indent=2))
        return 1 if out['issues'] else 0
    finally:reg.close()

if __name__=='__main__':raise SystemExit(main())
