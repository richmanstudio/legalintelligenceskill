#!/usr/bin/env python3
"""Adversarial review on the final revision. No fabricated independence or court predictions."""
from review_pipeline import identity,required_string,hash_json
from professional_writing import read_units
from secure_workspace import digest_file
CATEGORIES=('facts','law','practice','procedure','remedy','calculations','opposition','privacy','document','scope')
def audit(report,writing,packet,root):
    ctx=identity(packet['context']);issues=[]
    if report.get('context')!=ctx or report.get('writing_sha256')!=hash_json(writing):issues.append('red team stale')
    writer=next((x for x in packet.get('roles',[]) if x.get('role')=='writer'),{})
    if report.get('mode') not in ('HUMAN','EXTERNAL_AGENT','SELF') or not required_string(report.get('reviewer')) or not required_string(report.get('run_id')):issues.append('review metadata missing')
    if report.get('mode')=='SELF':issues.append('independent red-team execution not recorded')
    elif not required_string(report.get('execution_receipt')) or report.get('reviewer')==writer.get('actor') or report.get('run_id')==writer.get('run_id'):issues.append('separate reviewer/receipt required')
    units={u['locator']:u for u in read_units(root,packet['artifact_path'])}
    checks={};findings={}
    for c in report.get('checks',[]):
        cat=c.get('category')
        if cat not in CATEGORIES or cat in checks:issues.append('unknown/duplicate challenge category');continue
        checks[cat]=c
        for k in ('challenge','method','result'):
            if not required_string(c.get(k)):issues.append(cat+': missing '+k)
        if c.get('status') not in ('NO_DEFECT_FOUND','FINDINGS'):issues.append(cat+': challenge incomplete')
        fs=c.get('findings',[])
        if (c.get('status')=='FINDINGS')!=bool(fs):issues.append(cat+': finding state mismatch')
        for f in fs:
            id=f.get('id')
            if not required_string(id) or id in findings:issues.append('duplicate finding');continue
            findings[id]=f
            if f.get('severity') not in ('CRITICAL','MATERIAL','MINOR'):issues.append(id+': invalid severity')
            for k in ('defect','impact','required_fix'):
                if not required_string(f.get(k)):issues.append(id+': missing '+k)
            try:
                b=f['before']
                if digest_file(root,b['path'])!=b['sha256']:raise ValueError('baseline changed')
                u=next(x for x in read_units(root,b['path']) if x['locator']==b['locator'])
                if not required_string(b.get('quote')) or b['quote'] not in u['text']:raise ValueError('baseline quote absent')
            except (ValueError,OSError,KeyError,StopIteration,TypeError):issues.append(id+': baseline not verified')
    if set(checks)!=set(CATEGORIES):issues.append('missing challenge categories')
    done=set()
    for r in report.get('resolutions',[]):
        id=r.get('finding_id');f=findings.get(id)
        if not f or id in done:issues.append('unknown/duplicate resolution');continue
        done.add(id);status=r.get('status')
        if not required_string(r.get('reason')) or not required_string(r.get('verification')):issues.append(id+': no verification reasoning')
        if f.get('severity') in ('MATERIAL','CRITICAL') and status!='FIXED':issues.append(id+': serious finding unresolved')
        if status=='FIXED':
            loc=r.get('locator');quote=r.get('quote');u=units.get(loc,{})
            if r.get('artifact_sha256')!=ctx['artifact_sha256'] or not required_string(quote) or quote not in u.get('text',''):issues.append(id+': correction absent from final draft')
            b=f.get('before',{})
            if b.get('sha256')==ctx['artifact_sha256'] or quote==b.get('quote'):issues.append(id+': no demonstrable revision')
        elif status!='RESIDUAL' or f.get('severity')!='MINOR':issues.append(id+': unresolved or invalid disposition')
    if done!=set(findings):issues.append('findings without resolution')
    return {'status':'BLOCKED' if issues else 'STRUCTURAL_PASS','issues':issues,'findings':len(findings),'categories':len(checks),'warning':'Reviewer identity/receipts are recorded, not authenticated by this module. G19 remains required.'}
