"""Bind schema 2.9 to final writing and independent challenge records."""
import json
from secure_workspace import digest_file,safe_file
from professional_writing import audit as writing_audit
from legal_red_team import audit as red_audit
def run(packet,root,payload):
    names=('writing','red_team','learning_usage')
    regs=packet.get('registries',{})
    if packet.get('schema_version','2.0')!='2.9':
        return ['legacy packet contains unvalidated 2.9 registries'] if any(k in regs for k in names) else []
    try:
        data={}
        for name in (*names,'reasoning','strategy'):
            ref=regs[name]
            if digest_file(root,ref['path'])!=ref['sha256']:raise ValueError('2.9 registry hash mismatch')
            data[name]=json.loads(safe_file(root,ref['path']).read_text())
        w=writing_audit(data['writing'],payload['evidence'],payload['research'],data['reasoning'],data['strategy'],payload['calculations'],packet,root)
        r=red_audit(data['red_team'],data['writing'],packet,root)
        l=data['learning_usage'];issues=[]
        if l.get('mode') not in ('NONE','REVIEWED_PREFERENCES') or not isinstance(l.get('rules'),list):issues.append('invalid preference usage')
        elif l['mode']=='NONE' and l['rules']:issues.append('unexpected preferences')
        elif l['mode']=='REVIEWED_PREFERENCES':
            from review_pipeline import is_sha,required_string
            if not l['rules'] or any(not is_sha(x.get('digest')) or not required_string(x.get('profile')) or not required_string(x.get('application')) or x.get('human_checked') is not True for x in l['rules']):issues.append('preference usage not reviewed')
        return ['writing: '+x for x in w['issues']]+['red team: '+x for x in r['issues']]+['learning: '+x for x in issues]
    except (ValueError,KeyError,TypeError,AttributeError,OSError,IndexError,ImportError) as ex:return ['2.9 preflight blocked: '+str(ex)]
