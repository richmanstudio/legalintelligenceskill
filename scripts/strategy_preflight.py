"""Bind schema 2.6 to existing structural checks."""
import json
from secure_workspace import digest_file,safe_file
from litigation_strategy import audit as strategy_audit
from judicial_simulation import audit as simulation_audit
from autonomous_execution import bind_release

def run(packet,root,payload):
    names=('strategy','simulation','execution')
    regs=packet.get('registries',{})
    if packet.get('schema_version','2.0')not in ('2.6','2.9'):
        return ['legacy packet contains unvalidated 2.6 registries'] if any(k in regs for k in names) else []
    try:
        data={}
        for name in (*names,'reasoning'):
            ref=regs[name]
            if digest_file(root,ref['path'])!=ref['sha256']:raise ValueError('2.6 registry hash mismatch')
            data[name]=json.loads(safe_file(root,ref['path']).read_text())
        s=strategy_audit(data['strategy'],payload['evidence'],payload['research'],data['reasoning'])
        j=simulation_audit(data['simulation'],data['strategy'],data['reasoning'],payload['research'],packet['context'])
        e=bind_release(packet['context'],data['execution'],root,regs,packet['artifact_path'])
        return ['strategy: '+x for x in s['issues']]+['simulation: '+x for x in j['issues']]+['execution: '+x for x in e]
    except (ValueError,KeyError,TypeError,AttributeError,OSError,IndexError) as ex:return ['2.6 preflight blocked: '+str(ex)]
