"""Bind 2.3 research snapshots and reasoning graph to the release packet."""
import json
from secure_workspace import digest_file,safe_file
from deep_research import audit as research_audit
from evidence_reasoning import audit as evidence_audit

def run(packet,root,payload):
    # Prior 2.0 packets remain readable; new work MUST use schema 2.3.
    version=packet.get('schema_version','2.0')
    if version=='2.0':
        if any(k in packet.get('registries',{}) for k in ('deep_research','reasoning')):return ['legacy packet contains unvalidated 2.3 records']
        return []
    if version not in ('2.3','2.6','2.9'):return ['unknown packet schema']
    try:
        data={}
        for name in ('deep_research','reasoning'):
            r=packet['registries'][name]
            if digest_file(root,r['path'])!=r['sha256']:raise ValueError('2.3 registry hash mismatch')
            data[name]=json.loads(safe_file(root,r['path']).read_text())
        d=data['deep_research']
        r=research_audit(payload['research'],d['ledger'],root,set(d['allowed_hosts']),payload['research']['as_of'],d.get('max_age',30))
        e=evidence_audit(payload['evidence'],data['reasoning'],payload['research'],root=root)
        return ['deep research: '+x for x in r['issues']]+['evidence reasoning: '+x for x in e['issues']]
    except (ValueError,KeyError,TypeError,AttributeError,OSError,IndexError) as ex:return ['2.3 preflight blocked: '+str(ex)]
