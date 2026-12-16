import copy,json,sys,unittest
from test_v230 import Release230Tests,put
from review_pipeline import hash_json
from secure_workspace import digest_file
from litigation_strategy import audit as strategy_audit
from judicial_simulation import audit as simulation_audit
from autonomous_execution import audit as execution_audit,execute,STEPS,OUTPUTS
from gate_review import audit as gate_audit

class Release260Tests(Release230Tests):
    def setUp(self):
        super().setUp()
        self.s={'stage':'FIRST_INSTANCE','objective':'synthetic objective','scope':'synthetic scope','jurisdiction':'synthetic forum',
            'decision_limit':'synthetic limit','client_interest':'synthetic interest','represented_participant':'P1',
            'input_hashes':{'evidence':hash_json(self.e),'research':hash_json(self.r),'reasoning':hash_json(self.graph)},
            'selected_id':'O1','no_alternative_reason':'',
            'options':[],'objections':[{'id':'OB1','option_id':'O1','requirement_id':'R1','argument':'synthetic objection','response':'synthetic response',
                'residual_risk':'synthetic risk','material':True,'status':'ADDRESSED','source_ids':['L1'],'fact_ids':['F1']}],
            'procedure':{'forum':'synthetic','standing':'synthetic','available_remedy':'synthetic','deadline_analysis':'synthetic',
                'costs':'synthetic','filing_requirements':'synthetic','status':'CHECKED','source_ids':['L1'],
                'deadline_status':'NOT_APPLICABLE','deadline_reason':'synthetic'}}
        option={'id':'O1','kind':'PRIMARY','status':'FEASIBLE','theory':'synthetic','reason':'synthetic','relief':'synthetic',
            'tradeoffs':'synthetic','next_action':'synthetic','requirement_ids':['R1'],'conditions':[],
            'arguments':[{'issue_id':'Q','fact_ids':['F1'],'source_ids':['L1'],'application':'synthetic','conclusion':'synthetic'}]}
        self.s['options']=[option,{**copy.deepcopy(option),'id':'O2','kind':'REJECTED','status':'UNAVAILABLE'}]
        self.j={'context':self.p['context'],'strategy_sha256':hash_json(self.s),'mode':'SELF','actor':'synthetic','run_id':'synthetic',
                'scenarios':[],'resolutions':[]}
        for kind in ('FAVORABLE','ADVERSE','PROCEDURAL'):
            scenario={'id':kind,'kind':kind,'option_id':'O1','assumptions':'synthetic','reasoning':'synthetic',
                      'possible_disposition':'synthetic','limitation':'synthetic','requirement_ids':['R1'],'source_ids':['L1'],'findings':[]}
            if kind!='FAVORABLE':
                scenario['findings']=[{'id':kind+'1','requirement_id':'R1','objection_id':'OB1','severity':'MATERIAL','defect':'synthetic','repair':'synthetic'}]
                self.j['resolutions'].append({'finding_id':kind+'1','status':'FIXED','reason':'synthetic','artifact_sha256':self.p['context']['artifact_sha256'],'locator':'line:1','verification':'synthetic'})
            self.j['scenarios'].append(scenario)
        (self.root/'assignment.txt').write_text('Synthetic assignment')
        self.ctx={k:self.p['context'][k] for k in ('case_id','task_id','revision')}
        self.ctx.update(input_path='assignment.txt',input_sha256=digest_file(self.root,'assignment.txt'))
    def strategy(self):return strategy_audit(self.s,self.e,self.r,self.graph)
    def simulation(self):return simulation_audit(self.j,self.s,self.graph,self.r,self.p['context'])
    def execution_records(self):
        refs=self.p['registries'];records=[];by={}
        (self.root/'review-report.json').write_text(json.dumps({'status':'synthetic review'}))
        paths={'intake':[{'path':self.ctx['input_path'],'sha256':self.ctx['input_sha256']}],
            'evidence':[refs['evidence'],refs['reasoning']], 'research':[refs['research'],refs['deep_research']],
            'strategy':[refs['strategy']], 'simulation':[refs['simulation']],
            'draft':[{'path':'draft.txt','sha256':self.p['context']['artifact_sha256']}],
            'review':[{'path':'review-report.json','sha256':digest_file(self.root,'review-report.json')}]}
        for step,deps in STEPS.items():
            r={**self.ctx,'step':step,'dependencies':{d:hash_json(by[d]) for d in deps},'mode':'SELF','actor':'synthetic',
               'run_id':step,'status':'COMPLETE','summary':'synthetic','artifacts':paths[step],'outputs':dict(zip(OUTPUTS[step],paths[step]))}
            records.append(r);by[step]=r
        return records
    def advanced(self):
        super().packet()
        self.p['schema_version']='2.6';put(self.root,self.p,'strategy',self.s);put(self.root,self.p,'simulation',self.j)
        put(self.root,self.p,'execution',{'context':self.ctx,'records':self.execution_records()})
        return gate_audit(self.p,self.root)
    def test_strategy_valid(self):self.assertEqual(self.strategy()['status'],'STRUCTURAL_PASS')
    def test_strategy_stale(self):
        self.s['input_hashes']['research']='0'*64;self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_missing_alt(self):
        self.s['options'].pop();self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_unavailable_primary(self):
        self.s['options'][0]['status']='CONDITIONAL';self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_missing_argument(self):
        self.s['options'][0]['arguments']=[];self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_missing_authority(self):
        self.s['options'][0]['arguments'][0]['source_ids']=['unknown'];self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_missing_element(self):
        self.s['options'][0]['requirement_ids']=[];self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_missing_objection(self):
        self.s['objections']=[];self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_open_material(self):
        self.s['objections'][0]['status']='OPEN';self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_strategy_elapsed_deadline(self):
        self.s['procedure'].update(deadline_status='MET',deadline='2026-12-01')
        self.assertEqual(self.strategy()['status'],'BLOCKED')
    def test_simulation_valid(self):self.assertEqual(self.simulation()['status'],'STRUCTURAL_PASS')
    def test_simulation_missing_adverse(self):
        self.j['scenarios'].pop(1);self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_simulation_probability(self):
        self.j['scenarios'][0]['probability']=0.99;self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_simulation_stale_strategy(self):
        self.s['objective']='changed';self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_simulation_stale_draft(self):
        self.j['resolutions'][0]['artifact_sha256']='a'*64;self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_simulation_open_finding(self):
        self.j['resolutions'][0]['status']='OPEN';self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_simulation_wrong_objection(self):
        self.j['scenarios'][1]['findings'][0]['objection_id']='unknown';self.assertEqual(self.simulation()['status'],'BLOCKED')
    def test_runner_plan_before_draft(self):
        (self.root/'draft.txt').unlink()
        r=execution_audit(self.ctx,[],self.root);self.assertEqual([x['step'] for x in r['next_jobs']],['intake'])
    def test_runner_denied(self):
        self.assertRaises(ValueError,execute,self.ctx,[],self.root,[sys.executable])
    def test_runner_actual_subprocess(self):
        code="""import sys,json,hashlib
from pathlib import Path
j=json.load(sys.stdin)
names={'intake':['assignment'],'evidence':['evidence','reasoning'],'research':['research','deep_research'],'strategy':['strategy'],'draft':['draft'],'simulation':['simulation'],'review':['review_report']}
outputs={}
for name in names[j['step']]:
    if name=='assignment': ref={'path':j['input_path'],'sha256':j['input_sha256']}
    else:
        p=Path('fixture-'+name+'.json');p.write_text(json.dumps({'fixture':name}))
        ref={'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
    outputs[name]=ref
j.update(mode='EXTERNAL_AGENT',actor='fixture',run_id=j['step'],execution_receipt='fixture',status='COMPLETE',summary='fixture',artifacts=list(outputs.values()),outputs=outputs)
print(json.dumps(j))"""
        r=execute(self.ctx,[],self.root,[sys.executable,'-c',code],authorized=True,max_steps=2)
        self.assertEqual(r['completed'],['intake','evidence']);self.assertEqual(r['status'],'IN_PROGRESS')
        r=execute(self.ctx,r['records'],self.root,[sys.executable,'-c',code],authorized=True,max_steps=7)
        self.assertEqual(r['status'],'DRAFT_REVIEW_REQUIRED');self.assertEqual(len(r['completed']),7)
    def test_runner_arbitrary_output(self):
        code="import sys,json; j=json.load(sys.stdin); j.update(mode='SELF',actor='fixture',run_id='fixture',status='COMPLETE',summary='fixture',artifacts=[{'path':j['input_path'],'sha256':j['input_sha256']}]); print(json.dumps(j))"
        r=execute(self.ctx,[],self.root,[sys.executable,'-c',code],authorized=True)
        self.assertEqual(r['status'],'BLOCKED')
    def test_runner_failure(self):
        r=execute(self.ctx,[],self.root,[sys.executable,'-c','raise SystemExit(1)'],authorized=True)
        self.assertEqual(r['status'],'BLOCKED');self.assertEqual(r['failed_step'],'intake')
    def test_runner_blocked_step(self):
        code="import sys,json; j=json.load(sys.stdin); j.update(mode='SELF',actor='fixture',run_id='fixture',status='BLOCKED',summary='fixture',blocker='missing',next_action='request original',artifacts=[{'path':j['input_path'],'sha256':j['input_sha256']}]); print(json.dumps(j))"
        r=execute(self.ctx,[],self.root,[sys.executable,'-c',code],authorized=True)
        self.assertEqual(r['status'],'BLOCKED');self.assertEqual(r['blockers'][0]['next_action'],'request original')
    def test_runner_changed_assignment(self):
        (self.root/'assignment.txt').write_text('changed')
        self.assertEqual(execution_audit(self.ctx,[],self.root)['status'],'BLOCKED')
    def test_advanced_valid(self):self.assertEqual(self.advanced()['status'],'ELIGIBLE_FOR_HUMAN_APPROVAL')
    def test_advanced_missing_simulation(self):
        self.advanced();del self.p['registries']['simulation'];self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_advanced_downgrade(self):
        self.advanced();self.p['schema_version']='2.3';self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_advanced_execution_tamper(self):
        self.advanced();data=json.loads((self.root/'execution.json').read_text());data['records'][2]['summary']='changed'
        put(self.root,self.p,'execution',data);self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_advanced_wrong_draft_ref(self):
        self.advanced();data=json.loads((self.root/'execution.json').read_text())
        by={}
        for r in data['records']:
            if r['step']=='draft':
                r['artifacts']=[{'path':'notes.txt','sha256':digest_file(self.root,'notes.txt')}];r['outputs']={'draft':r['artifacts'][0]}
            r['dependencies']={d:hash_json(by[d]) for d in STEPS[r['step']]};by[r['step']]=r
        put(self.root,self.p,'execution',data);self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')
    def test_advanced_wrong_scope(self):
        self.advanced();data=json.loads((self.root/'execution.json').read_text());data['context']['case_id']='wrong'
        put(self.root,self.p,'execution',data);self.assertEqual(gate_audit(self.p,self.root)['status'],'REVIEW_REQUIRED')

# Avoid re-collecting base tests through the import and inheritance.
for _name in dir(Release230Tests):
    if _name.startswith('test_'):setattr(Release260Tests,_name,None)
del Release230Tests
if __name__=='__main__':unittest.main()
