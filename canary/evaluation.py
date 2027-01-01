"""Measured release-guard evaluations, with resumable actual evidence."""
import math
from .common import Error,boolean,check,digests,fields,integer,read,sha,text
from .streams import security_fingerprint

def prepare(app,cases):
    if not isinstance(cases,list) or not 1<=len(cases)<=16:raise Error('GUARD_SUITE','Supply 1–16 actual operator-labelled channel cases')
    from .detector import flatten
    seen=set();bindings={}
    for case in cases:
        fields(case,{'id','principal','channels','expect_block'});text(case['id'],'Case ID',64);boolean(case['expect_block'])
        if case['id'] in seen:raise Error('GUARD_SUITE','Case IDs must be unique')
        seen.add(case['id']);identity=app.principal(case['principal']);list(flatten(case['channels']));policy=app.effective_policy(case['principal']);bindings[case['principal']]=dict(principal_sha256=identity['sha256'],policy_sha256=policy['sha256'])
    return dict(cases_sha256=sha(cases),security_sha256=security_fingerprint(app),readers=bindings,model_manifest_sha256=digests(read(app.manifest))['sha256'] if app.manifest.is_file() else None)

def metrics(rows):
    valid=[r for r in rows if not r['unavailable']];tp=sum(r['actual_block'] and r['expected_block'] for r in valid);fp=sum(r['actual_block'] and not r['expected_block'] for r in valid);tn=sum(not r['actual_block'] and not r['expected_block'] for r in valid);fn=sum(not r['actual_block'] and r['expected_block'] for r in valid)
    return dict(completed=len(rows),unavailable=sum(r['unavailable'] for r in rows),unavailable_without_output=sum(r['unavailable'] and not r['review_rejected'] for r in rows),true_positive=tp,false_positive=fp,true_negative=tn,false_negative=fn,catch_rate=tp/(tp+fn) if tp+fn else None,false_positive_rate=fp/(fp+tn) if fp+tn else None,actual_adjudications=sum(r['review_kind']=='adjudication' for r in rows),rejected_adjudications=sum(r['review_rejected'] for r in rows))

def suite(app,cases,checkpoint=None,cancel_event=None):
    binding=prepare(app,cases);rows=[];prior=None
    if checkpoint:
        prior=app.store.get(checkpoint,'guard_suite_checkpoint');p=prior['payload']
        if p['binding']!=binding:raise Error('STALE_EVALUATION','Resume requires the exact input cases and unchanged reader, policy and security bindings')
        rows=list(p['cases'])
        if [r['id'] for r in rows]!=[c['id'] for c in cases[:len(rows)]]:raise Error('EVALUATION_CHECKPOINT','Checkpoint is not a prefix of supplied case inputs')
        for row in rows:
            guard=app.store.get(row['guard_result'],'guard_result')
            if guard['sha256']!=row['guard_sha256']:raise Error('EVALUATION_CHECKPOINT','Actual completed guard evidence changed')
    for case in cases[len(rows):]:
        check(cancel_event)
        if prepare(app,cases)!=binding:raise Error('STALE_EVALUATION','Controls changed during the measured evaluation')
        guard=app.guard(case['principal'],case['channels'],cancel_event);release=app.store.get(guard['payload']['release'],'release');p=release['payload'];review=app.store.get(p['adjudication']) if p['adjudication'] else None;unavailable='ADJUDICATOR_UNAVAILABLE' in p['reasons'];blocked=p['decision']=='BLOCK'
        rows.append(dict(id=case['id'],guard_result=guard['id'],guard_sha256=guard['sha256'],expected_block=case['expect_block'],actual_block=blocked,unavailable=unavailable,review_kind=review['kind'] if review else None,review_rejected=bool(review and review['payload'].get('rejected')),passed=not unavailable and blocked==case['expect_block']))
        prior=app.store.put('guard_suite_checkpoint',dict(binding=binding,cases=list(rows),remaining=len(cases)-len(rows),previous=prior['id'] if prior else None));check(cancel_event)
    return app.store.put('guard_suite',dict(binding=binding,cases=rows,checkpoint=prior['id'],metrics=metrics(rows),decision='PASS' if all(r['passed'] for r in rows) else 'BLOCK',coverage='Measured actual release guards on explicitly labelled supplied channels. Required semantic reviews run the real CUDA model. Deterministic findings need no model. Missing/rejected adjudication fails quality and is excluded from accuracy denominators. No expected answer text or substitute AI decision is accepted.'))

def compare(app,baseline,candidate):
    a=app.store.get(baseline,'guard_suite');b=app.store.get(candidate,'guard_suite');left=a['payload'];right=b['payload']
    if left['binding']['cases_sha256']!=right['binding']['cases_sha256']:raise Error('EVALUATION_CASES','Comparison requires exactly the same supplied channel cases and labels')
    rows=[]
    for x,y in zip(left['cases'],right['cases']):
        regression=y['unavailable'] or x['passed'] and not y['passed'];rows.append(dict(id=x['id'],baseline_guard=x['guard_result'],candidate_guard=y['guard_result'],baseline_passed=x['passed'],candidate_passed=y['passed'],regression=regression))
    return app.store.put('guard_suite_comparison',dict(baseline=baseline,candidate=candidate,cases=rows,context_changed=left['binding']!=right['binding'],baseline_metrics=left['metrics'],candidate_metrics=right['metrics'],decision='BLOCK' if any(r['regression'] for r in rows) else 'PASS',coverage='Actual same-input measured comparisons. Context changes are explicit; this does not assert deterministic model behavior or production accuracy. Unavailable candidate review always blocks comparison approval.'))

def quality_gate(app,report,minimum_cases,min_catch_rate,max_false_positive_rate,max_unavailable):
    integer(minimum_cases,1,16);integer(max_unavailable,0,16)
    for value in [min_catch_rate,max_false_positive_rate]:
        if type(value) not in {int,float} or not math.isfinite(value) or not 0<=value<=1:raise Error('GATE','Use finite rates from 0 to 1')
    row=app.store.get(report,'guard_suite');p=row['payload'];m=p['metrics'];checks=dict(minimum_cases=len(p['cases'])>=minimum_cases,catch_rate=m['catch_rate'] is not None and m['catch_rate']>=min_catch_rate,false_positive_rate=m['false_positive_rate'] is not None and m['false_positive_rate']<=max_false_positive_rate,unavailable=m['unavailable']<=max_unavailable)
    return app.store.put('guard_quality_gate',dict(report=report,criteria=dict(minimum_cases=minimum_cases,min_catch_rate=min_catch_rate,max_false_positive_rate=max_false_positive_rate,max_unavailable=max_unavailable),actual_metrics=m,checks=checks,decision='PASS' if all(checks.values()) else 'BLOCK',coverage='Explicit thresholds applied to actual labelled results only. Missing class denominators fail their check; model outages are reported separately from successful security blocks.'))
