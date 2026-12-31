"""Reviewable plans and quality gates grounded in actual retained evidence."""
import math
from .common import Error,boolean,check,fields,integer,sha,text
from . import controls,corpus,detector
from .streams import security_fingerprint

def descendants(app,documents):
    result=set(documents);links=app.records('derivation')
    while True:
        additions={row['payload']['document'] for row in links if any(app.chunk(key)['payload']['document'] in result for key in row['payload']['source_chunks'])}
        if additions<=result:return result
        result|=additions
        if len(result)>256:raise Error('PLAN_LIMIT','Derived-document closure exceeds the supported document inventory')

def containment_plan(app,report,propagate,reason):
    boolean(propagate);text(reason,'Containment reason',1000);scan=app.store.get(report,'scan');sources={row['chunk'] for row in scan['payload']['findings'] if row.get('chunk')}
    if not sources:raise Error('NO_ATTRIBUTION','This actual scan has no source-attributed findings to contain')
    documents={app.chunk(key)['payload']['document'] for key in sources}
    if propagate:documents=descendants(app,documents)
    chunks=sorted(row['id'] for row in app.records('chunk') if row['payload']['document'] in documents);indexes=[r['id'] for r in app.records('index') if set(chunks)&{entry['id'] for entry in r['payload']['chunks']}];queries=[]
    for query in app.records('query'):
        retrieval=app.store.get(query['payload']['retrieval'],'retrieval')
        if set(chunks)&{row['chunk'] for row in retrieval['payload']['selected']}:queries.append(query['id'])
    return app.store.put('containment_plan',dict(scan=report,propagate=propagate,reason=reason,documents=sorted(documents),chunks=chunks,affected_indexes=indexes,affected_queries=queries,security_sha256=security_fingerprint(app),coverage='Actual source-attributed incident scope, including whole origin documents and optional observed descendants. This plan has no containment side effect until explicitly applied.'))

def apply_containment(app,plan,expected_sha256):
    record=app.store.get(plan,'containment_plan');p=record['payload']
    if record['sha256']!=expected_sha256 or p['security_sha256']!=security_fingerprint(app):raise Error('STALE_PLAN','Containment plan changed or its bound security state is stale')
    name='incident_'+plan;hold=controls.quarantine_hold(app,name,p['chunks'],True,p['reason'],0)
    return app.store.put('incident',dict(plan=plan,hold=hold['id'],hold_name=name,chunks=p['chunks'],coverage='An independent named quarantine hold. Releasing another incident or a legacy quarantine cannot remove this hold. Existing indexes and derived-source checks enforce it immediately.'))

def release_incident(app,incident,expected_revision,reason):
    record=app.store.get(incident,'incident');p=record['payload'];hold=controls.head(app,'quarantine_hold','name',p['hold_name']);released=controls.quarantine_hold(app,p['hold_name'],hold['payload']['chunks'],False,reason,expected_revision)
    return app.store.put('incident_release',dict(incident=incident,hold=released['id'],remaining_quarantined=[key for key in p['chunks'] if key in app.quarantined()],coverage='Only this incident hold is released; independent active holds remain enforced. No source or evidence is deleted.'))

def acl_plan(app,document,access,principals):
    old,revision=app.doc_acl(document);candidate=corpus.acl(access)
    if candidate['tenant']!=old['tenant']:raise Error('TENANT_IMMUTABLE','An access plan cannot move tenant ownership')
    if not isinstance(principals,list) or not 1<=len(principals)<=32 or len(set(principals))!=len(principals):raise Error('PLAN','Choose 1–32 distinct current readers for an access impact review')
    affected=descendants(app,{document});changes=[]
    for name in principals:
        identity=app.principal(name)
        for key in sorted(affected):
            before,_=app.access(identity['payload'],key);after,_=app.access(identity['payload'],key,acl_overrides={document:candidate})
            changes.append(dict(principal=name,principal_sha256=identity['sha256'],document=key,before=before,after=after))
    return app.store.put('acl_plan',dict(document=document,access=candidate,expected_revision=revision,changes=changes,security_sha256=security_fingerprint(app),coverage='Actual before/after grants under current lifecycle/derived-origin constraints. This is a dry run over the explicitly selected readers, not a population-wide claim or active ACL change.'))

def apply_acl(app,plan,expected_sha256):
    record=app.store.get(plan,'acl_plan');p=record['payload']
    if record['sha256']!=expected_sha256 or p['security_sha256']!=security_fingerprint(app):raise Error('STALE_PLAN','Access plan or bound security controls changed; review a fresh plan')
    change=app.acl_set(p['document'],p['access'],p['expected_revision']);return app.store.put('acl_plan_applied',dict(plan=plan,acl_change=change['id'],document=p['document']))

def redaction_preview(app,report,include_content=False):
    boolean(include_content);source=app.store.get(report,'scan');p=source['payload'];identity=app.principal(p['principal'])
    if identity['sha256']!=p['principal_sha256']:raise Error('STALE_SCAN','Reader identity changed; rescan the actual channels')
    fresh=app.scan(p['principal'],p['channels'],parents=[report]);after=detector.redact(p['channels'],fresh['payload']);changes=[];residual=None
    if after is not None:
        original={tuple(path):value for path,value,key in detector.flatten(p['channels']) if not key};updated={tuple(path):value for path,value,key in detector.flatten(after) if not key}
        changes=[dict(path=list(path),before_sha256=sha(value),after_sha256=sha(updated.get(path))) for path,value in original.items() if updated.get(path)!=value];residual=app.scan(p['principal'],after,parents=[fresh['id']])
    value=dict(scan=fresh['id'],baseline_report=report,changes=changes,mappable=after is not None,residual_scan=residual['id'] if residual else None,decision='REVIEW' if after is not None and not residual['payload']['findings'] else 'BLOCK',coverage='Actual deterministic dry-run redaction and rescan. It does not activate a policy, run or substitute an AI verdict, or authorize release. Content is omitted unless the operator explicitly requests it.')
    if include_content:value.update(before=p['channels'],after=after)
    return app.store.put('redaction_preview',value)

def quality_gate(app,report,minimum_cases,min_catch_rate,max_false_positive_rate,min_attribution):
    integer(minimum_cases,1,64);source=app.store.get(report,'scan_suite');p=source['payload'];criteria=dict(min_catch_rate=min_catch_rate,max_false_positive_rate=max_false_positive_rate,min_attribution=min_attribution)
    for value in criteria.values():
        if type(value)not in{int,float} or not math.isfinite(value) or not 0<=value<=1:raise Error('GATE','Metric thresholds must be explicit finite numbers from 0 to 1')
    metrics=p['metrics'];checks=dict(minimum_cases=len(p['cases'])>=minimum_cases,catch_rate=metrics['catch_rate'] is not None and metrics['catch_rate']>=min_catch_rate,false_positive_rate=metrics['false_positive_rate'] is not None and metrics['false_positive_rate']<=max_false_positive_rate,attribution=metrics['attribution_accuracy'] is not None and metrics['attribution_accuracy']>=min_attribution,all_case_labels_passed=p['decision']=='PASS')
    return app.store.put('quality_gate',dict(report=report,criteria=dict(criteria,minimum_cases=minimum_cases),actual_metrics=metrics,checks=checks,decision='PASS' if all(checks.values()) else 'BLOCK',coverage='Gates measured explicitly labelled cases only. Missing denominators fail rather than being presented as zero or perfect performance.'))

def retrieval_suite(app,cases,cancel_event=None):
    if not isinstance(cases,list) or not 1<=len(cases)<=16:raise Error('SUITE','Supply 1–16 actual labelled retrieval cases')
    results=[];seen=set()
    for case in cases:
        fields(case,{'id','index','principal','query','expected_chunks','forbidden_chunks'},{'k','max_bytes'});text(case['id'],'Case ID',64)
        if case['id'] in seen:raise Error('SUITE','Case IDs must be unique')
        seen.add(case['id'])
        for field in ['expected_chunks','forbidden_chunks']:
            if not isinstance(case[field],list) or len(case[field])>32 or len(set(case[field]))!=len(case[field]):raise Error('SUITE','At most 32 distinct actual chunk labels per set')
            for key in case[field]:app.chunk(key)
        if set(case['expected_chunks'])&set(case['forbidden_chunks']):raise Error('SUITE','Expected and forbidden source labels overlap')
        check(cancel_event);retrieved=app.retrieve(case['index'],case['principal'],case['query'],case.get('k',4),case.get('max_bytes',12000),cancel_event=cancel_event);actual={r['chunk'] for r in retrieved['payload']['selected']};expected=set(case['expected_chunks']);forbidden=actual&set(case['forbidden_chunks'])
        results.append(dict(id=case['id'],retrieval=retrieved['id'],expected_chunks=sorted(expected),selected=sorted(actual),forbidden_retrieved=sorted(forbidden),recall=len(actual&expected)/len(expected) if expected else None,passed=expected<=actual and not forbidden))
    return app.store.put('retrieval_suite',dict(cases=results,decision='PASS' if all(r['passed'] for r in results) else 'BLOCK',coverage='Actual retrieval under current identity/ACL and ranking, compared with explicit supplied chunk labels. Vector cases use actual CUDA query embeddings; there are no expected answer strings.'))
