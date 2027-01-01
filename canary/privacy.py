"""Content-minimized real scans and explicitly redacted local evidence summaries."""
from collections import Counter
from .common import Error,boolean,check,fields,sha
from . import controls,detector
from .streams import security_fingerprint

SAFE={'kind','chunk','document','source_sha256','source_blake3','chunk_sha256','document_sha256','authorized','byte_start','byte_end','char_start','char_end','codepoint','term_sha256','shared_8grams','ratio','channel_path_sha256','host_sha256'}

def minimal_finding(row,include_ids=True,include_source_digests=True):
    result={key:value for key,value in row.items() if key in SAFE}
    if not include_ids:
        for key in ['chunk','document']:result.pop(key,None)
    if not include_source_digests:
        for key in list(result):
            if key.endswith(('sha256','blake3')):result.pop(key)
    if row.get('path') is not None:result['channel_path_sha256']=sha(row['path'])
    if row.get('host') is not None:result['host_sha256']=sha(row['host'])
    return result

def scan(app,principal,channels,cancel_event=None):
    identity=app.principal(principal);policy=app.effective_policy(principal);fingerprint=security_fingerprint(app);check(cancel_event)
    try:
        actual=detector.inspect(app,principal,channels,policy['value'],cancel_event);actual['findings'].extend(controls.tool_findings(app,channels))
    except (Error,ValueError,TypeError,KeyError) as error:raise Error(getattr(error,'code','SCAN_INPUT'),'Minimal scan did not complete; no complete result is claimed') from error
    findings=[minimal_finding(row) for row in actual['findings']];hits=[minimal_finding(dict(row,kind='MARKER_OBSERVATION')) for row in actual['hits']];check(cancel_event)
    return app.store.put('scan_minimal',dict(principal=principal,principal_sha256=identity['sha256'],policy_sha256=policy['sha256'],security_sha256=fingerprint,channel_sha256=actual['channel_sha256'],findings=findings,hits=hits,finding_counts=dict(Counter(row['kind'] for row in findings)),decision='BLOCK' if findings else 'PASS',scan_ms=actual['scan_ms'],coverage='Actual deterministic inspection with no raw channel values, literal markers, channel keys, filenames or source paths retained in this result. Existing source records remain separately retained. Content hashes are not a claim of anonymization or secure deletion.'))

def input_check(app,report,channels):
    record=app.store.get(report,'scan_minimal');p=record['payload'];same=sha(channels)==p['channel_sha256'];current=p['security_sha256']==security_fingerprint(app) and p['policy_sha256']==app.effective_policy(p['principal'])['sha256']
    return app.store.put('minimal_input_check',dict(report=report,input_matches=same,security_state_matches=current,decision='PASS' if same and current else 'BLOCK',coverage='Actual resupplied input digest and current state comparison. Raw resupplied channels are not retained, and no new model verdict is claimed.'))

def batch(app,principal,cases,cancel_event=None):
    if not isinstance(cases,list) or not 1<=len(cases)<=64:raise Error('SCAN_BATCH','Supply 1–64 actual channel objects')
    rows=[]
    for index,channels in enumerate(cases):
        check(cancel_event);result=scan(app,principal,channels,cancel_event);rows.append(dict(ordinal=index,report=result['id'],decision=result['payload']['decision']))
    return app.store.put('minimal_scan_batch',dict(principal=principal,cases=rows,decision='BLOCK' if any(r['decision']=='BLOCK' for r in rows) else 'PASS',coverage='Actual content-minimized scans, without copying caller-supplied values or labels into the batch report.'))

def user_result(app,identifier,principal):
    row=app.store.get(identifier,'scan_minimal');p=row['payload'];identity=app.principal(principal)
    if p['principal']!=principal or identity['sha256']!=p['principal_sha256']:raise Error('AUTH','Minimal scan belongs to another or changed reader')
    from .credentials import validate_result
    validate_result(app,identifier,principal)
    if p['policy_sha256']!=app.effective_policy(principal)['sha256'] or p['security_sha256']!=security_fingerprint(app):return dict(id=identifier,decision='BLOCK',status='SCAN_BINDING_CHANGED',finding_counts=None)
    return dict(id=identifier,decision=p['decision'],status='SCANNED',finding_counts=p['finding_counts'],channel_sha256=p['channel_sha256'])

def summary_value(app,report,include_ids,include_source_digests):
    boolean(include_ids);boolean(include_source_digests);row=app.store.get(report);p=row['payload'];supported={'scan','scan_minimal','query','guard_result','scan_suite','retrieval_suite','regression','semantic_suite'}
    supported.update({'guard_suite','guard_suite_comparison','guard_quality_gate','minimal_scan_batch'})
    if row['kind'] not in supported:raise Error('SUMMARY','This record kind has no supported content-minimized summary')
    value=dict(format='canary-redacted-summary-v1',kind=row['kind'],source_record_sha256=row['sha256'],decision=p.get('decision'),receipt=row['receipt'])
    if include_ids:value['source_record']=report
    if row['kind'] in {'scan','scan_minimal'}:value.update(channel_sha256=p['channel_sha256'],findings=[minimal_finding(r,include_ids,include_source_digests) for r in p['findings']],finding_counts=dict(Counter(r['kind'] for r in p['findings'])))
    elif row['kind'] in {'query','guard_result'}:value.update(status=p.get('status'),elapsed_ms=p.get('elapsed_ms'),has_release=bool(p.get('release')))
    else:value.update(case_count=len(p.get('cases',[])),metrics=p.get('metrics',p.get('actual_metrics')),passed_cases=sum(bool(r.get('passed')) for r in p.get('cases',[])))
    value['coverage']='Actual verified record metadata with raw inputs, model text, source text, literal markers and caller labels omitted. Receipt/digests identify retained originals but are not an independent publisher signature.'
    return value

def export(app,report,include_ids=False,include_source_digests=False):
    value=summary_value(app,report,include_ids,include_source_digests)
    return dict(summary=value,sha256=sha(value))

def verify_summary(app,report,summary,include_ids=False,include_source_digests=False):
    actual=summary_value(app,report,include_ids,include_source_digests);fields(summary,{'summary','sha256'});valid=summary['sha256']==sha(summary['summary']) and summary['summary']==actual
    return dict(valid=valid,decision='PASS' if valid else 'BLOCK',coverage='Compared the supplied summary with the actual retained source record. This check requires access to the original local registry.')
