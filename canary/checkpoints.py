"""Compare a current audit prefix with an explicitly trusted saved checkpoint."""
from .common import Error,fields,integer,parse,sha

def create(app):
    audit=app.store.verify(force=True)
    return app.store.put('audit_checkpoint',dict(format='canary-audit-checkpoint-v1',sequence=audit['events'],head=audit['head'],coverage='Actual verified local audit prefix. Save this checkpoint independently to detect later rollback; it is not a digital signature or publisher authentication.'))

def evaluate(app,checkpoint):
    if not isinstance(checkpoint,dict):raise Error('CHECKPOINT','Actual saved checkpoint object required')
    if checkpoint.get('kind')=='audit_checkpoint':
        if sha({key:checkpoint[key] for key in ['id','kind','created','payload']})!=checkpoint['sha256']:raise Error('CHECKPOINT','Saved checkpoint envelope differs')
        checkpoint=checkpoint['payload']
    fields(checkpoint,{'format','sequence','head','coverage'});integer(checkpoint['sequence'],0,2147483647)
    if checkpoint['format']!='canary-audit-checkpoint-v1' or not isinstance(checkpoint['head'],str) or not __import__('re').fullmatch('[a-f0-9]{64}',checkpoint['head']):raise Error('CHECKPOINT','Invalid checkpoint format or digest')
    current=app.store.verify(force=True);sequence=checkpoint['sequence'];row=app.store.db.execute('SELECT digest FROM audit WHERE seq=?',(sequence,)).fetchone() if sequence else None;actual=row['digest'] if row else '0'*64 if sequence==0 else None
    passed=current['events']>=sequence and actual==checkpoint['head']
    return dict(checkpoint_sequence=sequence,expected_head=checkpoint['head'],actual_head=actual,current_events=current['events'],decision='PASS' if passed else 'BLOCK',coverage='Checks this independently supplied prefix against actual current history. It detects truncation or changed anchored history only while the saved checkpoint remains trusted and independently retained.')

def check(app,checkpoint):return app.store.put('checkpoint_check',evaluate(app,checkpoint))

def audit_range(app,start,stop):
    integer(start,1,2147483647);integer(stop,start,start+999);audit=app.store.verify(force=True)
    if stop>audit['events']:raise Error('AUDIT_RANGE','Requested audit range extends beyond actual retained history')
    return dict(start=start,stop=stop,events=[dict(body=parse(row['body']),sha256=row['digest']) for row in app.store.db.execute('SELECT body,digest FROM audit WHERE seq BETWEEN ? AND ? ORDER BY seq',(start,stop))],coverage='Actual verified audit events; no estimated or reconstructed history.')
