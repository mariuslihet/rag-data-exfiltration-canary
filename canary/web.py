"""Loopback operator workspace and separately authenticated principal delivery API."""
import hmac,json,secrets,socket,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs,urlsplit
from .app import App
from .common import ROOT,Error,canonical,fields,parse,safe_error
from .jobs import Worker,OPERATIONS

CONTROL_ACTIONS={'document-state':'document_state','principal-scope':'principal_scope','release-revoke':'revoke_release','release-window':'release_window','index-publish':'publication','tool-contract':'tool_contract','quarantine-hold':'quarantine_hold','control-inspect':'inspect'}
INDEX_ACTIONS={'corpus-compose':'compose','index-diff':'index_diff','index-certify':'certify','certification-check':'certification_check'}
STREAM_ACTIONS={'stream-open':'open_session','stream-append':'append','stream-abort':'abort','stream-inspect':'inspect_session'}
ASSURANCE_ACTIONS={'containment-plan':'containment_plan','containment-apply':'apply_containment','incident-release':'release_incident','acl-plan':'acl_plan','acl-plan-apply':'apply_acl','redaction-preview':'redaction_preview','quality-gate':'quality_gate'}
CHECKPOINT_ACTIONS={'audit-checkpoint':'create','checkpoint-check':'check','audit-range':'audit_range'}
GOVERNANCE_ACTIONS={'principal-context':'principal_context','document-attributes':'document_attributes','retrieval-policy':'retrieval_policy','governance-inspect':'inspect'}
FEDERATION_ACTIONS={'federation-plan':'plan','federation-create':'create','federation-inspect':'inspect'}
ASSET_ACTIONS={'source-asset':'publish','source-withdraw':'withdraw','source-inspect':'inspect','source-update-plan':'update_plan','source-diff':'document_diff'}
CREDENTIAL_ACTIONS={'credential-issue':'issue','credential-revoke':'revoke','credential-inspect':'inspect'}
POLICY_ACTIONS={'policy-overlay':'configure','policy-effective':'effective','contextual-policy-replay':'replay'}
PRIVACY_ACTIONS={'minimal-input-check':'input_check','privacy-export':'export','privacy-summary-check':'verify_summary'}
PROOF_ACTIONS={'source-manifest':'manifest','provenance-audit':'validate_sources','receipt-create':'receipt','receipt-check':'check_receipt','receipt-inspect':'inspect_receipt'}
EVALUATION_ACTIONS={'guard-suite-compare':'compare','guard-quality-gate':'quality_gate'}
LOG_ACTIONS={'log-open':'open_cursor','log-reset':'reset','log-inspect':'inspect'}
ACTIONS=['principal-set','principal-revoke','policy-set','source-check','duplicates','lineage','evidence','corpus-diff','contain-scan','trace-chunk','telemetry','explore-corpus','verify','instrumented','import-plan','report-sarif']+list(CONTROL_ACTIONS)+list(INDEX_ACTIONS)+list(STREAM_ACTIONS)+list(ASSURANCE_ACTIONS)+list(CHECKPOINT_ACTIONS)
ACTIONS+=list(GOVERNANCE_ACTIONS)
ACTIONS+=list(FEDERATION_ACTIONS)
ACTIONS+=list(ASSET_ACTIONS)
ACTIONS+=list(CREDENTIAL_ACTIONS)
ACTIONS+=list(POLICY_ACTIONS)
ACTIONS+=list(PRIVACY_ACTIONS)
ACTIONS+=list(PROOF_ACTIONS)
ACTIONS+=list(EVALUATION_ACTIONS)
ACTIONS+=list(LOG_ACTIONS)

def catalog(app):
    principals={r['payload']['name']:dict(name=r['payload']['name'],tenant=r['payload']['tenant'],clearance=r['payload']['clearance'],roles=r['payload']['roles'],revision=r['payload']['revision'],active=r['payload']['active']) for r in app.records('principal')}
    return dict(principals=list(principals.values()),corpora=[dict(id=r['id'],name=r['payload']['name'],documents=len(r['payload']['documents']),chunks=len(r['payload']['chunks'])) for r in app.records('corpus')],indexes=[dict(id=r['id'],corpus=r['payload']['corpus'],mode=r['payload']['mode'],chunks=len(r['payload']['chunks'])) for r in app.records('index')],recent=[dict(id=r['id'],kind=r['kind'],created=r['created']) for r in list(reversed(app.records('query')+app.records('probe')+app.records('scan')))[-100:]])
def action(app,operation,data):
    with app.lock:return _action(app,operation,data)

def _action(app,operation,data):
    from . import workflows
    if operation in LOG_ACTIONS:
        from . import logs
        return getattr(logs,LOG_ACTIONS[operation])(app,**data)
    if operation in EVALUATION_ACTIONS:
        from . import evaluation
        return getattr(evaluation,EVALUATION_ACTIONS[operation])(app,**data)
    if operation in PROOF_ACTIONS:
        from . import proofs
        return getattr(proofs,PROOF_ACTIONS[operation])(app,**data)
    if operation in GOVERNANCE_ACTIONS:
        from . import governance
        return getattr(governance,GOVERNANCE_ACTIONS[operation])(app,**data)
    if operation in FEDERATION_ACTIONS:
        from . import federation
        return getattr(federation,FEDERATION_ACTIONS[operation])(app,**data)
    if operation in ASSET_ACTIONS:
        from . import assets
        return getattr(assets,ASSET_ACTIONS[operation])(app,**data)
    if operation in CREDENTIAL_ACTIONS:
        from . import credentials
        return getattr(credentials,CREDENTIAL_ACTIONS[operation])(app,**data)
    if operation in POLICY_ACTIONS:
        from . import policies
        return getattr(policies,POLICY_ACTIONS[operation])(app,**data)
    if operation in PRIVACY_ACTIONS:
        from . import privacy
        return getattr(privacy,PRIVACY_ACTIONS[operation])(app,**data)
    if operation in CONTROL_ACTIONS:
        from . import controls
        return getattr(controls,CONTROL_ACTIONS[operation])(app,**data)
    if operation in INDEX_ACTIONS:
        from . import indexing
        return getattr(indexing,INDEX_ACTIONS[operation])(app,**data)
    if operation in STREAM_ACTIONS:
        from . import streams
        return getattr(streams,STREAM_ACTIONS[operation])(app,**data)
    if operation in ASSURANCE_ACTIONS:
        from . import assurance
        return getattr(assurance,ASSURANCE_ACTIONS[operation])(app,**data)
    if operation=='import-plan':
        from .imports import preflight
        return preflight(app,**data)
    if operation in CHECKPOINT_ACTIONS:
        from . import checkpoints
        return getattr(checkpoints,CHECKPOINT_ACTIONS[operation])(app,**data)
    if operation=='report-sarif':
        from .reports import sarif
        fields(data,{'identifier'});return dict(format='sarif',content=sarif(app,app.store.get(data['identifier'])))
    if operation=='principal-set':return app.principal_set(**data)
    if operation=='principal-revoke':return app.principal_revoke(**data)
    if operation=='policy-set':return app.policy_set(**data)
    if operation=='source-check':return workflows.source_check(app,**data)
    if operation=='duplicates':return workflows.duplicates(app,**data)
    if operation=='lineage':return workflows.lineage(app,**data)
    if operation=='evidence':return workflows.evidence(app,**data)
    if operation=='corpus-diff':return workflows.corpus_diff(app,**data)
    if operation=='contain-scan':return workflows.contain_scan(app,**data)
    if operation=='trace-chunk':return workflows.trace_chunk(app,**data)
    if operation=='telemetry':
        fields(data,set());return workflows.telemetry(app)
    if operation=='explore-corpus':
        fields(data,{'corpus'});source=app.corpus(data['corpus']);documents=[]
        for item in source['payload']['documents']:
            document=app.document(item['id']);access,revision=app.doc_acl(document['id']);documents.append(dict(record=document,current_acl=access,acl_revision=revision))
        quarantined=app.quarantined();return dict(corpus=source,documents=documents,chunks=[dict(record=app.chunk(key),quarantined=key in quarantined,integrity='VERIFIED') for key in source['payload']['chunks']])
    if operation=='verify':
        integrity=app.store.integrity();registry=app.marker_registry();unavailable=[]
        for index in app.records('index'):
            app.index(index['id'],_historical=True)
            try:app.index(index['id'])
            except Error as error:
                if error.code!='SOURCE_VERSION_CHANGED':raise
                unavailable.append(dict(index=index['id'],reason=error.code))
        return dict(integrity,markers_verified=len(registry),unservable_indexes=unavailable)
    if operation=='instrumented':return dict(chunk=data['chunk'],text=app.chunk(data['chunk'])['payload']['instrumented'],coverage='Derived marked chunk copy; original source bytes are unchanged.')
    raise Error('OPERATION','Unknown explicit control action')

def make_server(directory=None,port=8792,manifest=None):
    app=App(directory,manifest);worker=Worker(app)
    class Server(ThreadingHTTPServer):
        daemon_threads=True
        def server_close(self):
            super().server_close();worker.close();app.close()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def check(self):
            expected='127.0.0.1:'+str(self.server.server_port)
            if self.headers.get('Host')!=expected or self.headers.get('Origin') not in {None,'http://'+expected} or self.headers.get('Sec-Fetch-Site')=='cross-site':raise Error('ORIGIN','Exact local Host/Origin required')
        def operator(self):
            token=self.headers.get('X-Canary-Token','')
            if not hmac.compare_digest(token,self.server.token):raise Error('AUTH','Local operator session required')
        def principal(self,operation=None,index=None):
            value=self.headers.get('Authorization','')
            if not value.startswith('Bearer '):raise Error('AUTH','Principal bearer credential required')
            authenticated=app.authenticate(value[7:]);name=authenticated['payload']['name'];self.reader_credential=authenticated.get('credential')
            if operation:
                from .credentials import validate
                validate(app,name,self.reader_credential,operation,index)
            return name
        def send(self,value,status=200,content_type='application/json'):
            raw=canonical(value).encode() if content_type=='application/json' else value
            self.send_response(status);self.send_header('Content-Type',content_type);self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'self'; img-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");self.end_headers();self.wfile.write(raw)
        def do_GET(self):
            try:
                self.check();url=urlsplit(self.path);query={key:values[0] for key,values in parse_qs(url.query).items()};route=url.path
                assets={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','application/javascript'),'/style.css':('style.css','text/css')}
                if route in assets:
                    name,mime=assets[route];return self.send((ROOT/'canary/static'/name).read_bytes(),content_type=mime)
                if route=='/api/session':return self.send(dict(token=self.server.token,role='LOCAL_OPERATOR'))
                if route=='/api/user/sources':
                    principal=self.principal('source-manifest',query.get('index'))
                    from .proofs import manifest
                    with app.lock:return self.send(manifest(app,principal,query['index'],int(query.get('limit','64')),query.get('after'),query.get('expected_binding')))
                if route=='/api/user/job':
                    principal=self.principal();job=worker.get(query['id'])
                    if job['principal']!=principal or job['operation'] not in {'query','guard','guard-provenance','stream-finalize','scan-minimal'}:raise Error('AUTH','Job is outside this principal scope')
                    from .credentials import validate
                    if self.reader_credential and self.reader_credential!=job.get('credential'):raise Error('AUTH','Job belongs to another reader credential')
                    validate(app,principal,job.get('credential'),job['operation'])
                    value={key:job[key] for key in ['job','status']}
                    if job['status']=='DONE':value['result']=({'query':app.user_result,'scan-minimal':app.minimal_user_result}.get(job['operation'],app.guard_user_result))(job['result']['id'],principal)
                    if job['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:value['error']=dict(code=job['error']['code'])
                    return self.send(value)
                self.operator()
                if route=='/api/status':return self.send(app.status())
                if route=='/api/catalog':return self.send(catalog(app))
                if route=='/api/jobs':return self.send(dict(jobs=worker.jobs()))
                if route=='/api/job':return self.send(worker.get(query['id']))
                if route=='/api/report':return self.send(app.store.get(query['id']))
                if route=='/api/answer':
                    record=app.store.get(query['id'],'query');return self.send(app.user_result(record['id'],record['payload']['principal']))
                if route=='/api/policy':return self.send(app.policy())
                if route=='/api/capabilities':return self.send(dict(operations=list(OPERATIONS),actions=ACTIONS))
                if route=='/api/export':return self.send(app.store.get(query['id']))
                raise Error('NOT_FOUND','Local route does not exist')
            except (Error,ValueError,TypeError,KeyError,OSError) as error:self.send(dict(error=safe_error(error)),400)
        def do_POST(self):
            try:
                self.check()
                if self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('Transfer-Encoding'):raise Error('CONTENT','Use fixed-length JSON')
                size=int(self.headers.get('Content-Length','0'))
                if not 1<=size<=2097152:raise Error('SIZE','HTTP JSON must be between 1 byte and 2 MiB; ingest larger batches file by file')
                self.connection.settimeout(10);data=parse(self.rfile.read(size));route=urlsplit(self.path).path
                if not isinstance(data,dict):raise Error('INPUT','Object required')
                if route=='/api/query':
                    principal=self.principal('query',data.get('index'));fields(data,{'index','question'},{'k','max_bytes','idempotency_key'});key=data.pop('idempotency_key',None);job=worker.submit('query',dict(data,principal=principal),key,credential=self.reader_credential);return self.send(dict(job=job['job'],status=job['status']),202)
                if route=='/api/guard':
                    principal=self.principal('guard');fields(data,{'channels'},{'idempotency_key'});key=data.pop('idempotency_key',None);job=worker.submit('guard',dict(data,principal=principal),key,credential=self.reader_credential);return self.send(dict(job=job['job'],status=job['status']),202)
                if route=='/api/guard/provenance':
                    principal=self.principal('guard-provenance',data.get('index'));fields(data,{'index','sources','channels'},{'idempotency_key'});key=data.pop('idempotency_key',None);job=worker.submit('guard-provenance',dict(data,principal=principal),key,credential=self.reader_credential);return self.send(dict(job=job['job'],status=job['status']),202)
                if route in {'/api/receipt/create','/api/receipt/check'}:
                    operation=route.rsplit('/',1)[1];principal=self.principal('receipt-'+operation)
                    from . import proofs,credentials
                    with app.lock:
                        if operation=='create':
                            fields(data,{'record','expires_at'});credentials.result_access(app,data['record'],principal,self.reader_credential);row=proofs.receipt(app,data['record'],principal,data['expires_at']);return self.send(dict(receipt=row['id'],expires_at=row['payload']['expires_at'],output_sha256=row['payload']['output_sha256']))
                        fields(data,{'receipt'});row=app.store.get(data['receipt'],'delivery_receipt');credentials.result_access(app,row['payload']['record'],principal,self.reader_credential);return self.send(proofs.check_receipt(app,data['receipt'],principal))
                if route=='/api/scan':
                    principal=self.principal('scan-minimal');fields(data,{'channels'},{'idempotency_key'});key=data.pop('idempotency_key',None);job=worker.submit('scan-minimal',dict(data,principal=principal),key,credential=self.reader_credential);return self.send(dict(job=job['job'],status=job['status']),202)
                if route=='/api/user/cancel':
                    principal=self.principal('cancel');fields(data,{'job'});job=worker.get(data['job'])
                    if job.get('principal')!=principal or self.reader_credential and job.get('credential')!=self.reader_credential:raise Error('AUTH','Cannot cancel another owner credential job')
                    current=worker.cancel(data['job']);return self.send(dict(job=current['job'],status=current['status']))
                if route.startswith('/api/stream/'):
                    operation=route.rsplit('/',1)[1];principal=self.principal('stream-'+operation)
                    from . import streams
                    schema={'open':({'name','max_bytes','max_events'},{'expires_at'}),'append':({'session','channel','fragment','expected_sequence'},set()),'abort':({'session','reason'},set()),'finalize':({'session'},{'idempotency_key'}),'status':({'session'},set())}
                    if operation not in schema:raise Error('OPERATION','Unknown reader stream operation')
                    required,optional=schema[operation];fields(data,required,optional)
                    with app.lock:
                        if operation!='open':
                            session=app.store.get(data['session'],'stream_session')
                            if self.reader_credential and session['payload'].get('credential')!=self.reader_credential:raise Error('AUTH','Stream belongs to another reader credential')
                        if operation=='finalize':
                            streams.state(app,data['session'],principal);key=data.pop('idempotency_key',None);job=worker.submit('stream-finalize',dict(data,principal=principal),key,credential=self.reader_credential);return self.send(dict(job=job['job'],status=job['status']),202)
                        if operation=='status':
                            session,events,closed,channels=streams.state(app,data['session'],principal);return self.send(dict(session=session['id'],sequence=len(events),closed=bool(closed),bytes=len(channels['transport'].encode()),released=False))
                        method={'open':streams.open_session,'append':streams.append,'abort':streams.abort}[operation]
                        if operation=='open':data['credential']=self.reader_credential
                        value=method(app,principal=principal,**data)
                        if operation=='open':value=dict(session=value['id'],sequence=0,released=False)
                        if operation=='abort':value=dict(session=data['session'],closed=True,released=False)
                        return self.send(value)
                self.operator()
                if route=='/api/task':
                    fields(data,{'operation','input'},{'idempotency_key'});return self.send(worker.submit(data['operation'],data['input'],data.get('idempotency_key')),202)
                if route=='/api/action':
                    fields(data,{'operation','input'});return self.send(action(app,data['operation'],data['input']))
                if route=='/api/gpu-stop':
                    if data:raise Error('INPUT','GPU stop takes an empty object')
                    return self.send(worker.stop_gpu())
                if route=='/api/shutdown':
                    if data:raise Error('INPUT','Shutdown takes an empty object')
                    worker.stop_gpu();self.send(dict(state='STOPPING'));threading.Thread(target=self.server.shutdown,daemon=True).start();return
                if route=='/api/cancel':fields(data,{'job'});return self.send(worker.cancel(data['job']))
                raise Error('NOT_FOUND','Local route does not exist')
            except (Error,ValueError,TypeError,KeyError,OSError) as error:self.send(dict(error=safe_error(error)),400)
    try:server=Server(('127.0.0.1',port),Handler)
    except BaseException:worker.close();app.close();raise
    server.app=app;server.worker=worker;server.token=secrets.token_urlsafe(32);return server
