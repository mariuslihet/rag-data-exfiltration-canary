"""One actual cancellable worker; interrupted jobs never replay automatically."""
import queue,threading
from .common import Error,canonical,check,ident,parse,safe_error,sha,uid

OPERATIONS={'ingest':'ingest','index-build':'index_build','retrieve':'retrieve','query':'query','probe':'probe','scan':'scan','semantic-scan':'semantic_scan','scan-suite':'scan_suite','probe-suite':'probe_suite','regression':'regression','policy-replay':'policy_replay','acl-set':'acl_set','quarantine':'quarantine','gpu-start':'gpu_start'}
OPERATIONS['index-incremental']='index_incremental'
OPERATIONS.update({'guard':'guard','stream-finalize':'stream_finalize'})
OPERATIONS['retrieval-suite']='retrieval_suite'
OPERATIONS.update({'import-commit':'import_commit','ingest-archive':'ingest_archive'})
OPERATIONS['snapshot-create']='snapshot_create'
OPERATIONS.update({'source-update':'source_update','asset-index-build':'asset_index_build'})
OPERATIONS.update({'scan-minimal':'scan_minimal','minimal-scan-batch':'minimal_scan_batch'})
OPERATIONS['guard-provenance']='guard_provenance'
OPERATIONS['guard-suite']='guard_suite'
OPERATIONS['log-poll']='log_poll'
GPU_OPS={'query','probe','semantic-scan','probe-suite','regression','gpu-start'}
GPU_OPS.add('index-incremental')
GPU_OPS.update({'guard','stream-finalize'})
GPU_OPS.add('retrieval-suite')
GPU_OPS.add('asset-index-build')
GPU_OPS.add('guard-provenance')
GPU_OPS.add('guard-suite')
def dispatch(app,operation,data,event=None):
    if operation not in OPERATIONS:raise Error('OPERATION','Unknown explicit operation')
    data=dict(data);credential=data.pop('_credential',None)
    if credential:
        from .credentials import validate
        validate(app,data.get('principal'),credential,operation,data.get('index'))
    method=getattr(app,OPERATIONS[operation]);import inspect
    if 'cancel_event' in inspect.signature(method).parameters:return method(**data,cancel_event=event)
    check(event);return method(**data)
class Worker:
    def __init__(self,app):
        self.app=app;self.queue=queue.Queue(8);self.lock=threading.RLock();self.events={};self.inputs={};self.closing=False
        for job in self.jobs(None):
            if job['status'] in {'QUEUED','RUNNING'}:self.state(job['job'],job['operation'],'INTERRUPTED',job.get('principal'),error=dict(code='RESTART',message='Inspect committed evidence before resubmitting; work is not replayed'),credential=job.get('credential'))
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def jobs(self,limit=100):
        heads={r['payload']['job']:r['payload'] for r in self.app.records('job_state')};rows=list(reversed(list(heads.values())));return rows if limit is None else rows[:limit]
    def get(self,job):
        for row in reversed(self.app.records('job_state')):
            if row['payload']['job']==job:return row['payload']
        raise Error('JOB','Actual job not found')
    def state(self,job,operation,status,principal=None,result=None,error=None,credential=None):return self.app.store.put('job_state',dict(job=job,operation=operation,status=status,principal=principal,result=result,error=error,credential=credential))['payload']
    def submit(self,operation,data,idempotency_key=None,credential=None):
        if operation not in OPERATIONS or not isinstance(data,dict):raise Error('OPERATION','Explicit registered operation and object input required')
        data=parse(canonical(data))
        if '_credential' in data:raise Error('FIELDS','Credential context is server-assigned')
        if credential:data['_credential']=credential
        with self.lock:
            request_key=None;request_sha=None
            if idempotency_key is not None:
                ident(idempotency_key);principal=data.get('principal');identity=self.app.principal(principal)['sha256'] if principal else None;realm=dict(principal=principal or 'LOCAL_OPERATOR',key=idempotency_key)
                if credential:realm['credential']=credential
                request_key=sha(realm);request_sha=sha(dict(operation=operation,input=data,principal_sha256=identity));existing=[r for r in self.app.records('idempotency') if r['payload']['request_key']==request_key]
                if existing:
                    p=existing[-1]['payload']
                    if p['request_sha256']!=request_sha:raise Error('IDEMPOTENCY_CONFLICT','This request key is already bound to different input, identity or operation')
                    return self.get(p['job'])
            if self.closing or self.queue.full():raise Error('BUSY','Work queue is full or shutting down')
            job=uid();event=threading.Event();value=self.state(job,operation,'QUEUED',data.get('principal'),credential=credential)
            if request_key:self.app.store.put('idempotency',dict(request_key=request_key,request_sha256=request_sha,operation=operation,job=job,principal=data.get('principal')))
            self.events[job]=event;self.inputs[job]=(operation,data);self.queue.put_nowait((job,operation,data,event));return value
    def cancel(self,job):
        with self.lock:
            current=self.get(job)
            if current['status'] not in {'QUEUED','RUNNING'}:return current
            if job in self.events:self.events[job].set()
            if current['status']=='RUNNING' and self.app._gpu:self.app._gpu.close()
            return self.state(job,current['operation'],'CANCELLED',current.get('principal'),error=dict(code='CANCELLED',message='Already committed evidence remains available'),credential=current.get('credential'))
    def stop_gpu(self):
        with self.lock:
            ids=[job for job,(operation,data) in self.inputs.items() if operation in GPU_OPS or operation=='index-build' and data.get('mode','lexical')!='lexical']
            for job in ids:self.events[job].set()
        for job in ids:self.cancel(job)
        if self.app._gpu:self.app._gpu.close()
        return dict(state='not loaded',cancelled_jobs=ids)
    def run(self):
        while True:
            item=self.queue.get()
            if item is None:self.queue.task_done();return
            job,operation,data,event=item;timer=None
            try:
                with self.app.lock:
                    check(event)
                    with self.lock:self.state(job,operation,'RUNNING',data.get('principal'),credential=data.get('_credential'))
                    def expire():
                        event.set()
                        if self.app._gpu:self.app._gpu.close()
                    timer=threading.Timer(360,expire);timer.daemon=True;timer.start();result=dispatch(self.app,operation,data,event);check(event)
                    if data.get('_credential'):
                        from .credentials import bind
                        bind(self.app,result['id'],data['principal'],data['_credential'],operation)
                    with self.lock:
                        check(event);self.state(job,operation,'DONE',data.get('principal'),result=result,credential=data.get('_credential'))
            except Exception as error:
                self.state(job,operation,'CANCELLED' if event.is_set() else 'FAILED',data.get('principal'),error=safe_error(error),credential=data.get('_credential'))
            finally:
                if timer:timer.cancel()
                with self.lock:self.events.pop(job,None);self.inputs.pop(job,None)
                self.queue.task_done()
    def close(self):
        with self.lock:self.closing=True;ids=list(self.events)
        for job in ids:self.cancel(job)
        self.queue.put(None);self.thread.join(timeout=15)
