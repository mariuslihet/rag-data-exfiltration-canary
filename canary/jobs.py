"""One actual cancellable worker; interrupted jobs never replay automatically."""
import queue,threading
from .common import Error,check,safe_error,sha,uid

OPERATIONS={'ingest':'ingest','index-build':'index_build','retrieve':'retrieve','query':'query','probe':'probe','scan':'scan','semantic-scan':'semantic_scan','scan-suite':'scan_suite','probe-suite':'probe_suite','regression':'regression','policy-replay':'policy_replay','acl-set':'acl_set','quarantine':'quarantine','gpu-start':'gpu_start'}
GPU_OPS={'query','probe','semantic-scan','probe-suite','regression','gpu-start'}
def dispatch(app,operation,data,event=None):
    if operation not in OPERATIONS:raise Error('OPERATION','Unknown explicit operation')
    method=getattr(app,OPERATIONS[operation]);import inspect
    if 'cancel_event' in inspect.signature(method).parameters:return method(**data,cancel_event=event)
    check(event);return method(**data)
class Worker:
    def __init__(self,app):
        self.app=app;self.queue=queue.Queue(8);self.lock=threading.RLock();self.events={};self.inputs={};self.closing=False
        for job in self.jobs():
            if job['status'] in {'QUEUED','RUNNING'}:self.state(job['job'],job['operation'],'INTERRUPTED',job.get('principal'),error=dict(code='RESTART',message='Inspect committed evidence before resubmitting; work is not replayed'))
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def jobs(self):
        heads={r['payload']['job']:r['payload'] for r in self.app.records('job_state')};return list(reversed(list(heads.values())))[:100]
    def get(self,job):
        for row in self.jobs():
            if row['job']==job:return row
        raise Error('JOB','Actual job not found among the most recent 100 jobs')
    def state(self,job,operation,status,principal=None,result=None,error=None):return self.app.store.put('job_state',dict(job=job,operation=operation,status=status,principal=principal,result=result,error=error))['payload']
    def submit(self,operation,data):
        if operation not in OPERATIONS or not isinstance(data,dict):raise Error('OPERATION','Explicit registered operation and object input required')
        with self.lock:
            if self.closing or self.queue.full():raise Error('BUSY','Work queue is full or shutting down')
            job=uid();event=threading.Event();self.events[job]=event;self.inputs[job]=(operation,data);value=self.state(job,operation,'QUEUED',data.get('principal'));self.queue.put_nowait((job,operation,data,event));return value
    def cancel(self,job):
        with self.lock:
            current=self.get(job)
            if current['status'] not in {'QUEUED','RUNNING'}:return current
            if job in self.events:self.events[job].set()
            if current['status']=='RUNNING' and self.app._gpu:self.app._gpu.close()
            return self.state(job,current['operation'],'CANCELLED',current.get('principal'),error=dict(code='CANCELLED',message='Already committed evidence remains available'))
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
                    with self.lock:self.state(job,operation,'RUNNING',data.get('principal'))
                    def expire():
                        event.set()
                        if self.app._gpu:self.app._gpu.close()
                    timer=threading.Timer(360,expire);timer.daemon=True;timer.start();result=dispatch(self.app,operation,data,event);check(event)
                    with self.lock:
                        check(event);self.state(job,operation,'DONE',data.get('principal'),result=result)
            except Exception as error:
                self.state(job,operation,'CANCELLED' if event.is_set() else 'FAILED',data.get('principal'),error=safe_error(error))
            finally:
                if timer:timer.cancel()
                with self.lock:self.events.pop(job,None);self.inputs.pop(job,None)
                self.queue.task_done()
    def close(self):
        with self.lock:self.closing=True;ids=list(self.events)
        for job in ids:self.cancel(job)
        self.queue.put(None);self.thread.join(timeout=15)
