from concurrent.futures import ThreadPoolExecutor
import pytest
from conftest import item
from canary.app import App
from canary.jobs import Worker
from canary.common import Error
from test_http_cli import live

def test_concurrent_retries_queue_one_actual_import(live):
    server,operator=live;data=dict(name='Actual idempotent import',items=[item('Actual file bytes submitted through concurrent retries.')])
    with ThreadPoolExecutor(max_workers=4) as executor:jobs=list(executor.map(lambda _:server.worker.submit('ingest',data,'same-actual-request'),range(4)))
    server.worker.queue.join();assert len({job['job'] for job in jobs})==1;assert len(server.app.records('document'))==1
    with pytest.raises(Error,match='different input'):server.worker.submit('ingest',dict(data,name='Changed operation input'),'same-actual-request')

def test_retry_binding_survives_actual_state_owner_restart(tmp_path):
    directory=tmp_path/'restart';app=App(directory);worker=Worker(app);data=dict(name='Actual restart-safe import',items=[item('Actual retained input across a worker restart.')])
    try:first=worker.submit('ingest',data,'durable-request');worker.queue.join();assert worker.get(first['job'])['status']=='DONE'
    finally:worker.close();app.close()
    app=App(directory);worker=Worker(app)
    try:
        again=worker.submit('ingest',data,'durable-request');assert again['job']==first['job'];assert again['status']=='DONE';assert len(app.records('document'))==1
    finally:worker.close();app.close()

def test_cancelled_idempotent_request_is_not_silently_replayed(live):
    server,_=live;data=dict(name='Actual cancelled request',items=[item('Actual queued bytes')])
    with server.app.lock:
        first=server.worker.submit('ingest',data,'cancelled-request');server.worker.cancel(first['job']);again=server.worker.submit('ingest',data,'cancelled-request');assert again['job']==first['job'] and again['status']=='CANCELLED'
    server.worker.queue.join();assert not server.app.records('document')

def test_job_lookup_keeps_older_completed_evidence_addressable(app):
    app.principal_set('reader','alpha',[],0);worker=Worker(app);first=None
    try:
        for index in range(102):
            job=worker.submit('scan',dict(principal='reader',channels={'logs':'Actual bounded scan operation '+str(index)}));worker.queue.join()
            if first is None:first=job['job']
        assert len(worker.jobs())==100;assert worker.get(first)['status']=='DONE'
    finally:worker.close()

def test_queued_input_is_frozen_before_caller_mutation(live):
    server,_=live;data=dict(name='Actual submitted input',items=[item('Actual original queued source')])
    with server.app.lock:
        job=server.worker.submit('ingest',data,'frozen-input');data['name']='Changed after submission';data['items'].clear()
    server.worker.queue.join();actual=server.worker.get(job['job']);assert actual['status']=='DONE';assert actual['result']['payload']['name']=='Actual submitted input';assert len(server.app.records('document'))==1
