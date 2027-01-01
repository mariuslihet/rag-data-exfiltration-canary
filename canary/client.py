import json,time,urllib.request,urllib.error
from urllib.parse import urlencode
from .common import Error,canonical
class Client:
    def __init__(self,port=8792,principal_key=None,timeout=420):
        self.base='http://127.0.0.1:'+str(port);self.timeout=timeout;self.key=principal_key;self.token='';self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if not principal_key:self.token=self.request('/api/session')['token']
    def request(self,path,data=None):
        headers={'Content-Type':'application/json','X-Canary-Token':self.token}
        if self.key:headers['Authorization']='Bearer '+self.key
        request=urllib.request.Request(self.base+path,data=canonical(data).encode() if data is not None else None,headers=headers)
        try:
            with self.opener.open(request,timeout=self.timeout) as response:return json.load(response)
        except urllib.error.HTTPError as error:
            body=json.loads(error.read(65536));value=body.get('error',{});raise Error(value.get('code','HTTP'),value.get('message','Local request failed')) from error
    def get(self,route,**query):return self.request('/api/'+route+('?' + urlencode(query) if query else ''))
    def task(self,operation,idempotency_key=None,**data):
        payload=dict(operation=operation,input=data)
        if idempotency_key is not None:payload['idempotency_key']=idempotency_key
        return self.wait(self.request('/api/task',payload))
    def action(self,operation,**data):return self.request('/api/action',dict(operation=operation,input=data))
    def wait(self,job,user=False):
        identifier=job.get('job');deadline=time.monotonic()+self.timeout
        while time.monotonic()<deadline:
            current=self.get('user/job' if user else 'job',id=identifier)
            if current['status']=='DONE':return current['result']
            if current['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:raise Error(current['error']['code'],'Actual job '+identifier+' did not complete; inspect committed evidence before resubmitting')
            time.sleep(.2)
        raise Error('WAIT_TIMEOUT','Inspect actual existing job '+identifier+'; do not blindly retry')
    def query(self,index,question,**options):return self.wait(self.request('/api/query',dict(index=index,question=question,**options)),True)
    def scan_minimal(self,channels,**options):return self.wait(self.request('/api/scan',dict(channels=channels,**options)),True)
    def source_manifest(self,index,**options):return self.get('user/sources',index=index,**options)
    def guard(self,channels,**options):return self.wait(self.request('/api/guard',dict(channels=channels,**options)),True)
    def guard_provenance(self,index,sources,channels,**options):return self.wait(self.request('/api/guard/provenance',dict(index=index,sources=sources,channels=channels,**options)),True)
    def delivery_receipt(self,record,expires_at):return self.request('/api/receipt/create',dict(record=record,expires_at=expires_at))
    def check_receipt(self,receipt):return self.request('/api/receipt/check',dict(receipt=receipt))
    def cancel_owned(self,job):return self.request('/api/user/cancel',dict(job=job))
