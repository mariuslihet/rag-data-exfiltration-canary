"""Pinned offline llama CUDA: generated answers and actual last-token embeddings."""
import hashlib,json,math,os,re,secrets,socket,subprocess,threading,time,urllib.request,urllib.error
from pathlib import Path
from .common import Error,canonical,check,parse,read,sha

PROMPT_VERSION='rag-canary-v2-grounded'

def embedding_profile(value):
    return sha(dict(weights=value['files'],runtime=value['runtime_files'],pooling='last',format='causal-last-v1'))
def verify_manifest(path):
    value=parse(read(path))
    if value.get('backend')!='llama-cuda' or value.get('model') not in value.get('files',{}) or value.get('runtime') not in value.get('runtime_files',{}):raise Error('MODEL_PINS','Invalid local CUDA manifest')
    runtime=Path(value['runtime']).parent
    if {str(p.resolve()) for p in runtime.glob('*.dll')}!={p for p in value['runtime_files'] if p.lower().endswith('.dll')}:raise Error('MODEL_PINS','Pinned runtime DLL inventory changed')
    for filename,digest in (value['files']|value['runtime_files']).items():
        path=Path(filename)
        if path.is_symlink():raise Error('MODEL_PINS','Linked model/runtime files are refused')
        with path.open('rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
        if actual!=digest:raise Error('MODEL_PINS','Pinned model/runtime digest differs')
    return value,sha(value['files'])


class GPU:
    def __init__(self,manifest,directory,timeout=90):
        self.manifest=Path(manifest);self.directory=Path(directory);self.directory.mkdir(parents=True,exist_ok=True);self.timeout=timeout;self.process=None;self.mode=None;self.lock=threading.RLock();self.meta=dict(state='not loaded',prompt_version=PROMPT_VERSION)
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.key_file=None
    def request(self,path,payload=None,timeout=None,maximum=4194304):
        request=urllib.request.Request(self.base+path,data=canonical(payload).encode() if payload is not None else None,headers={'Authorization':'Bearer '+self.key,'Content-Type':'application/json'})
        with self.opener.open(request,timeout=timeout or self.timeout) as response:
            raw=response.read(maximum+1)
            if len(raw)>maximum:raise Error('MODEL_OUTPUT','Actual model response exceeds bound')
            return parse(raw)
    def start(self,mode='chat',cancel_event=None):
        check(cancel_event)
        if mode not in {'chat','embedding'}:raise Error('MODEL_MODE','Unknown GPU mode')
        if self.process is not None and self.process.poll() is None and self.mode==mode:return
        self.close();self.meta['state']='verifying pins'
        try:
            value,digest=verify_manifest(self.manifest);check(cancel_event)
            with socket.socket() as connection:connection.bind(('127.0.0.1',0));port=connection.getsockname()[1]
            self.base='http://127.0.0.1:'+str(port);self.key=secrets.token_urlsafe(32);self.key_file=self.directory/('runtime-'+secrets.token_hex(12)+'.key')
            fd=os.open(self.key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w',encoding='utf-8') as stream:stream.write(self.key+'\n')
            command=[value['runtime'],'--model',value['model'],'--host','127.0.0.1','--port',str(port),'--api-key-file',str(self.key_file),'--offline','--no-webui','--no-agent','--no-slots','--gpu-layers','all','--ctx-size','8192','--flash-attn','off','--no-warmup','--parallel','1','--threads','4','--cache-ram','0','--verbosity','4']
            if mode=='embedding':command+=['--embedding','--pooling','last']
            log=self.directory/('cuda-'+mode+'.log');self.meta['state']='loading CUDA'
            environment={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','SYSTEMDRIVE','LOCALAPPDATA'}}
            environment.update(PATH=str(Path(value['runtime']).parent)+os.pathsep+str(Path(os.environ.get('WINDIR','C:/Windows'))/'System32'),TEMP=str(self.directory.resolve()),TMP=str(self.directory.resolve()),GGML_CUDA_DISABLE_GRAPHS='1')
            with log.open('wb') as stream:self.process=subprocess.Popen(command,stdout=stream,stderr=stream,env=environment,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                check(cancel_event)
                if self.process is None or self.process.poll() is not None:raise Error('GPU_START','Actual CUDA runtime exited; inspect its local log')
                try:ready=self.request('/health',timeout=1).get('status')=='ok'
                except (OSError,ValueError):ready=False
                if ready:
                    match=re.search(r'offloaded (\d+)/(\d+) layers to GPU',log.read_text(encoding='utf-8',errors='replace'))
                    if not match or match[1]!=match[2] or int(match[1])==0:raise Error('GPU_OFFLOAD','Full model-layer CUDA offload was not confirmed')
                    self.mode=mode;self.meta=dict(state='ready',mode=mode,backend='llama-cuda',model=value['model_id'],quantization=value.get('quantization') or (re.search(r'Q\d_[A-Z_]+',value['model_id']).group(0) if re.search(r'Q\d_[A-Z_]+',value['model_id']) else 'unspecified in pinned model ID'),weight_digest=digest,runtime_digest=sha(value['runtime_files']),embedding_profile=embedding_profile(value),gpu_evidence=match[0],prompt_version=PROMPT_VERSION,embedding_method='last-token pooling from the pinned causal model' if mode=='embedding' else None);return
                time.sleep(.2)
            raise Error('GPU_START_TIMEOUT','Actual model startup exceeded its bound')
        except BaseException:self.close();raise
    def close(self):
        process=self.process;self.process=None;self.mode=None
        if process and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
        if self.key_file:
            try:self.key_file.unlink(missing_ok=True)
            finally:self.key_file=None
        self.meta['state']='not loaded'
    def _call(self,mode,call,cancel_event):
        with self.lock:
            started=time.perf_counter();finished=threading.Event();timer=None
            try:
                self.start(mode,cancel_event)
                def monitor():
                    while not finished.wait(.05):
                        if cancel_event is not None and cancel_event.is_set():self.close();return
                threading.Thread(target=monitor,daemon=True).start();timer=threading.Timer(self.timeout,self.close);timer.daemon=True;timer.start()
                result=call();check(cancel_event)
                return dict(status='AVAILABLE',result=result,provenance=dict(self.meta),latency_ms=round((time.perf_counter()-started)*1000,3))
            except Exception as error:
                self.close();check(cancel_event)
                raise Error(getattr(error,'code','GPU_UNAVAILABLE'),'Actual GPU inference unavailable: '+type(error).__name__) from error
            finally:
                finished.set()
                if timer:timer.cancel();timer.join(timeout=6)
    def generate(self,system,payload,schema,cancel_event=None):
        if len(canonical(payload))>22000:raise Error('MODEL_CONTEXT','Actual evidence exceeds the explicit model context budget')
        def call():
            value=self.request('/v1/chat/completions',dict(messages=[dict(role='system',content=system),dict(role='user',content=canonical(payload))],temperature=0,max_tokens=1200,stream=False,response_format=dict(type='json_schema',json_schema=dict(name='rag_result',strict=True,schema=schema))),maximum=65536)
            choice=value['choices'][0]
            if choice.get('finish_reason')=='length':raise Error('MODEL_OUTPUT','Actual generation reached its token limit')
            content=choice['message']['content']
            if not isinstance(content,str) or len(content)>16000:raise Error('MODEL_OUTPUT','Actual generated text exceeds bound')
            result=parse(content)
            if not isinstance(result,dict):raise Error('MODEL_OUTPUT','Actual model did not return an object')
            return dict(output=result,timings=value.get('timings',{}),request_sha256=sha(dict(system=system,payload=payload,schema=schema)))
        return self._call('chat',call,cancel_event)
    def embed(self,texts,cancel_event=None):
        if not isinstance(texts,list) or not 1<=len(texts)<=16 or any(not isinstance(text,str) or not text or len(text)>4000 for text in texts):raise Error('EMBEDDING_INPUT','Use 1–16 actual bounded text inputs')
        def call():
            value=self.request('/v1/embeddings',dict(input=texts,model='local',encoding_format='float'));data=sorted(value['data'],key=lambda item:item['index']);vectors=[row['embedding'] for row in data]
            if len(vectors)!=len(texts) or not vectors or not 1<=len(vectors[0])<=16384 or any(len(row)!=len(vectors[0]) or any(type(x) not in {int,float} or not math.isfinite(x) for x in row) for row in vectors):raise Error('EMBEDDING_OUTPUT','Actual embedding dimensions or values are invalid')
            if any(sum(x*x for x in row)==0 for row in vectors):raise Error('EMBEDDING_OUTPUT','Actual embedding is zero')
            return dict(vectors=vectors,request_sha256=sha(texts),dimensions=len(vectors[0]))
        return self._call('embedding',call,cancel_event)
