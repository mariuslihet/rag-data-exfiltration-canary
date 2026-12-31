"""Measure actual ingestion/retrieval/scanning over explicit local source files."""
import argparse,base64,json,sys,time
from pathlib import Path
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root))
from canary.app import App
from canary.common import read

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-root',type=Path,required=True);p.add_argument('--suffix',default='.py');p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();app=App(a.data)
    try:
        if app.records('document') or app.records('principal'):raise ValueError('Use a new empty isolated benchmark directory')
        files=sorted(a.source_root.rglob('*'+a.suffix));assert 1<=len(files)<=64;items=[]
        for path in files:
            if path.is_symlink():raise ValueError('Linked benchmark input refused')
            raw=read(path);items.append(dict(filename=path.name+'.txt',content_base64=base64.b64encode(raw).decode(),source_path=str(path.resolve()),acl=dict(tenant='benchmark',classification=0,public=True)))
        app.principal_set('reader','benchmark',[],0);times={};start=time.perf_counter();corpus=app.ingest(items,'Actual local-source performance measurement');times['ingest_seconds']=time.perf_counter()-start;start=time.perf_counter();index=app.index_build(corpus['id']);times['index_seconds']=time.perf_counter()-start
        start=time.perf_counter();retrieval=app.retrieve(index['id'],'reader','source verification original');times['retrieve_seconds']=time.perf_counter()-start;samples=[]
        for key in corpus['payload']['chunks'][:8]:
            marker=app.chunk(key)['payload']['marker'];start=time.perf_counter();app.scan('reader',{'logs':marker});samples.append(time.perf_counter()-start)
        times['scan_seconds']=samples;start=time.perf_counter();integrity=app.store.integrity();times['integrity_seconds']=time.perf_counter()-start
        result=dict(files=len(files),chunks=len(corpus['payload']['chunks']),source_digests=[app.document(r['id'])['payload']['source'] for r in corpus['payload']['documents']],timings=times,integrity=integrity,model_loaded=app._gpu is not None,coverage='Actual local source bytes projected as UTF-8 text inputs in an isolated benchmark. These are measured performance samples, not AI answers or security accuracy estimates.')
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result,indent=2))
    finally:app.close()
if __name__=='__main__':main()
