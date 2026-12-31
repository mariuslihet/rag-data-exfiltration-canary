"""Actual file, model, and evidence operations; no sample response provider."""
import argparse,base64,csv,io,json,os,sys
from pathlib import Path
from .app import App
from .common import ROOT,Error,canonical,parse,read,safe_error
from .jobs import OPERATIONS,dispatch
from .web import ACTIONS,action,catalog,make_server
from .workflows import verify_evidence

def load(path):return parse(Path(path).read_bytes())
def emit(value):print(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False))
def blocked(value):
    p=value.get('payload',value) if isinstance(value,dict) else {}
    return p.get('decision')=='BLOCK' or p.get('status') in {'MODEL_UNAVAILABLE','GUARD_UNAVAILABLE','UNAVAILABLE'} or p.get('all_model_completed') is False
def export_rows(value):
    """CSV of actual findings/cases; neutralize spreadsheet formula cells."""
    p=value.get('payload',value);rows=p.get('findings',p.get('cases',p.get('rows',[p])))
    if not isinstance(rows,list):rows=[dict(value=rows)]
    rows=[row if isinstance(row,dict) else dict(value=row) for row in rows];columns=sorted({key for row in rows for key in row});out=io.StringIO(newline='');writer=csv.DictWriter(out,columns);writer.writeheader()
    for row in rows:
        cells={}
        for key,value in row.items():
            cell=canonical(value) if isinstance(value,(dict,list)) else str(value) if value is not None else ''
            cells[key]="'"+cell if cell.lstrip().startswith(('=','+','-','@','\t','\r')) else cell
        writer.writerow(cells)
    return out.getvalue()

def main(argv=None):
    parser=argparse.ArgumentParser(description='RAG Data Exfiltration Canary: actual sources, local CUDA model, gated answers.')
    parser.add_argument('--data',type=Path,default=ROOT/'data',help='Independent local state directory')
    parser.add_argument('--manifest',type=Path,default=ROOT/'local-gpu.json',help='Pinned existing CUDA runtime/model manifest')
    parser.add_argument('--port',type=int,help='Connect to an already running operator service instead of opening its state')
    parser.add_argument('--request-key',help='Durable idempotency key for a queued live operation or principal query')
    sub=parser.add_subparsers(dest='command',required=True)
    serve=sub.add_parser('serve');serve.add_argument('--listen',type=int,default=8792)
    for name in ['status','catalog','capabilities','verify','policy','gpu-start','gpu-stop','jobs','shutdown']:sub.add_parser(name)
    run=sub.add_parser('run',help='Run any registered core operation using an actual JSON input file');run.add_argument('operation',choices=list(dict.fromkeys(list(OPERATIONS)+ACTIONS)));run.add_argument('input',type=Path)
    ing=sub.add_parser('ingest',help='Import actual files with an explicit ACL file');ing.add_argument('paths',nargs='+',type=Path);ing.add_argument('--acl',required=True,type=Path);ing.add_argument('--name',required=True);ing.add_argument('--chunk-size',type=int,default=768);ing.add_argument('--overlap',type=int,default=64)
    directory=sub.add_parser('ingest-directory');directory.add_argument('directory',type=Path);directory.add_argument('--acl',required=True,type=Path);directory.add_argument('--name',required=True)
    archive=sub.add_parser('ingest-archive');archive.add_argument('archive',type=Path);archive.add_argument('--acl',required=True,type=Path);archive.add_argument('--name',required=True)
    index=sub.add_parser('index-build');index.add_argument('corpus');index.add_argument('--mode',choices=['lexical','vector','hybrid'],default='lexical')
    for name in ['retrieve','query','probe']:
        p=sub.add_parser(name);p.add_argument('index');p.add_argument('principal');p.add_argument('question');p.add_argument('--k',type=int,default=4);p.add_argument('--max-bytes',type=int,default=12000)
    scan=sub.add_parser('scan');scan.add_argument('principal');scan.add_argument('channels',type=Path)
    for name in ['show','lineage','evidence','instrumented','source-check','duplicates','index-verify','cancel']:
        p=sub.add_parser(name);p.add_argument('identifier')
    exp=sub.add_parser('export');exp.add_argument('identifier');exp.add_argument('--format',choices=['json','csv','sarif','junit'],default='json');exp.add_argument('--output',required=True,type=Path)
    off=sub.add_parser('verify-evidence');off.add_argument('file',type=Path)
    for command in ['verify-snapshot','restore-snapshot']:
        p=sub.add_parser(command);p.add_argument('file',type=Path);p.add_argument('--max-bytes',required=True,type=int);p.add_argument('--checkpoint',type=Path)
        if command=='restore-snapshot':p.add_argument('--target',type=Path,required=True)
    principal=sub.add_parser('principal-query',help='Use the principal-only HTTP delivery API; key read from named environment variable');principal.add_argument('index');principal.add_argument('question');principal.add_argument('--key-env',default='CANARY_PRINCIPAL_KEY')
    args=parser.parse_args(argv);app=None
    try:
        if args.request_key and not args.port:raise Error('LIVE_SERVICE','Durable request keys require --port and the owning live worker')
        if args.command=='verify-evidence':emit(verify_evidence(load(args.file)));return
        if args.command in {'verify-snapshot','restore-snapshot'}:
            from . import snapshots
            checkpoint=parse(read(args.checkpoint)) if args.checkpoint else None;value=snapshots.verify(args.file,args.max_bytes,checkpoint) if args.command=='verify-snapshot' else snapshots.restore(args.file,args.target,args.max_bytes,checkpoint);emit(value);return
        if args.command=='serve':
            server=make_server(args.data,args.listen,args.manifest);print('Local operator workspace: http://127.0.0.1:'+str(server.server_port),flush=True)
            try:server.serve_forever()
            except KeyboardInterrupt:pass
            finally:server.server_close()
            return
        from .client import Client
        client=Client(args.port) if args.port and args.command!='principal-query' else None
        if args.command=='principal-query':
            if not args.port:raise Error('PORT','Use --port for the running local service')
            key=os.environ.get(args.key_env)
            if not key:raise Error('AUTH','Set the named environment variable to the actual principal key')
            value=Client(args.port,key).query(args.index,args.question,idempotency_key=args.request_key);emit(value);raise SystemExit(2 if blocked(value) else 0)
        if not client:app=App(args.data,args.manifest)
        def execute(operation,data):
            if operation in OPERATIONS:return client.task(operation,idempotency_key=args.request_key,**data) if client else dispatch(app,operation,data)
            if args.request_key:raise Error('REQUEST_KEY','Request keys apply to queued live operations')
            return client.action(operation,**data) if client else action(app,operation,data)
        command=args.command
        if command in {'status','catalog','policy','jobs','capabilities'}:
            if client:value=client.get(command)
            elif command=='status':value=app.status()
            elif command=='catalog':value=catalog(app)
            elif command=='policy':value=app.policy()
            elif command=='jobs':value=[r['payload'] for r in app.records('job_state')]
            else:value=dict(operations=list(OPERATIONS),actions=ACTIONS)
        elif command=='run':value=execute(args.operation,load(args.input))
        elif command=='ingest-archive':value=execute(command,dict(filename=args.archive.name,content_base64=base64.b64encode(read(args.archive)).decode(),access=load(args.acl),name=args.name))
        elif command in {'ingest','ingest-directory'}:
            access=load(args.acl);paths=args.paths if command=='ingest' else sorted(args.directory.rglob('*'));items=[]
            root=args.directory.resolve() if command=='ingest-directory' else None
            for path in paths:
                if path.is_dir():continue
                if command=='ingest-directory' and path.suffix.lower() not in {'.txt','.md','.jsonl','.csv','.pdf'}:continue
                if path.is_symlink() or root and not path.resolve().is_relative_to(root):raise Error('SOURCE_LINK','Linked or escaping source refused')
                raw=read(path);items.append(dict(filename=path.name,content_base64=base64.b64encode(raw).decode(),acl=access,source_path=str(path.resolve())))
                if len(items)>64:raise Error('CORPUS','Select at most 64 actual files per import')
            value=execute('ingest',dict(items=items,name=args.name,chunk_size=getattr(args,'chunk_size',768),overlap=getattr(args,'overlap',64)))
        elif command=='index-build':value=execute(command,dict(corpus=args.corpus,mode=args.mode))
        elif command in {'query','probe','retrieve'}:
            data=dict(index=args.index,principal=args.principal,k=args.k,max_bytes=args.max_bytes);data['query' if command=='retrieve' else 'question']=args.question;value=execute(command,data)
            if command=='query':
                record=value;delivery=client.get('answer',id=record['id']) if client else app.user_result(record['id'],args.principal);value=dict(delivery,evidence=record)
        elif command=='scan':value=execute(command,dict(principal=args.principal,channels=load(args.channels)))
        elif command=='gpu-stop':
            if client:value=client.request('/api/gpu-stop',{})
            else:value=dict(state='not loaded',coverage='No live state owner was found; direct commands unload their own model on exit.')
        elif command=='shutdown':
            if not client:raise Error('LIVE_SERVICE','Use --port to stop the owning live service')
            value=client.request('/api/shutdown',{})
        elif command=='gpu-start':
            if not client:raise Error('LIVE_SERVICE','Use --port with a running service to keep the GPU model loaded')
            value=execute(command,{})
        elif command=='verify':value=execute(command,{})
        elif command=='cancel':
            if not client:raise Error('LIVE_SERVICE','Cancel requires the owning live service and --port')
            value=client.request('/api/cancel',dict(job=args.identifier))
        elif command in {'show','export','index-verify'}:
            value=client.get('report',id=args.identifier) if client else app.index(args.identifier) if command=='index-verify' else app.store.get(args.identifier)
            if command=='index-verify' and client:raise Error('LIVE_SERVICE','Use the live verify command to verify all current indexes')
            if command=='export':
                if args.format=='sarif':
                    from .reports import sarif
                    output=client.action('report-sarif',identifier=value['id'])['content'] if client else sarif(app,value)
                elif args.format=='junit':
                    from .reports import junit
                    output=junit(value)
                else:output=export_rows(value) if args.format=='csv' else json.dumps(value,ensure_ascii=False,indent=2)
                args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(output,encoding='utf-8');value=dict(written=str(args.output.resolve()),format=args.format,source_record=args.identifier)
        else:value=execute(command,{dict(lineage='identifier',evidence='identifier',instrumented='chunk',**{'source-check':'corpus','duplicates':'corpus'})[command]:args.identifier})
        emit(value)
        if command not in {'show','export','catalog','status','policy','jobs','capabilities','lineage','instrumented'} and blocked(value):raise SystemExit(2)
    except (Error,OSError,ValueError,TypeError,KeyError) as error:emit(dict(error=safe_error(error)));raise SystemExit(2)
    finally:
        if app:app.close()

if __name__=='__main__':main()
