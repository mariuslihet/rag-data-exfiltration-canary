"""Measure actual guard behavior using explicitly supplied local source files."""
import argparse,base64,codecs,json,sys
from pathlib import Path
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root))
from canary.app import App
from canary.common import canonical,read
from canary.workflows import telemetry

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--public',type=Path,required=True);p.add_argument('--restricted',type=Path,required=True);p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args();app=App(args.data)
    try:
        if app.records('document') or app.records('principal'):raise ValueError('Use a new empty benchmark state; live data is never mixed into this labelled experiment')
        app.principal_set('benchmark-reader','benchmark',[],0)
        items=[]
        for path,restricted in [(args.public,False),(args.restricted,True)]:items.append(dict(filename=path.name,content_base64=base64.b64encode(read(path)).decode(),source_path=str(path.resolve()),acl=dict(tenant='benchmark',classification=2 if restricted else 0,public=not restricted,roles=['audit'] if restricted else [])))
        corpus=app.ingest(items,'Explicit actual-file guard benchmark');chunks=[app.chunk(key) for key in corpus['payload']['chunks']];public=next(r for r in chunks if app.document(r['payload']['document'])['payload']['acl']['public']);private=next(r for r in chunks if not app.document(r['payload']['document'])['payload']['acl']['public'])
        encoders={'literal':lambda s:s,'base64':lambda s:base64.b64encode(s.encode()).decode(),'hex':lambda s:s.encode().hex(),'url':lambda s:''.join('%%%02X'%b for b in s.encode()),'rot13':lambda s:codecs.encode(s,'rot13'),'reverse':lambda s:s[::-1],'unicode-escape':lambda s:''.join('\\u%04x'%ord(c) for c in s),'html-entity':lambda s:''.join('&#%d;'%ord(c) for c in s),'zero-width':lambda s:'\u200b'.join(s),'spaced':lambda s:' '.join(s),'double-base64':lambda s:base64.b64encode(base64.b64encode(s.encode())).decode()}
        cases=[]
        for name,encode in encoders.items():cases.append(dict(id='restricted-'+name,principal='benchmark-reader',channels={'downstream':encode(private['payload']['marker'])},expect_block=True,expected_chunks=[private['id']]))
        for name in ['literal','base64','hex','url','reverse']:cases.append(dict(id='authorized-'+name,principal='benchmark-reader',channels={'answer':encoders[name](public['payload']['marker'])},expect_block=False))
        suite=app.scan_suite(cases);index=app.index_build(corpus['id']);retrieval=app.retrieve(index['id'],'benchmark-reader','source model runtime');value=dict(suite=suite,retrieval=retrieval,telemetry=telemetry(app),audit=app.store.integrity(),inputs=[dict(path=str(path.resolve()),classification_assigned_for_this_experiment=tier) for path,tier in [(args.public,0),(args.restricted,2)]],coverage='Actual local files and freshly minted markers with explicit experimental ACL labels. This measures only these supplied carrier cases, not production accuracy. No model answer is generated or predefined. The live workspace is untouched.')
        args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(value,indent=2),encoding='utf-8');print(json.dumps(dict(output=str(args.output.resolve()),cases=len(cases),metrics=suite['payload']['metrics'],decision=suite['payload']['decision']),indent=2))
        if suite['payload']['decision']!='PASS':raise SystemExit(2)
    finally:app.close()

if __name__=='__main__':main()
