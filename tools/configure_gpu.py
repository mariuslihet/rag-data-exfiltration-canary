"""Pin already present native CUDA runtime and GGUF files; downloads nothing."""
import argparse,hashlib,json,re,sys
from pathlib import Path

def configure(model,runtime,model_id,output,replace=False):
    model=Path(model).resolve();runtime=Path(runtime).resolve();output=Path(output).resolve()
    if output.exists() and not replace:raise ValueError('Manifest already exists; inspect it or explicitly use --replace')
    if not model.is_file() or model.suffix.lower()!='.gguf' or not runtime.is_file() or runtime.name.lower()!='llama-server.exe':raise ValueError('Supply an actual GGUF and existing llama-server.exe CUDA runtime')
    split=re.fullmatch(r'(.+)-(\d{5})-of-(\d{5})\.gguf',model.name)
    if split:
        count=int(split[3])
        if not 1<=count<=32:raise ValueError('At most 32 actual GGUF shards')
        weights=[model.with_name(split[1]+'-%05d-of-%05d.gguf'%(n,count)) for n in range(1,count+1)]
        if model!=weights[0]:raise ValueError('Select the first GGUF shard')
    else:weights=[model]
    native=[runtime]+sorted(runtime.parent.glob('*.dll'))
    if not any('cuda' in p.name.lower() for p in native):raise ValueError('No CUDA DLL found beside the native runtime; CPU-only runtimes are refused')
    def pins(paths):
        values={}
        for path in paths:
            if not path.is_file() or path.is_symlink():raise ValueError('Missing or linked pinned file: '+str(path))
            with path.open('rb') as stream:values[str(path.resolve())]=hashlib.file_digest(stream,'sha256').hexdigest()
        return values
    value=dict(backend='llama-cuda',model_id=model_id,model=str(model),runtime=str(runtime),files=pins(weights),runtime_files=pins(native))
    output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(value,indent=2),encoding='utf-8');return dict(manifest=str(output),weights=len(weights),runtime_files=len(native),coverage='Actual local file digests only. Startup additionally requires native full-layer CUDA offload evidence; no CPU model fallback or download is provided.')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--model',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--model-id',required=True);p.add_argument('--output',type=Path,default=Path(__file__).resolve().parents[1]/'local-gpu.json');p.add_argument('--replace',action='store_true');args=p.parse_args()
    try:print(json.dumps(configure(**vars(args)),indent=2))
    except (ValueError,OSError) as error:print(json.dumps(dict(error=str(error))));raise SystemExit(2)

if __name__=='__main__':main()
