import base64,hashlib,json,math,re,unicodedata,uuid
from datetime import datetime,timezone
from pathlib import Path
from blake3 import blake3

ROOT=Path(__file__).resolve().parents[1]
class Error(ValueError):
    def __init__(self,code,message):super().__init__(message);self.code=code
def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)
def sha(value):return hashlib.sha256(canonical(value).encode()).hexdigest()
def digests(raw):
    sha_state=hashlib.sha256();b3_state=blake3();view=memoryview(raw)
    for offset in range(0,len(view),65536):sha_state.update(view[offset:offset+65536]);b3_state.update(view[offset:offset+65536])
    return dict(sha256=sha_state.hexdigest(),blake3=b3_state.hexdigest())
def now():return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
def uid():return uuid.uuid4().hex
def parse(raw):
    def finite(value):
        result=float(value)
        if not math.isfinite(result):raise Error('JSON','Nonfinite JSON number')
        return result
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise Error('JSON','Duplicate object key')
            value[key]=item
        return value
    try:
        if isinstance(raw,bytes):raw=raw.decode('utf-8-sig')
        return json.loads(raw,object_pairs_hook=pairs,parse_float=finite,parse_constant=lambda value:(_ for _ in ()).throw(Error('JSON','Nonfinite JSON number')))
    except (ValueError,UnicodeError,RecursionError) as error:raise Error('JSON','Invalid bounded UTF-8 JSON') from error
def fields(value,required,optional=()):
    if not isinstance(value,dict) or not set(required)<=set(value) or set(value)-set(required)-set(optional):raise Error('FIELDS','Missing or unknown fields: '+', '.join(sorted(set(required)|set(optional))))
def ident(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',value):raise Error('ID','Use 1–64 portable identifier characters')
    return value
def text(value,name='Text',limit=4096):
    if not isinstance(value,str) or not value.strip() or len(value)>limit or '\x00' in value:raise Error('INPUT',name+' is missing or exceeds its bound')
    return value
def integer(value,lo,hi):
    if type(value)is not int or not lo<=value<=hi:raise Error('INPUT','Integer outside explicit bounds')
    return value
def boolean(value):
    if type(value)is not bool:raise Error('INPUT','Actual boolean required')
    return value
def strings(value,limit=32):
    if not isinstance(value,list) or len(value)>limit:raise Error('INPUT','Expected a bounded identifier list')
    values=[ident(item) for item in value]
    if len(set(values))!=len(values):raise Error('INPUT','Duplicate identifier')
    return sorted(values)
def read(path,maximum=1048576):
    with Path(path).open('rb') as stream:raw=stream.read(maximum+1)
    if len(raw)>maximum:raise Error('SIZE','File exceeds '+str(maximum)+' bytes')
    return raw
def decode(value,maximum=1048576):
    if not isinstance(value,str) or len(value)>4*((maximum+2)//3):raise Error('SIZE','Encoded file exceeds bound')
    try:raw=base64.b64decode(value,validate=True)
    except ValueError as error:raise Error('ENCODING','Invalid file-byte encoding') from error
    if len(raw)>maximum:raise Error('SIZE','Actual file exceeds bound')
    return raw
def tokens(value):return re.findall(r'[^\W_]+',unicodedata.normalize('NFKC',value).casefold(),re.UNICODE)
def norm(value):return ''.join(c for c in unicodedata.normalize('NFKC',value).casefold() if unicodedata.category(c)!='Cf')
def check(event):
    if event is not None and event.is_set():raise Error('CANCELLED','Work cancelled; already committed evidence remains available')
def safe_error(error):return dict(code=getattr(error,'code','ERROR'),message=str(error)[:400])
