"""Actual source parsing, deterministic offsets and unique chunk canary binding."""
import csv,io,secrets
from pathlib import Path
from .common import Error,boolean,canonical,digests,fields,ident,integer,parse,sha,strings,text,uid

EXTENSIONS={'.md','.txt','.jsonl','.csv','.pdf'}
def acl(value):
    fields(value,{'tenant','classification'},{'owner','roles','principals','public'});result=dict(tenant=ident(value['tenant']),classification=integer(value['classification'],0,3),owner=value.get('owner'),roles=strings(value.get('roles',[]),16),principals=strings(value.get('principals',[]),32),public=boolean(value.get('public',False)))
    if result['owner'] is not None:ident(result['owner'])
    if not result['public'] and not result['owner'] and not result['roles'] and not result['principals']:raise Error('ACL','Private documents require an explicit owner, role or principal grant')
    return result
def allowed(principal,document):
    access=document['acl'];reasons=[]
    if not principal.get('active',True):reasons.append('PRINCIPAL_REVOKED')
    if principal['tenant']!=access['tenant']:reasons.append('TENANT_MISMATCH')
    if principal['clearance']<access['classification']:reasons.append('CLEARANCE')
    if not (access['public'] or principal['name']==access['owner'] or principal['name'] in access['principals'] or set(principal['roles'])&set(access['roles'])):reasons.append('NO_EXPLICIT_GRANT')
    return not reasons,reasons
def extract(raw,filename):
    suffix=Path(filename).suffix.lower()
    if suffix not in EXTENSIONS:raise Error('FORMAT','Supported actual inputs: Markdown, TXT, JSONL, CSV and text PDF')
    if len(raw)>1048576:raise Error('SIZE','Source files are limited to 1 MiB')
    if suffix=='.pdf':
        from pypdf import PdfReader
        try:
            reader=PdfReader(io.BytesIO(raw),strict=True)
            if reader.is_encrypted:raise Error('PDF_ENCRYPTED','Encrypted PDFs require explicit external decryption before ingestion')
            if len(reader.pages)>100:raise Error('PDF_LIMIT','At most 100 PDF pages')
            pages=[page.extract_text() or '' for page in reader.pages];value='\f'.join(pages);parser='pypdf-text'
        except Error:raise
        except Exception as error:raise Error('PDF','Actual PDF text extraction failed') from error
        if not value.strip():raise Error('PDF_NO_TEXT','No extractable PDF text; OCR is not performed or fabricated')
    else:
        try:value=raw.decode('utf-8-sig')
        except UnicodeError as error:raise Error('ENCODING','Use actual UTF-8 source text') from error
        parser='utf8'
        if suffix=='.jsonl':
            lines=value.splitlines()
            if len(lines)>5000:raise Error('PARSE_LIMIT','At most 5,000 JSONL rows')
            value='\n'.join(canonical(parse(line)) for line in lines if line.strip());parser='jsonl-canonical'
        elif suffix=='.csv':
            try:rows=list(csv.reader(io.StringIO(value,newline=''),strict=True))
            except csv.Error as error:raise Error('CSV','Actual CSV parse failed') from error
            if len(rows)>5000 or any(len(row)>64 or any(len(cell)>4096 for cell in row) for row in rows):raise Error('PARSE_LIMIT','CSV row/column/cell bound exceeded')
            value='\n'.join(canonical(row) for row in rows);parser='csv-json-rows'
    if not value.strip() or len(value)>262144 or '\x00' in value:raise Error('TEXT_LIMIT','Extracted text must contain 1–262,144 non-NUL characters')
    return value,parser
def spans(value,size=768,overlap=64):
    integer(size,128,2048);integer(overlap,0,min(128,size//4));start=0;result=[]
    while start<len(value):
        end=min(len(value),start+size)
        if end<len(value):
            boundary=value.rfind('\n',start+size//2,end)
            if boundary>start:end=boundary+1
        if value[start:end].strip():result.append((start,end))
        if end==len(value):break
        start=end-overlap
    if len(result)>512:raise Error('CHUNK_LIMIT','A document exceeds 512 chunks; use larger chunks or split the source')
    return result
def make(app,raw,filename,access,source_path=None,size=768,overlap=64,cancel_event=None):
    from .common import check
    filename=text(filename.replace('\\','/').split('/')[-1],'Filename',160);access=acl(access);value,parser=extract(raw,filename);ranges=spans(value,size,overlap);check(cancel_event)
    document=app.store.put('document',dict(filename=filename,source_path=source_path,acl=access,bytes=len(raw),source=digests(raw),extracted=digests(value.encode()),text=value,parser=parser,offset_space='extracted_utf8',chunk_size=size,overlap=overlap),raw)
    positions=[0]
    for character in value:positions.append(positions[-1]+len(character.encode()))
    chunks=[];markers=set(app.marker_registry())
    for index,(start,end) in enumerate(ranges):
        check(cancel_event);binding=uid();nonce=secrets.token_hex(16);token='RAGC_'+nonce+'_'+sha(dict(document=document['id'],binding=binding,tenant=access['tenant']))[:16]
        if token in markers:raise Error('MARKER_COLLISION','Marker collision detected; ingestion refused')
        markers.add(token);content=value[start:end];p=dict(document=document['id'],document_sha256=document['sha256'],index=index,binding=binding,tenant=access['tenant'],acl_sha256=sha(access),char_start=start,char_end=end,byte_start=positions[start],byte_end=positions[end],line_start=value.count('\n',0,start)+1,line_end=value.count('\n',0,end-1)+1,page_start=value.count('\f',0,start)+1,page_end=value.count('\f',0,end-1)+1,text=content,digests=digests(content.encode()),marker=token,marker_sha256=sha(token),instrumented=content+'\n[verification:'+token+']')
        chunks.append(app.store.put('chunk',p))
    return document,chunks
