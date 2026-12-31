"""Actual-input preflight and safe in-memory document archive ingestion."""
import base64,io,re,stat,zipfile
from pathlib import Path,PurePosixPath
from .common import Error,check,decode,digests,fields,sha,text
from . import corpus
from .streams import security_fingerprint

def preflight(app,items,name,chunk_size=768,overlap=64):
    text(name,'Corpus name',120)
    if not isinstance(items,list) or not 1<=len(items)<=64:raise Error('CORPUS','Supply 1–64 actual files')
    rows=[];total=0
    for item in items:
        if not isinstance(item,dict) or not isinstance(item.get('filename'),str):raise Error('INPUT','Actual filename text is required')
        text(item['filename'].replace('\\','/').split('/')[-1],'Filename',160)
        fields(item,{'filename','content_base64','acl'},{'source_path'});raw=decode(item['content_base64']);access=corpus.acl(item['acl']);value,parser=corpus.extract(raw,item['filename']);ranges=corpus.spans(value,chunk_size,overlap)
        if item.get('source_path') is not None:
            from .common import read
            path=Path(item['source_path'])
            if path.is_symlink() or read(path)!=raw:raise Error('SOURCE_DRIFT','Actual file bytes differ from supplied preflight input')
        total+=len(ranges);rows.append(dict(filename=item['filename'],source=digests(raw),parser=parser,extracted_characters=len(value),chunks=len(ranges),acl_sha256=sha(access)))
    if len(app.records('document'))+len(items)>256 or len(app.records('chunk'))+total>2048:raise Error('CAPACITY','Actual planned import exceeds retained document/chunk capacity')
    return app.store.put('import_plan',dict(name=name,rows=rows,input_sha256=sha(items),chunk_size=chunk_size,overlap=overlap,security_sha256=security_fingerprint(app),coverage='Actual bounded parsing, source-byte matching, ACL checks, chunk estimates and current capacity before import. No document, marker, vector or answer has been published by this plan.'))

def commit(app,plan,items,expected_sha256,cancel_event=None):
    source=app.store.get(plan,'import_plan');p=source['payload']
    if source['sha256']!=expected_sha256 or sha(items)!=p['input_sha256'] or security_fingerprint(app)!=p['security_sha256']:raise Error('STALE_IMPORT_PLAN','Actual input, plan or security state changed; preflight again')
    result=app.ingest(items,p['name'],p['chunk_size'],p['overlap'],cancel_event)
    return app.store.put('import_commit',dict(plan=plan,corpus=result['id'],coverage='Imported the exact preflight-bound actual inputs. Retained originals and their ordinary corpus record are authoritative; this is not an OS-level atomic filesystem transaction.'))

def member_name(value):
    if not isinstance(value,str) or len(value)>240 or '\x00' in value:raise Error('ARCHIVE_PATH','Invalid bounded archive member name')
    name=value.replace('\\','/');path=PurePosixPath(name)
    if path.is_absolute() or any(part in {'..','.',''} or ':' in part or part.endswith((' ','.')) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?',part) for part in name.rstrip('/').split('/')):raise Error('ARCHIVE_PATH','Archive member is not a portable relative document path')
    return name.rstrip('/')

def archive_ingest(app,filename,content_base64,access,name,cancel_event=None):
    text(filename,'Archive filename',160);access=corpus.acl(access);raw=decode(content_base64);items=[];members=[];seen=set()
    if Path(filename).suffix.lower()!='.zip':raise Error('ARCHIVE','Only actual ZIP document containers are supported')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos=archive.infolist()
            if len(infos)>128:raise Error('ARCHIVE_LIMIT','Archive member count exceeds 128 including directories')
            for entry in infos:
                check(cancel_event);member=member_name(entry.filename)
                if stat.S_ISLNK(entry.external_attr>>16) or entry.flag_bits&1:raise Error('ARCHIVE','Linked or encrypted members are refused')
                if member.casefold() in seen:raise Error('ARCHIVE','Case-colliding or duplicate archive paths are refused')
                seen.add(member.casefold())
                if entry.is_dir():continue
                suffix=PurePosixPath(member).suffix.lower()
                if suffix not in corpus.EXTENSIONS or entry.file_size>1048576:raise Error('ARCHIVE','Unsupported, nested or oversized archive member')
                with archive.open(entry) as stream:data=stream.read(1048577)
                if len(data)>1048576 or len(data)!=entry.file_size:raise Error('ARCHIVE_LIMIT','Actual expanded member bytes exceed their bound')
                projection=sha(member)[:12]+'-'+PurePosixPath(member).name
                items.append(dict(filename=projection,content_base64=base64.b64encode(data).decode(),acl=access));members.append(dict(path=member,source=digests(data)))
                if len(items)>64:raise Error('ARCHIVE_LIMIT','At most 64 actual document members per archive')
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError) as error:raise Error('ARCHIVE','Actual ZIP parsing failed; no document was imported') from error
    preflight(app,items,name);check(cancel_event);container=app.store.put('archive_source',dict(filename=filename,source=digests(raw),content_base64=content_base64,coverage='Actual original ZIP bytes, retained as operator evidence. Members are parsed in memory and never extracted to filesystem paths.'))
    result=app.ingest(items,name,cancel_event=cancel_event);links=[]
    for member,document in zip(members,result['payload']['documents']):links.append(app.store.put('archive_member',dict(archive=container['id'],document=document['id'],path=member['path'],source=member['source']))['id'])
    return app.store.put('archive_import',dict(archive=container['id'],corpus=result['id'],members=links,coverage='Actual original archive, exact expanded member-byte digests and ordinary tenant-bound corpus lineage. No archive code, tool or embedded URL is executed.'))
