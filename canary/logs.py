"""Bounded real UTF-8 log tail inspection with witnessed, non-content cursors."""
import codecs,hashlib
from pathlib import Path
from .common import Error,check,ident,integer,read,text
from . import controls

MAX_FILE=16*1024*1024
TAIL=4096

def source(path):
    raw=Path(path)
    if not raw.is_absolute() or raw.is_symlink() or not raw.is_file():raise Error('LOG_PATH','Supply an explicit existing absolute regular file path')
    resolved=raw.resolve()
    if any(p.is_symlink() for p in [raw,*raw.parents]) or resolved!=raw.absolute():raise Error('LOG_PATH','Linked or escaping log paths are refused')
    stat=resolved.stat()
    if stat.st_size>MAX_FILE:raise Error('LOG_LIMIT','Select a log file no larger than 16 MiB')
    return resolved,dict(device=stat.st_dev,inode=stat.st_ino)

def open_cursor(app,name,path,principal,reason):
    ident(name);app.principal(principal);text(reason,'Log cursor reason',1000);actual,identity=source(path)
    return controls.write(app,'log_cursor','name',name,dict(path=str(actual),principal=principal,offset=0,prefix_sha256=hashlib.sha256(b'').hexdigest(),file_identity=identity,reason=reason,last_report=None),0)

def reset(app,name,reason,expected_revision):
    ident(name);text(reason,'Log reset reason',1000);old=controls.head(app,'log_cursor','name',name)
    if not old:raise Error('LOG_CURSOR','Log cursor is absent')
    p=old['payload'];path,identity=source(p['path']);app.principal(p['principal'])
    return controls.write(app,'log_cursor','name',name,dict(path=str(path),principal=p['principal'],offset=0,prefix_sha256=hashlib.sha256(b'').hexdigest(),file_identity=identity,reason=reason,last_report=None),expected_revision)

def poll(app,name,expected_revision,max_new_bytes=32768,cancel_event=None):
    ident(name);integer(expected_revision,1,10000);integer(max_new_bytes,1024,32768);row=controls.head(app,'log_cursor','name',name)
    if not row or row['payload']['revision']!=expected_revision:raise Error('STALE_CONTROL','Use the exact current log cursor revision')
    p=row['payload'];app.principal(p['principal']);path,identity=source(p['path']);offset=p['offset'];check(cancel_event)
    if identity!=p['file_identity']:raise Error('LOG_ROTATED','Actual file identity changed; review and explicitly reset to scan from byte zero')
    with path.open('rb') as stream:
        prefix=stream.read(offset)
        if len(prefix)!=offset or hashlib.sha256(prefix).hexdigest()!=p['prefix_sha256']:raise Error('LOG_PREFIX_CHANGED','Previously observed bytes changed or were truncated; explicitly reset after review')
        added=stream.read(max_new_bytes)
    decoder=codecs.getincrementaldecoder('utf-8')('strict')
    try:decoder.decode(added,final=False)
    except UnicodeError as error:raise Error('LOG_ENCODING','Log bytes must be valid UTF-8; cursor has not advanced') from error
    pending=decoder.getstate()[0];complete=added[:len(added)-len(pending)] if pending else added
    if not complete:return dict(name=name,cursor=row['id'],revision=expected_revision,offset=offset,new_bytes=0,pending_utf8_bytes=len(pending),report=None,decision='NO_COMPLETE_NEW_BYTES',released=False)
    tail=prefix[-TAIL:];window=None
    for trim in range(min(3,len(tail))+1):
        try:window=(tail[trim:]+complete).decode('utf-8-sig' if offset==0 else 'utf-8');break
        except UnicodeDecodeError as error:
            if error.start>3:raise Error('LOG_ENCODING','Retained boundary bytes are invalid UTF-8; cursor has not advanced') from error
    if window is None:raise Error('LOG_ENCODING','Cannot align actual retained UTF-8 boundary')
    check(cancel_event);current,current_identity=source(str(path));observed=prefix+complete
    with current.open('rb') as stream:stable=stream.read(len(observed))==observed
    if not stable or current_identity!=identity:raise Error('LOG_CHANGED','Actual observed bytes changed while reading; no cursor was advanced')
    report=app.scan_minimal(p['principal'],dict(log=window),cancel_event=cancel_event);check(cancel_event)
    cursor=controls.write(app,'log_cursor','name',name,dict(p,offset=len(observed),prefix_sha256=hashlib.sha256(observed).hexdigest(),last_report=report['id'],reason='Actual appended-byte inspection'),expected_revision)
    return app.store.put('log_poll',dict(name=name,principal=p['principal'],cursor=cursor['id'],previous_cursor=row['id'],revision=cursor['payload']['revision'],byte_start=offset,byte_end=len(observed),new_bytes=len(complete),overlap_bytes=len(tail),pending_utf8_bytes=len(pending),report=report['id'],decision=report['payload']['decision'],released=False,coverage='Actual appended UTF-8 bytes plus up to 4,096 prior bytes for bounded split-carrier detection. Cursor/poll records retain hashes, offsets and minimized findings, not raw log content. Previously observed prefix bytes and file identity are rechecked. Overlap may repeat observations; this is not unique-event counting or exhaustive long-range covert-channel detection. No model is invoked and PASS is not a release authorization.'))

def inspect(app,name):
    ident(name);row=controls.head(app,'log_cursor','name',name)
    if not row:raise Error('LOG_CURSOR','Log cursor is absent')
    p=row['payload'];path,identity=source(p['path'])
    with path.open('rb') as stream:prefix=stream.read(p['offset'])
    matches=identity==p['file_identity'] and len(prefix)==p['offset'] and hashlib.sha256(prefix).hexdigest()==p['prefix_sha256']
    return dict(cursor=row,observed_prefix_matches=matches,current_size=path.stat().st_size,coverage='Actual file metadata and previously observed prefix digest check; no new content is scanned or copied.')
