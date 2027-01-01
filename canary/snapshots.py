"""Bounded local snapshots and verified restore into a new state directory."""
import hashlib,os,sqlite3,tempfile,zipfile
from pathlib import Path
from blake3 import blake3
from .common import ROOT,Error,canonical,check,fields,parse,uid

FILES={'canary.sqlite','audit.jsonl'}

def bound(value):
    if type(value)is not int or value<1:raise Error('SNAPSHOT_LIMIT','An explicit positive maximum byte budget is required')
    return value

def inventory(path,maximum):
    sha=hashlib.sha256();b3=blake3();count=0
    with path.open('rb') as stream:
        while raw:=stream.read(65536):
            count+=len(raw)
            if count>maximum:raise Error('SNAPSHOT_LIMIT','Actual snapshot bytes exceed the configured budget')
            sha.update(raw);b3.update(raw)
    return dict(bytes=count,sha256=sha.hexdigest(),blake3=b3.hexdigest())

def create(app,max_bytes,cancel_event=None):
    maximum=bound(max_bytes);directory=app.store.directory/'snapshots';directory.mkdir(exist_ok=True);target=directory/(uid()+'.zip');created=False
    try:
        with tempfile.TemporaryDirectory(prefix='snapshot-',dir=app.store.directory) as temporary:
            work=Path(temporary)
            with app.store.lock:
                audit=app.store.integrity();page_size=app.store.db.execute('PRAGMA page_size').fetchone()[0]
                def progress(status,remaining,total):
                    check(cancel_event)
                    if total*page_size>maximum:raise Error('SNAPSHOT_LIMIT','Actual database exceeds the configured snapshot budget')
                destination=sqlite3.connect(work/'canary.sqlite')
                try:app.store.db.backup(destination,pages=128,progress=progress)
                finally:destination.close()
                (work/'audit.jsonl').write_bytes(app.store.mirror.read_bytes() if app.store.mirror.exists() else b'')
                if app.store.integrity()['head']!=audit['head']:raise Error('SNAPSHOT_RACE','State changed while capturing its independent audit mirror')
            files={name:inventory(work/name,maximum) for name in sorted(FILES)};manifest=dict(format='canary-workspace-snapshot-v1',files=files,audit={key:audit[key] for key in ['events','head']});manifest_raw=canonical(manifest).encode()
            if sum(row['bytes'] for row in files.values())+len(manifest_raw)>maximum:raise Error('SNAPSHOT_LIMIT','Combined database, audit and manifest exceed the configured budget')
            archive=zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED);created=True
            with archive:
                for name in sorted(FILES):check(cancel_event);archive.write(work/name,name)
                archive.writestr('manifest.json',manifest_raw)
            artifact=inventory(target,maximum);check(cancel_event)
        return app.store.put('workspace_snapshot',dict(path=str(target),artifact=artifact,max_bytes=maximum,audit=manifest['audit'],coverage='Actual consistent SQLite backup and independent JSONL prefix. The snapshot precedes this receipt and contains sensitive original sources and credential hashes, but no model/runtime files or runtime API keys.'))
    except BaseException:
        if created:target.unlink(missing_ok=True)
        raise

def unpack(source,work,maximum):
    source=Path(source)
    if source.is_symlink() or source.stat().st_size>maximum:raise Error('SNAPSHOT_LIMIT','Linked or over-budget snapshot input refused')
    try:
        with zipfile.ZipFile(source) as archive:
            infos=archive.infolist()
            if len(infos)!=3 or {row.filename for row in infos}!=FILES|{'manifest.json'}:raise Error('SNAPSHOT_FORMAT','Snapshot must contain exactly the fixed database, audit and manifest members')
            if sum(row.file_size for row in infos)>maximum or any(row.flag_bits&1 for row in infos):raise Error('SNAPSHOT_LIMIT','Encrypted or over-budget expanded snapshot refused')
            total=0
            for entry in infos:
                with archive.open(entry) as stream,(work/entry.filename).open('xb') as output:
                    count=0
                    while raw:=stream.read(65536):
                        total+=len(raw);count+=len(raw)
                        if total>maximum:raise Error('SNAPSHOT_LIMIT','Actual expanded snapshot exceeds its budget')
                        output.write(raw)
                    if count!=entry.file_size:raise Error('SNAPSHOT_FORMAT','Actual member size differs')
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError) as error:raise Error('SNAPSHOT_FORMAT','Actual snapshot ZIP parsing failed') from error
    manifest=parse((work/'manifest.json').read_bytes());fields(manifest,{'format','files','audit'})
    if manifest['format']!='canary-workspace-snapshot-v1' or set(manifest['files'])!=FILES:raise Error('SNAPSHOT_FORMAT','Unknown snapshot format or file inventory')
    for name in FILES:
        if inventory(work/name,maximum)!=manifest['files'][name]:raise Error('SNAPSHOT_DIGEST','Actual snapshot member digest differs')
    return manifest

def validate_directory(work,manifest,checkpoint=None):
    from .app import App
    # Inspect as read-only before application initialization can perform writes.
    expected={'records':'CREATE TABLE records(id TEXT PRIMARY KEY,kind TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL)','blobs':'CREATE TABLE blobs(owner TEXT PRIMARY KEY REFERENCES records(id),raw BLOB NOT NULL,sha256 TEXT NOT NULL,blake3 TEXT NOT NULL)','audit':'CREATE TABLE audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)'}
    connection=sqlite3.connect((work/'canary.sqlite').resolve().as_uri()+'?mode=ro',uri=True)
    try:
        objects=connection.execute("SELECT name,type,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        if {name for name,kind,sql in objects if kind=='table'}!=set(expected):raise Error('SNAPSHOT_SCHEMA','Snapshot table inventory is not the supported registry schema')
        for name,kind,sql in objects:
            if kind not in {'table','index'}:raise Error('SNAPSHOT_SCHEMA','Snapshot contains unsupported views or triggers')
            if kind=='table' and ''.join(sql.split()).upper()!=''.join(expected[name].split()).upper():raise Error('SNAPSHOT_SCHEMA','Snapshot table definition differs from the supported registry')
    finally:connection.close()
    app=App(work)
    try:
        result=app.store.integrity()
        if any(result[key]!=manifest['audit'][key] for key in ['events','head']):raise Error('SNAPSHOT_AUDIT','Restored chain differs from the captured snapshot head')
        if checkpoint is not None:
            from .checkpoints import evaluate
            if evaluate(app,checkpoint)['decision']!='PASS':raise Error('SNAPSHOT_CHECKPOINT','Snapshot is older than or differs from the independently supplied checkpoint')
        markers=app.marker_registry()
        for row in app.records('index'):app.index(row['id'],_historical=True)
        return dict(valid=True,records=result['records'],audit_events=result['events'],audit_head=result['head'],markers=len(markers),model_loaded=False,coverage='Internal content, originals, marker/index bindings and independent audit continuity. This does not authenticate a snapshot publisher or prove model claims. Restored in-flight jobs are interrupted when a worker starts; no inference is replayed.')
    finally:app.close()

def verify(source,max_bytes,checkpoint=None):
    maximum=bound(max_bytes);temporary_root=ROOT/'data/snapshot-verification';temporary_root.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='verify-',dir=temporary_root) as temporary:
        work=Path(temporary);manifest=unpack(source,work,maximum);return validate_directory(work,manifest,checkpoint)

def restore(source,target,max_bytes,checkpoint=None):
    maximum=bound(max_bytes);target=Path(target).absolute()
    if target.exists() or target.is_symlink():raise Error('RESTORE_TARGET','Restore requires a new absent target directory; existing state is never overwritten')
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.canary-restore-',dir=target.parent) as temporary:
        work=Path(temporary)/'state';work.mkdir();manifest=unpack(source,work,maximum);result=validate_directory(work,manifest,checkpoint)
        if target.exists():raise Error('RESTORE_TARGET','Target appeared during verification; nothing was overwritten')
        os.rename(work,target)
    return dict(result,target=str(target.resolve()),coverage=result['coverage']+' Published only into a new directory after successful verification. Local GPU configuration is not copied or loaded.')
