"""Immutable records and original bytes with an independently mirrored audit chain."""
import hashlib,json,os,sqlite3,threading
from pathlib import Path
from .common import Error,canonical,parse,sha,uid,now,digests

class Store:
    def __init__(self,directory):
        if Path(directory).is_symlink():raise Error('STATE','Linked state is not supported')
        self.directory=Path(directory).resolve();self.directory.mkdir(parents=True,exist_ok=True);self.lock=threading.RLock()
        if self.directory.is_symlink():raise Error('STATE','Linked state is not supported')
        self.lease=(self.directory/'state.lock').open('a+b');self.lease.seek(0,2)
        if not self.lease.tell():self.lease.write(b'0');self.lease.flush()
        self.lease.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self.lease.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self.lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:self.lease.close();raise Error('STATE_BUSY','Use the owning live API or a separate state directory')
        self.db=sqlite3.connect(self.directory/'canary.sqlite',check_same_thread=False);self.db.row_factory=sqlite3.Row;self.db.execute('PRAGMA foreign_keys=ON');self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,kind TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS blobs(owner TEXT PRIMARY KEY REFERENCES records(id),raw BLOB NOT NULL,sha256 TEXT NOT NULL,blake3 TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);');self.db.commit();self.mirror=self.directory/'audit.jsonl'
        try:self.integrity()
        except BaseException:self.close();raise
    def close(self):
        if getattr(self,'db',None):self.db.close();self.db=None
        if not self.lease.closed:self.lease.close()
    def verify(self,force=False):
        with self.lock:
            raw=self.mirror.read_bytes() if self.mirror.exists() else b''
            signature=(self.db.execute('PRAGMA data_version').fetchone()[0],self.db.total_changes,hashlib.sha256(raw).digest())
            if not force and getattr(self,'_verified_signature',None)==signature:return dict(self._verified_summary)
            rows=self.db.execute('SELECT * FROM audit ORDER BY seq').fetchall();lines=raw.splitlines(keepends=True);witnesses={};kinds={}
            if len(rows)!=len(lines):raise Error('AUDIT_CORRUPT','SQLite and independent JSONL lengths differ; preserve state')
            previous='0'*64
            for index,(row,line) in enumerate(zip(rows,lines),1):
                body=parse(row['body'])
                if not line.endswith(b'\n') or body.get('seq')!=index or row['seq']!=index or body.get('previous')!=previous or sha(body)!=row['digest'] or parse(line)!=dict(body=body,sha256=row['digest']):raise Error('AUDIT_CORRUPT','Audit chain differs at '+str(index))
                previous=row['digest']
                if body['event']=='record_created':
                    key=body['data']['id'];witnesses.setdefault(key,[]).append(dict(data=body['data'],seq=row['seq'],digest=row['digest']));kinds.setdefault(body['data']['kind'],set()).add(key)
            self._witnesses=witnesses;self._kind_expected=kinds;self._verified_signature=signature;self._verified_summary=dict(valid=True,events=len(rows),head=previous)
            return dict(self._verified_summary)
    def _audit(self,kind,data):
        last=self.db.execute('SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1').fetchone();body=dict(seq=last['seq']+1 if last else 1,time=now(),event=kind,data=data,previous=last['digest'] if last else '0'*64);digest=sha(body)
        self.db.execute('INSERT INTO audit VALUES(?,?,?)',(body['seq'],canonical(body),digest))
        with self.mirror.open('ab') as stream:stream.write((canonical(dict(body=body,sha256=digest))+'\n').encode());stream.flush();os.fsync(stream.fileno())
        return dict(seq=body['seq'],sha256=digest)
    def put(self,kind,payload,raw=None):
        with self.lock:
            self.verify();payload=parse(canonical(payload))
            if len(canonical(payload).encode())>16777216:raise Error('REPORT_LIMIT','Record exceeds 16 MiB')
            body=dict(id=uid(),kind=kind,created=now(),payload=payload);digest=sha(body)
            with self.db:
                self.db.execute('INSERT INTO records VALUES(?,?,?,?)',(body['id'],kind,canonical(body),digest))
                if raw is not None:
                    values=digests(raw);self.db.execute('INSERT INTO blobs VALUES(?,?,?,?)',(body['id'],raw,values['sha256'],values['blake3']))
                receipt=self._audit('record_created',dict(id=body['id'],kind=kind,sha256=digest))
            return dict(body,sha256=digest,receipt=receipt)
    def get(self,identifier,kind=None):
        if not isinstance(identifier,str) or not __import__('re').fullmatch('[a-f0-9]{32}',identifier):raise Error('ID','Use an actual record UUID')
        with self.lock:
            self.verify();row=self.db.execute('SELECT * FROM records WHERE id=?',(identifier,)).fetchone()
            if not row or kind is not None and row['kind']!=kind:raise Error('NOT_FOUND','Record not found')
            body=parse(row['body'])
            if body.get('id')!=identifier or body.get('kind')!=row['kind'] or sha(body)!=row['digest']:raise Error('RECORD_CORRUPT','Stored content differs')
            events=self._witnesses.get(identifier,[])
            if len(events)!=1 or events[0]['data']!=dict(id=identifier,kind=row['kind'],sha256=row['digest']):raise Error('RECORD_CORRUPT','Creation witness differs')
            return dict(body,sha256=row['digest'],receipt=dict(seq=events[0]['seq'],sha256=events[0]['digest']))
    def list(self,kind,limit=200):
        with self.lock:
            self.verify();ids=[row['id'] for row in self.db.execute('SELECT id FROM records WHERE kind=? ORDER BY rowid DESC',(kind,))];expected=self._kind_expected.get(kind,set())
            if expected!=set(ids):raise Error('INVENTORY_CORRUPT','Typed record inventory differs from its creation witnesses')
            if len(ids)>limit:raise Error('RECORD_LIMIT','Typed record inventory exceeds its explicit read bound')
            return [self.get(identifier,kind) for identifier in ids]
    def blob(self,identifier):
        record=self.get(identifier)
        with self.lock:
            row=self.db.execute('SELECT * FROM blobs WHERE owner=?',(identifier,)).fetchone()
            if not row:raise Error('BLOB','Original bytes unavailable')
            if digests(row['raw'])!={key:row[key] for key in ['sha256','blake3']}:raise Error('BLOB_CORRUPT','Original bytes differ')
            if record['kind']=='document' and digests(row['raw'])!=record['payload']['source']:raise Error('BLOB_CORRUPT','Original bytes differ from the immutable document creation witness')
            return row['raw']
    def integrity(self):
        with self.lock:
            audit=self.verify(force=True);expected=set(self._witnesses);actual={r['id'] for r in self.db.execute('SELECT id FROM records')}
            if expected!=actual:raise Error('INVENTORY_CORRUPT','Record inventory differs from creation witnesses')
            for identifier in actual:self.get(identifier)
            for row in self.db.execute('SELECT owner FROM blobs'):self.blob(row['owner'])
            if {r['id'] for r in self.db.execute("SELECT id FROM records WHERE kind='document'")}!={r['owner'] for r in self.db.execute('SELECT owner FROM blobs')}:raise Error('BLOB_CORRUPT','Original document-byte inventory differs')
            if self.db.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or self.db.execute('PRAGMA foreign_key_check').fetchone() is not None:raise Error('STORE_CORRUPT','SQLite consistency check failed')
            return dict(audit,records=len(actual),sqlite='ok')
