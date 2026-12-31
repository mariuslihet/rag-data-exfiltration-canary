import json,os,sqlite3
import pytest
from canary.common import Error,canonical,sha,digests
from conftest import item

def test_same_size_mirror_edit_with_restored_timestamps_invalidates_cache(app):
    app.principal_set('reader','alpha',[],0);app.store.verify();path=app.store.mirror;stat=path.stat();raw=path.read_bytes();altered=raw.replace(b'record_created',b'record_crEated',1);assert len(raw)==len(altered) and raw!=altered;path.write_bytes(altered);os.utime(path,ns=(stat.st_atime_ns,stat.st_mtime_ns))
    with pytest.raises(Error,match='chain differs'):app.store.verify()

def test_external_sqlite_record_and_digest_edit_still_requires_creation_witness(app):
    record=app.store.put('operator_note',{'text':'Actual retained operation evidence'});app.store.get(record['id']);body={key:record[key] for key in ['id','kind','created','payload']};body['payload']['text']='Externally altered operation evidence'
    with sqlite3.connect(app.store.directory/'canary.sqlite') as other:other.execute('UPDATE records SET body=?,digest=? WHERE id=?',(canonical(body),sha(body),record['id']))
    with pytest.raises(Error,match='witness differs'):app.store.get(record['id'])

def test_external_audit_edit_invalidates_verified_generation(app):
    record=app.store.put('operator_note',{'text':'Actual original event'});app.store.verify()
    with sqlite3.connect(app.store.directory/'canary.sqlite') as other:other.execute('UPDATE audit SET digest=?',('0'*64,))
    with pytest.raises(Error,match='chain differs'):app.store.verify()

def test_blob_and_mutable_blob_digest_cannot_override_immutable_original(app):
    corpus=app.ingest([item('Actual original bytes')],'Original');document=corpus['payload']['documents'][0]['id'];changed=b'Altered retained source';values=digests(changed);app.store.db.execute('UPDATE blobs SET raw=?,sha256=?,blake3=? WHERE owner=?',(changed,values['sha256'],values['blake3'],document));app.store.db.commit()
    with pytest.raises(Error,match='immutable document'):app.store.blob(document)

def test_cache_returns_detached_verification_summary(app):
    app.store.put('operator_note',{'text':'Actual operation'});result=app.store.verify();result['head']='changed by caller';assert app.store.verify()['head']!=result['head'];assert app.store.integrity()['valid']
