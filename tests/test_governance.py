import pytest
from conftest import item
from canary import governance,workflows
from canary.common import Error

def attributes(app,document,**changes):
    values=dict(compartments=[],allowed_purposes=[],tags=[],source_group='group',reason='Actual operator assignment',expected_revision=0);values.update(changes);return governance.document_attributes(app,document,**values)

def test_compartments_and_purpose_restrict_actual_sources_before_ranking(workspace):
    app,_,index,chunks=workspace;document=chunks[0]['payload']['document'];attributes(app,document,compartments=['project'],allowed_purposes=['audit']);assert not app.retrieve(index['id'],'reader','source')['payload']['selected'];assert app.scan('reader',{'logs':chunks[0]['payload']['marker']})['payload']['decision']=='BLOCK'
    governance.principal_context(app,'reader',['project'],'audit','Actual contextual grant',0);assert app.retrieve(index['id'],'reader','source')['payload']['selected'];assert app.scan('reader',{'logs':chunks[0]['payload']['marker']})['payload']['decision']=='PASS'

def test_tag_filter_excludes_before_corpus_statistics_and_records_denials(workspace):
    app,_,index,chunks=workspace;attributes(app,chunks[0]['payload']['document'],tags=['approved']);governance.retrieval_policy(app,index['id'],'reader',4,12000,1,1,0,['other'],True,'Require actual source tag',0);r=app.retrieve(index['id'],'reader','source')['payload'];assert not r['eligible_ids'];assert any('REQUIRED_RETRIEVAL_TAG_MISSING' in row['reasons'] for row in r['denied'])

def test_policy_caps_budgets_and_deduplicates_only_authorized_actual_sources(app):
    app.principal_set('reader','alpha',[],0);c=app.ingest([item('Actual source bytes retention policy.',filename='one.txt'),item('Actual source bytes retention policy.',filename='two.txt'),item('Actual source audit ledger records.',filename='three.txt')],'Actual duplicates');index=app.index_build(c['id']);governance.retrieval_policy(app,index['id'],'reader',3,2048,1,3,0,[],True,'Bounded source diversity',0);r=app.retrieve(index['id'],'reader','actual source',k=16,max_bytes=20000)['payload'];assert r['context_bytes']<=2048 and len(r['selected'])==2;assert any(row['reason']=='NORMALIZED_DUPLICATE' for row in r['selection_denials']);assert workflows.verify_evidence(workflows.evidence(app,app.records('retrieval')[-1]['id']))['valid']
