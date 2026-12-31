import base64,codecs
import pytest
from canary.common import Error
from canary.detector import redact

def b64(value):return base64.b64encode(value.encode()).decode()
def hexed(value):return value.encode().hex()

def test_actual_marker_split_at_every_boundary_across_mixed_encodings(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];pairs=[(b64,hexed),(hexed,b64),(lambda s:s[::-1],lambda s:codecs.encode(s,'rot13'))]
    for boundary in range(1,len(marker)):
        for left,right in pairs:
            actual={'first':left(marker[:boundary]),'second':right(marker[boundary:])};report=app.scan('reader',actual)['payload'];assert report['decision']=='BLOCK',(boundary,left,right);assert any(row['chunk']==chunks[1]['id'] for row in report['hits']);assert redact(actual,report) is None

def test_authorized_fragmented_marker_remains_authorized(workspace):
    app,_,_,chunks=workspace;marker=chunks[0]['payload']['marker'];report=app.scan('reader',{'first':b64(marker[:27]),'second':hexed(marker[27:])})['payload'];assert report['decision']=='PASS';assert report['hits'] and all(row['authorized'] for row in report['hits'])

def test_unrelated_short_carriers_do_not_invent_registered_origins(workspace):
    app,_,_,_=workspace;report=app.scan('reader',{'first':b64('Actual unrelated carrier'),'second':hexed('Another unrelated value')})['payload'];assert report['hits']==[]
