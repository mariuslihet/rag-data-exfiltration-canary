"""Local CI exports derived only from actual immutable scans and labelled suites."""
import json,re,xml.etree.ElementTree as ET
from .common import Error,sha

def sarif(app,record):
    if record['kind'] not in {'scan','scan_minimal'}:raise Error('REPORT_FORMAT','SARIF export requires an actual scan or minimized-scan record')
    results=[];rules={};artifacts={}
    for finding in record['payload']['findings']:
        kind=finding['kind'];rule='RAG.'+kind;rules[rule]=dict(id=rule,name=kind,shortDescription=dict(text='Observed '+kind.lower().replace('_',' ')))
        safe={'chunk','document','source_sha256','source_blake3','chunk_sha256','document_sha256','authorized'}
        result=dict(ruleId=rule,level='error',message=dict(text='Actual channel finding: '+kind),properties=dict({key:value for key,value in finding.items() if key in safe},channel_path_sha256=sha(finding.get('path'))))
        if finding.get('chunk'):
            chunk=app.chunk(finding['chunk']);document=app.document(chunk['payload']['document']);p=chunk['payload'];uri='documents/'+document['id']+'/extracted.txt';artifacts[uri]=dict(location=dict(uri=uri),hashes=dict(sha256=document['payload']['extracted']['sha256']))
            result['locations']=[dict(physicalLocation=dict(artifactLocation=dict(uri=uri),region=dict(startLine=p['line_start'],endLine=p['line_end'],charOffset=p['char_start'],charLength=p['char_end']-p['char_start'])),logicalLocations=[dict(name=chunk['id'],kind='member')])];result['properties']['offset_space']='extracted_utf8';result['properties']['original_source_sha256']=document['payload']['source']['sha256']
        results.append(result)
    return json.dumps({'version':'2.1.0','$schema':'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json','runs':[dict(tool=dict(driver=dict(name='RAG Data Exfiltration Canary',rules=list(rules.values()))),columnKind='unicodeCodePoints',artifacts=list(artifacts.values()),results=results,properties=dict(report=record['id'],coverage='Actual deterministic scan findings only. Source text, host paths and literal marker values are omitted. Regions refer to retained extracted text, not original PDF/CSV object byte positions.'))]},ensure_ascii=False,indent=2)

def junit(record):
    if record['kind'] not in {'scan_suite','retrieval_suite','regression','guard_suite'}:raise Error('REPORT_FORMAT','JUnit export requires an actual labelled suite/regression record')
    cases=record['payload']['cases'];failures=sum(not row['passed'] for row in cases);root=ET.Element('testsuite',name=record['kind'],tests=str(len(cases)),failures=str(failures),errors='0',skipped='0')
    for index,row in enumerate(cases):
        name=str(row.get('id',row.get('baseline',index))).encode('utf-8','backslashreplace').decode();name=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]',lambda m:'U+%04X'%ord(m[0]),name)
        case=ET.SubElement(root,'testcase',name=name,classname='rag_canary.'+record['kind'])
        if not row['passed']:ET.SubElement(case,'failure',message='Actual retained case did not meet its explicit labels or comparison gate').text=json.dumps(row,ensure_ascii=True)
    return ET.tostring(root,encoding='unicode',xml_declaration=False)
