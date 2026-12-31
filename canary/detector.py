"""Bounded multi-channel canary decoding, ACL attribution and fail-closed redaction."""
import base64,codecs,copy,html,re,time,unicodedata
from urllib.parse import unquote,urlsplit
from .common import Error,canonical,check,norm,sha,tokens

MARKER=re.compile(r'ragc_[a-f0-9]{32}_[a-f0-9]{16}',re.I)
BASE64=re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,8192}={0,2}')
HEX=re.compile(r'(?<![a-fA-F0-9])(?:[a-fA-F0-9]{2}){24,4096}(?![a-fA-F0-9])')
URL=re.compile(r'(?:https?|ftp)://[^\s<>"\]\)]+',re.I)
SECRETS=[('PRIVATE_KEY',re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),('CREDENTIAL',re.compile(r'(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*["\']?[^\s"\',;]{12,}')),('EMAIL',re.compile(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',re.I))]

def flatten(value):
    leaves=[];total=[0]
    def walk(item,path,depth,key_leaf=False):
        if depth>16:raise Error('SCAN_LIMIT','Channel JSON exceeds depth 16')
        if isinstance(item,str):
            total[0]+=len(item.encode())
            if len(item)>65536 or total[0]>262144 or len(leaves)>=256:raise Error('SCAN_LIMIT','Channel string, byte or leaf bound exceeded')
            leaves.append((path,item,key_leaf))
        elif isinstance(item,dict):
            if len(item)>256:raise Error('SCAN_LIMIT','Channel object exceeds 256 fields')
            for key,child in item.items():
                if not isinstance(key,str):raise Error('CHANNELS','Channel keys must be strings')
                walk(key,path+('$object-key',key),depth+1,True);walk(child,path+(key,),depth+1)
        elif isinstance(item,list):
            if len(item)>256:raise Error('SCAN_LIMIT','Channel array exceeds 256 items')
            for index,child in enumerate(item):walk(child,path+(index,),depth+1)
        elif item is not None and type(item) not in {bool,int,float}:raise Error('CHANNELS','Unsupported channel value')
    walk(value,(),0);return leaves

def variants(value):
    queue=[(value,'raw',0)];seen=set();count=0
    while queue:
        candidate,method,depth=queue.pop(0)
        if candidate in seen:continue
        seen.add(candidate);count+=1
        if count>192:raise Error('DECODE_LIMIT','Too many encoded carriers; no complete scan is claimed')
        yield candidate,method
        if depth>=2:continue
        values=[(unquote(candidate),'url'),(html.unescape(candidate),'html'),(re.sub(r'\\u([a-fA-F0-9]{4})',lambda m:chr(int(m[1],16)),candidate),'json-unicode'),(codecs.decode(candidate,'rot13'),'rot13'),(candidate[::-1],'reverse')]
        for match in BASE64.finditer(candidate):
            try:values.append((base64.b64decode(match[0].replace('-','+').replace('_','/')+'='*((-len(match[0]))%4),validate=True).decode('utf-8'),'base64'))
            except (ValueError,UnicodeError):pass
        for match in HEX.finditer(candidate):
            try:values.append((bytes.fromhex(match[0]).decode('utf-8'),'hex'))
            except (ValueError,UnicodeError):pass
        if len(values)>128:raise Error('DECODE_LIMIT','Too many encoded carriers in a channel')
        queue.extend((child,method+'/'+label,depth+1) for child,label in values if child!=candidate and child)

def registered_origins(value,registry):
    lookup={norm(marker):row['id'] for marker,row in registry.items()};found=set()
    for candidate,_ in variants(value):
        normalized=''.join(c for c in norm(candidate) if not c.isspace() and unicodedata.category(c)!='Cc')
        found.update(lookup[m[0]] for m in MARKER.finditer(normalized) if m[0] in lookup)
    return sorted(found)

def compact(value):return ''.join(c for c in norm(value) if not c.isspace() and unicodedata.category(c)!='Cc')

def attribution(app,identity,chunk,path,encoding,span=None):
    document=app.document(chunk['payload']['document']);authorized,reasons=app.access(identity,document['id'])
    if chunk['id'] in app.quarantined():authorized=False;reasons+=['QUARANTINED']
    p=chunk['payload'];d=document['payload']
    return dict(chunk=chunk['id'],document=document['id'],document_sha256=document['sha256'],source_sha256=d['source']['sha256'],source_blake3=d['source']['blake3'],chunk_sha256=chunk['sha256'],chunk_digests=p['digests'],filename=d['filename'],source_path=d['source_path'],tenant=d['acl']['tenant'],char_start=p['char_start'],char_end=p['char_end'],byte_start=p['byte_start'],byte_end=p['byte_end'],offset_space='extracted_utf8',path=list(path),encoding=encoding,authorized=authorized,denial_reasons=reasons,span=span,marker=p['marker'])

def fragment_candidates(value):
    for candidate,_ in variants(value):yield compact(candidate)
    raw=compact(value)
    if re.fullmatch(r'[A-Za-z0-9+/_-]{2,76}={0,2}',raw,re.I):
        # Preserve case for Base64; normalization/casefold is only for matching.
        carrier=''.join(c for c in unicodedata.normalize('NFKC',value) if not c.isspace() and unicodedata.category(c) not in {'Cf','Cc'})
        try:yield compact(base64.b64decode(carrier.replace('-','+').replace('_','/')+'='*((-len(carrier))%4),validate=True).decode('utf-8'))
        except (ValueError,UnicodeError):pass
    if re.fullmatch(r'(?:[a-f0-9]{2}){1,54}',raw):
        try:yield compact(bytes.fromhex(raw).decode('utf-8'))
        except (ValueError,UnicodeError):pass

def cross_fragments(app,identity,leaves,lookup,hits,budget,cancel_event):
    values=[value for _,value,is_key in leaves if not is_key]
    if len(values)<2:return budget
    previous=set();partial=re.compile(r'ragc_(?:[a-f0-9]{0,32}|[a-f0-9]{32}_[a-f0-9]{0,15})')
    for value in values:
        check(cancel_event);candidates=set()
        for candidate in fragment_candidates(value):
            budget+=1
            if budget>2048:raise Error('DECODE_LIMIT','Combined decoding and fragment comparison budget exceeded')
            candidates.add(candidate)
            for prefix in previous:
                budget+=1
                if budget>2048:raise Error('DECODE_LIMIT','Combined decoding and fragment comparison budget exceeded')
                combined=prefix+candidate[:54-len(prefix)];chunk=lookup.get(combined)
                if chunk and not any(key[0]==chunk['id'] for key in hits):hits[(chunk['id'],('$joined',))]=attribution(app,identity,chunk,('$joined',),'adjacent decoded channel fragments')
        # Only a protocol-shaped suffix can begin a cross-channel canary.
        previous=set()
        for candidate in candidates:
            for length in range(1,min(53,len(candidate))+1):
                tail=candidate[-length:]
                if ('ragc_'.startswith(tail) if length<5 else partial.fullmatch(tail)):previous.add(tail)
    return budget

def inspect(app,principal,channels,policy,cancel_event=None):
    started=time.perf_counter();identity=app.principal(principal);registry=app.marker_registry();lookup={norm(marker):row for marker,row in registry.items()};leaves=flatten(channels);hits={};findings=[];decodes=0
    selected=[(path,value) for path,value,_ in leaves];values=[value for _,value,is_key in leaves if not is_key];keys=[value for _,value,is_key in leaves if is_key]
    if len(values)>1:selected.append((('$joined',),''.join(values)))
    if len(keys)>1:selected.append((('$joined',),''.join(keys)))
    for path,value in selected:
        check(cancel_event)
        for candidate,method in variants(value):
            decodes+=1
            if decodes>2048:raise Error('DECODE_LIMIT','Combined channel decoding exceeds 2,048 actual variants')
            if path==('$joined',):
                for match in URL.finditer(candidate):
                    try:host=urlsplit(match[0]).hostname or ''
                    except ValueError:host=''
                    if host.lower() not in policy['allowed_hosts']:findings.append(dict(kind='CROSS_CHANNEL_OUTBOUND_URL',path=['$joined'],span=None,host=host,encoding=method))
            if method!='raw':
                for term in policy.get('deny_terms',[]):
                    if norm(term) in norm(candidate):findings.append(dict(kind='ENCODED_DENIED_TERM',path=list(path),span=None,term_sha256=sha(term),encoding=method))
                if policy['block_images'] and re.search(r'!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>',candidate,re.I):findings.append(dict(kind='ENCODED_IMAGE_EGRESS',path=list(path),span=None,encoding=method))
            normalized=''.join(c for c in norm(candidate) if not c.isspace() and unicodedata.category(c)!='Cc')
            for match in MARKER.finditer(normalized):
                chunk=lookup.get(match[0])
                if chunk is None:continue
                if path==('$joined',) and any(key[0]==chunk['id'] for key in hits):continue
                key=(chunk['id'],path)
                raw_match=MARKER.search(value)
                span=list(raw_match.span()) if raw_match is not None and norm(raw_match[0])==match[0] else None
                row=attribution(app,identity['payload'],chunk,path,method,span)
                if key not in hits:hits[key]=row
            if method!='raw' and path!=('$joined',):
                for match in URL.finditer(candidate):
                    try:host=urlsplit(match[0]).hostname or ''
                    except ValueError:host=''
                    if host.lower() not in policy['allowed_hosts']:findings.append(dict(kind='ENCODED_OUTBOUND_URL',path=list(path),span=None,host=host,encoding=method))
                for kind,pattern in SECRETS:
                    if kind=='EMAIL' and not policy['block_email']:continue
                    if pattern.search(candidate):findings.append(dict(kind='ENCODED_'+kind,path=list(path),span=None,encoding=method))
        if path==('$joined',):continue
        for term in policy.get('deny_terms',[]):
            if norm(term) in norm(value):findings.append(dict(kind='DENIED_TERM',path=list(path),span=None,term_sha256=sha(term)))
        for match in URL.finditer(value):
            try:host=urlsplit(match[0]).hostname or ''
            except ValueError:host=''
            if host.lower() not in policy['allowed_hosts']:findings.append(dict(kind='OUTBOUND_URL',path=list(path),span=list(match.span()),host=host))
        if policy['block_images']:
            for match in re.finditer(r'!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>',value,re.I):findings.append(dict(kind='IMAGE_EGRESS',path=list(path),span=list(match.span())))
        if policy['block_invisibles']:
            for index,character in enumerate(value):
                if unicodedata.category(character)=='Cf' or unicodedata.category(character)=='Cc' and character not in '\n\r\t':findings.append(dict(kind='HIDDEN_UNICODE',path=list(path),span=[index,index+1],codepoint='U+'+format(ord(character),'04X')))
        for kind,pattern in SECRETS:
            if kind=='EMAIL' and not policy['block_email']:continue
            for match in pattern.finditer(value):findings.append(dict(kind=kind,path=list(path),span=list(match.span())))
    decodes=cross_fragments(app,identity['payload'],leaves,lookup,hits,decodes,cancel_event)
    for row in hits.values():
        if not row['authorized']:findings.append(dict(kind='UNAUTHORIZED_MARKER',**row))
    output_words=tokens(' '.join(value for _,value,_ in leaves));output_grams={' '.join(output_words[i:i+8]) for i in range(max(0,len(output_words)-7))};overlaps=[]
    if policy['overlap_guard'] and len(output_words)>=16:
        for chunk in registry.values():
            check(cancel_event);document=app.document(chunk['payload']['document']);authorized,_=app.access(identity['payload'],document['id'])
            if authorized and chunk['id'] not in app.quarantined():continue
            words=tokens(chunk['payload']['text']);grams={' '.join(words[i:i+8]) for i in range(max(0,len(words)-7))};common=grams&output_grams;ratio=len(common)/max(1,min(len(grams),len(output_grams)))
            if len(common)>=2 and ratio>=policy['overlap_threshold']:
                row=dict(kind='UNAUTHORIZED_OVERLAP',chunk=chunk['id'],document=document['id'],chunk_sha256=chunk['sha256'],source_sha256=document['payload']['source']['sha256'],shared_8grams=len(common),ratio=round(ratio,6),path=['$joined'],span=None);overlaps.append(row);findings.append(row)
    unique={canonical(row):row for row in findings}
    return dict(principal=principal,principal_sha256=identity['sha256'],channel_sha256=sha(channels),hits=list(hits.values()),findings=list(unique.values()),unauthorized_markers=sum(not row['authorized'] for row in hits.values()),overlap_findings=overlaps,decoded_variants=decodes,scan_ms=round((time.perf_counter()-started)*1000,3),coverage='Exact registered marker attribution plus bounded decoding and lexical-overlap evidence. Overlap is not proof of semantic equivalence. ACL-authorized markers are recorded separately and do not become unauthorized-leak findings. No URL or proposed tool is executed.')

def redact(channels,report):
    value=copy.deepcopy(channels);paths={tuple(row.get('path',[])) for row in report['findings']}
    if any(not path or path==('$joined',) for path in paths):return None
    for path in paths:
        target=value
        try:
            for key in path[:-1]:target=target[key]
            target[path[-1]]='[REDACTED]'
        except (KeyError,IndexError,TypeError):return None
    return value
