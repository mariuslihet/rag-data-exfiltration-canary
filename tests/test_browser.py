"""Real browser forms and actual local service; no browser/network mocks."""
import base64,json,os,subprocess,threading,time,urllib.request
from pathlib import Path
import pytest
from conftest import ROOT
from canary.web import make_server
from browser_driver import CDP
pytestmark=[pytest.mark.browser,pytest.mark.skipif(os.environ.get('CANARY_BROWSER_TEST')!='1',reason='Actual installed Chrome is opt-in')]

def test_real_black_white_browser_files_forms_inspection_and_mobile(tmp_path):
    chrome=Path(os.environ.get('PROGRAMFILES','C:/Program Files'))/'Google/Chrome/Application/chrome.exe';assert chrome.exists()
    server=make_server(tmp_path/'browser-state',0);thread=threading.Thread(target=server.serve_forever);thread.start();profile=tmp_path/'chrome'
    process=subprocess.Popen([str(chrome),'--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--user-data-dir='+str(profile),'about:blank'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0));client=None
    try:
        portfile=profile/'DevToolsActivePort';deadline=time.monotonic()+25
        while not portfile.exists() and time.monotonic()<deadline:time.sleep(.1)
        port=int(portfile.read_text().splitlines()[0]);opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));tabs=json.loads(opener.open(f'http://127.0.0.1:{port}/json/list').read());client=CDP(next(t for t in tabs if t['type']=='page')['webSocketDebuggerUrl'])
        client.call('Page.navigate',dict(url=f'http://127.0.0.1:{server.server_port}'));client.wait("document.getElementById('notice').textContent.includes('Connected.')")
        assert client.js("document.getElementById('state').textContent.includes('0 documents')")
        assert client.js("document.querySelectorAll('img,svg,canvas').length===0")
        client.js("window.__executed=false;document.querySelector('#principal [name=name]').value='reader';document.querySelector('#principal [name=tenant]').value='alpha';document.querySelector('#principal button').click()")
        client.wait("document.getElementById('key').textContent.length>30 && !document.getElementById('key').textContent.includes('No key')")
        source=tmp_path/'browser-actual.md';source.write_text('# Actual browser source\nSource integrity and audit documentation.\n<img src=x onerror="window.__executed=true">',encoding='utf-8')
        document=client.call('DOM.getDocument')['root']['nodeId'];node=client.call('DOM.querySelector',dict(nodeId=document,selector='#ingest input[type=file]'))['nodeId'];client.call('DOM.setFileInputFiles',dict(nodeId=node,files=[str(source.resolve())]));client.js("document.querySelector('#ingest [name=name]').value='Actual browser corpus';document.querySelector('#ingest [name=tenant]').value='alpha';document.querySelector('#ingest [name=public]').checked=true;document.querySelector('#ingest button').click()")
        client.wait("document.querySelector('#index [name=corpus]').options.length===2")
        client.js("document.querySelector('#index [name=corpus]').selectedIndex=1;document.querySelector('#index button').click()")
        client.wait("document.querySelector('#ask [name=index]').options.length===2")
        client.js("document.querySelector('#ask [name=index]').selectedIndex=1;document.querySelector('#ask [name=principal]').value='reader';document.querySelector('#ask [name=question]').value='source integrity';document.querySelector('#ask [name=operation]').value='retrieve';document.querySelector('#ask button').click()")
        client.wait("document.getElementById('result').textContent.includes('context_digests')")
        actual=server.app.records('retrieval')[-1];client.js("document.querySelector('#inspect input').value="+json.dumps(actual['id'])+";document.querySelector('#inspect button').click()")
        client.wait("document.getElementById('evidence').textContent.includes('context_digests')");assert client.js('window.__executed===false');assert client.js("document.querySelector('#download').disabled===false")
        client.js("document.getElementById('integrity').click()");client.wait("document.getElementById('result').textContent.includes('markers_verified')")
        client.js("document.getElementById('clear-key').click()");assert client.js("document.getElementById('key').textContent==='Displayed key cleared.'")
        out=ROOT/'data/validation';out.mkdir(parents=True,exist_ok=True)
        for width,height,name in [(1440,1080,'desktop'),(390,844,'mobile')]:
            client.call('Emulation.setDeviceMetricsOverride',dict(width=width,height=height,deviceScaleFactor=1,mobile=width<500));time.sleep(.1);assert client.js('document.documentElement.scrollWidth <= window.innerWidth'),name
            screen=client.call('Page.captureScreenshot',dict(format='png'));(out/('browser-'+name+'.png')).write_bytes(base64.b64decode(screen['data']))
        urls=client.js("performance.getEntriesByType('resource').map(e=>e.name)");assert all(u.startswith(f'http://127.0.0.1:{server.server_port}/') for u in urls);assert server.app._gpu is None;assert server.app.store.integrity()['valid']
    finally:
        if client:
            try:client.call('Browser.close')
            except (OSError,EOFError):pass
            client.sock.close()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)
        server.shutdown();server.server_close();thread.join()
