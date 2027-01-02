"""BR-01~12: normal authentication against isolated synthetic CP083 ZIP.
No application state injection. Never run this against production."""
import base64, hashlib, http.server, json, os, pathlib, re, shutil, tempfile, threading, zipfile
from playwright.sync_api import sync_playwright, expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
OUT=ROOT/'browser-evidence'; OUT.mkdir(exist_ok=True)
SITE=ROOT/'candidate' if (ROOT/'candidate').exists() else ROOT
FIX=ROOT/'tests'/'fixture.zip'
if not FIX.exists():
 FIX=OUT/'fixture.zip'; FIX.write_bytes(base64.b64decode((ROOT/'tests'/'fixture.b64').read_text()))
original=(SITE/'index.html').read_bytes()
sha=hashlib.sha256(original).hexdigest()
with zipfile.ZipFile(FIX) as z: archive=json.loads(z.read('S21-v2.json'))
pub=archive['body']['publicKey']
pin=hashlib.sha256(json.dumps([pub[k] for k in ['kty','crv','x','y']],separators=(',',':')).encode()).hexdigest()
pattern=rb"(?<=const S21_FIXED_FINGERPRINT=')[a-f0-9]{64}(?=';)"
assert len(re.findall(pattern,original))==1 and pin.encode() not in original
assert b'v1.31' in original
with tempfile.TemporaryDirectory(prefix='s21-test-only-') as tmp:
 tmp=pathlib.Path(tmp)
 for f in ('sw.js','manifest.webmanifest','icon-192.png','icon-512.png'): shutil.copyfile(SITE/f,tmp/f)
 (tmp/'index.html').write_bytes(re.sub(pattern,pin.encode(),original))
 tampered=OUT/'tampered.zip'
 archive['signature']=('A' if archive['signature'][0]!='A' else 'B')+archive['signature'][1:]
 with zipfile.ZipFile(tampered,'w',compression=zipfile.ZIP_STORED) as z:z.writestr('S21-v2.json',json.dumps(archive,separators=(',',':')))
 class Handler(http.server.SimpleHTTPRequestHandler):
  def __init__(self,*a,**kw):super().__init__(*a,directory=str(tmp),**kw)
  def log_message(self,*a):pass
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
 threading.Thread(target=server.serve_forever,daemon=True).start()
 url=f'http://127.0.0.1:{server.server_port}/'
 results=[]; errors=[]
 def test(id,desc,fn):
  try: fn(); results.append({'id':id,'description':desc,'status':'PASS'}); print('PASS',id,desc,flush=True); return True
  except Exception as e: results.append({'id':id,'description':desc,'status':'FAIL','error':str(e)[:900]}); print('FAIL',id,desc,str(e)[:400],flush=True); return False
 def blocked(ids,reason):
  for id in ids: results.append({'id':id,'status':'BLOCKED','reason':reason})
 groups={7:['7:0']+[f'0:{i}' for i in range(7)]+[f'2:{i}' for i in range(6)]+['5:3'],1:[f'1:{i}' for i in range(5)],3:['3:3','3:0','3:1','3:2'],4:[f'4:{i}' for i in range(4)],5:[f'5:{i}' for i in range(3)],6:[f'6:{i}' for i in [0,1,2,3,4,6,7]]}
 stat_groups=[[[1,8,35],[10,11,37],[12],[36]],[[18,19],[20,22],[21]],[[23,25,27]],[[6]],[[2],[3],[4,32],[5],[13],[31]],[[29,30]]]
 with sync_playwright() as p:
  browser=None
  try:
   browser=p.chromium.launch(headless=True,executable_path=os.environ.get('S21_CHROMIUM') or None)
   print('Chromium',browser.version)
   results.append({'id':'BR-01','status':'PASS','version':browser.version})
  except Exception as e:
   results.append({'id':'BR-01','status':'BLOCKED','reason':str(e)[:1000]})
   blocked([f'BR-{n:02}' for n in range(2,12)],'Chromium not available')
  if browser:
   def context():
    c=browser.new_context(viewport={'width':390,'height':844},accept_downloads=True)
    page=c.new_page(); page.set_default_timeout(6000);page.on('pageerror',lambda e:errors.append(str(e)));page.on('dialog',lambda d:d.accept())
    return c,page
   def gate(page):
    page.goto(url);expect(page.locator('#confirm095')).to_be_enabled(timeout=15000)
   def login(page,password,fixture=FIX):
    gate(page);page.locator('#secure095').set_input_files(str(fixture));page.locator('#password095').fill(password);page.locator('#confirm095').click()
   def nav(page,level,n):
    page.evaluate('window.scrollTo(0,0)');page.locator(f'#nav08-{level} button[data-index="{n}"]').click()
   c,page=context()
   test('BR-02','Initial password gate',lambda:(gate(page),expect(page).to_have_title('S-21 v1.31'),expect(page.locator('#gate095')).to_be_visible()))
   def wait_auth(page):
    try: expect(page.locator('#gate095')).to_have_count(0,timeout=15000)
    except Exception as e:
     raise AssertionError('Authentication gate: '+page.locator('#gate095 [role="alert"]').inner_text()+'; JS: '+str(errors)) from e
   def auth():
    login(page,'7301');wait_auth(page);expect(page.locator('#nav08-0 button[data-index="5"]')).to_be_visible()
   ok=test('BR-03','Normal master authentication',auth)
   def reject(path,pw,message):
    cc,pp=context()
    try:
     login(pp,pw,path);expect(pp.locator('#gate095 [role="alert"]')).to_contain_text(message,timeout=15000);expect(pp.locator('#screen08')).to_be_hidden()
    finally:cc.close()
   test('BR-04','Tampered signature rejected',lambda:reject(tampered,'7301','전자서명'))
   test('BR-09a','Wrong password rejected',lambda:reject(FIX,'9999','암호 또는 보안 파일'))
   if ok:
    def data():
     expect(page.locator('#nav08-status')).to_contain_text('4/4')
    test('BR-05','Four connected synthetic workbooks',data)
    nav(page,0,5)
    def sums():
     nav(page,1,1);expect(page.locator('#aggYear')).to_have_value('both')
     row=page.locator('#aggRows tr').filter(has_text='2026-11')
     assert row.locator('td').all_text_contents()[:5]==['2026-11','1 / 0','1 / 2 / 15','1 / 1 / 33','3 / 3 / 48']
    test('BR-05-values','Expected aggregate values from reused fixture',sums)
    for group,values in groups.items():
     def start_group():
      nav(page,1,group);sel=page.locator('#outputView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>o.value)')==values
     if not test(f'BR-06-group-{group}','All options visible',start_group):
      blocked([f'BR-06-{v}' for v in values],'group selector absent');continue
     for v in values:
      def choose():
       sel=page.locator('#outputView129');sel.select_option(v);expect(sel).to_have_value(v);expect(sel).to_be_visible();expect(page.locator('#rcintro')).to_be_visible();assert page.locator('#outputView129').count()==1
      test(f'BR-06-{v}','Select output route',choose)
    def back():
     nav(page,1,1); page.locator('#outputView129').select_option('1:2');page.locator('#outputView129').select_option('1:1');page.locator('#navBack113').click();expect(page.locator('#outputView129')).to_have_value('1:2')
    test('BR-06-back','Back restores selection',back)
    def download(button,suffix):
     with page.expect_download(timeout=45000) as d:page.locator('#'+button).click()
     item=d.value;path=OUT/('download-'+button+'-'+item.suggested_filename);item.save_as(path);b=path.read_bytes()
     if suffix=='pdf':assert re.search(r'_\d{6}_\d{4}\.pdf
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(re.search(r'_\d{6}_\d{4}\.pdf
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def movement():
     v=page.evaluate("""()=>{
      const m='2026-10',p='2026-09',ids=['p1','p2','b1','b2','b3','r1'],roles=['전','전','보','보','보','정'];
      const meta=new Map([[p,{members:ids.map((id,i)=>({id,cat:roles[i],status:'yes'})).concat([{id:'stay',cat:'전',status:'yes'}])}],[m,{members:[{id:'stay',cat:'전',status:'yes'},...ids.map(id=>({id,cat:'',status:'missing'}))]}]]);
      const ev=ids.map(id=>({id,month:m,type:'out'})); const get=(cat,mode='official',e=ev,mm=meta)=>crEventDetails128(m,cat,mode,e,[],mm,m);
      const out=g=>g.find(x=>x.type==='out')?.ids||[];
      const a=out(get('pub')),b=out(get('reg')),all=out(get('all'));
      const ambiguous=new Map(meta);ambiguous.set(m,{members:[{id:'b1',cat:'전'},{id:'b1',cat:'정'},{id:'stay',cat:'전',status:'yes'}]});
      const noFallback=out(get('pub','official',ev,ambiguous));
      const dup=out(get('pub','official',ev.concat(ev)));
      const nov='2026-11',md=new Map([[m,{members:[{id:'a',cat:'전',status:'yes'},{id:'b',cat:'정',status:'yes'},{id:'c',cat:'정',status:'yes'}]}],[nov,{members:[{id:'a',cat:'정',status:'yes'},{id:'b',cat:'보',status:'yes'},{id:'d',cat:'정',status:'yes'}]}]]);
      return {a,b,all,noFallback,dup,changes:[...rpTransitions127(nov,md,nov,[])],empty:rpTransitions127(nov,new Map([[m,md.get(m)],[nov,{members:[{id:'a',cat:'',status:'missing'}]}]]),nov,[])};
     }""")
     assert v['a']==['p1','p2','b1','b2','b3'] and v['b']==['r1'] and len(v['all'])==6 and 'b1' not in v['noFallback'] and len(v['dup'])==5,v
     assert dict(v['changes'])=={'a':'rpNew','b':'rpStop','c':'out','d':'in'} and v['empty'] is None,v
    test('MOV-CASE','Six departure regression, role conflict, duplicate, RP transitions and missing month',movement)
    def name_rules():
     v=page.evaluate("""()=>{const t=Date.UTC(2026,11,31,23,46); const x=pdfName131('가상:검사.pdf',t),y=pdfName131('가상:검사.pdf',t),z=pdfZipNames131([['X.xlsx',1],['Y.pdf',2]],t);return [x,y,z];}""")
     assert v==['가상_검사_270101_0846.pdf','가상_검사_02_270101_0846.pdf',[['X.xlsx',1],['Y_270101_0846.pdf',2]]],v
    test('FN-KST','KST rollover, reserved character, repeat and non-PDF ZIP entry preservation',name_rules)
    def current_export():
     nav(page,0,4);nav(page,1,3)
     page.locator('#statsYear122').select_option('2026')
     names=[]
     for y in ['2026','2027','2027']:
      page.locator('#statsYear122').select_option(y);expect(page.locator('#currentPdf93')).to_be_enabled(timeout=15000)
      with page.expect_download(timeout=45000) as d:page.locator('#currentPdf93').click()
      f=d.value;assert re.search(r'_'+y+r'(?:_\d{2})?_\d{6}_\d{4}\.pdf
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,n) for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,f.suggested_filename),f.suggested_filename
      assert '월별인원변동' in f.suggested_filename and pathlib.Path(f.path()).read_bytes().startswith(b'%PDF-')
      names.append(f.suggested_filename)
     assert len(set(names))==3,names
    test('FN-CURRENT','Actual movement current table exports two years and repeated download',current_export)
    def rp_exports():
     nav(page,0,4);nav(page,1,1);names=[]
     for subgroup,ids in [(0,[18,19]),(1,[20,22]),(2,[21])]:
      nav(page,2,subgroup)
      for id in ids:
       if len(ids)>1:page.locator('#statView129').select_option(str(id))
       expect(page.locator('#currentPdf93')).to_be_enabled(timeout=15000)
       with page.expect_download(timeout=45000) as d:page.locator('#currentPdf93').click()
       f=d.value;assert re.search(r'_\d{6}_\d{4}\.pdf
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,n) for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,f.suggested_filename),f.suggested_filename;names.append(f.suggested_filename)
     assert len(set(names))==5,names
    test('FN-RP','Five real regular pioneer statistics PDF filenames',rp_exports)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,n) for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,item.suggested_filename),item.suggested_filename
     if suffix=='pdf':assert b.startswith(b'%PDF-') and re.search(rb'/Type /Pages /Count 1\b',b)
     elif suffix=='zip':
      with zipfile.ZipFile(path) as z:assert z.testzip() is None;assert len(z.namelist())==4 and all(n.endswith('.pdf') for n in z.namelist())
    for val,btn,kind in [('1:0','aggPub','pdf'),('1:1','aggAux','pdf'),('1:2','aggReg','pdf'),('1:3','aggAll','pdf'),('1:4','aggZip','zip')]:
     def run():
      nav(page,1,1);page.locator('#outputView129').select_option(val);expect(page.locator('#'+btn)).to_be_visible();download(btn,kind)
     test('BR-08-'+btn,'Summary download',run)
    def extra_summary():
     nav(page,1,1);page.locator('#outputView129').select_option('1:3')
     for btn in ['aggSpecial','aggMissionary']:expect(page.locator('#'+btn)).to_be_visible();download(btn,'pdf')
    test('BR-08-special-missionary','Existing internal report buttons and downloads',extra_summary)
    def periods():
     nav(page,1,1);page.locator('#outputView129').select_option('1:2')
     for y in ['2026','2027','both']:
      page.locator('#aggYear').select_option(y);expect(page.locator('#aggYear')).to_have_value(y);download('aggReg','pdf')
    test('BR-08-periods','Previous/current/both summary PDF',periods)
    def s88():
     nav(page,1,3);expect(page.locator('#s88Zoom129')).to_be_visible();expect(page.locator('#s88Scope129')).to_have_value('both');page.locator('#s88Zoom129').check();download('s88total113','pdf')
    test('BR-08-S88','S-88 zoom and one-page PDF',s88)
    nav(page,0,4)
    for b,subgroups in enumerate(stat_groups):
     def mid():nav(page,1,b)
     if not test(f'BR-07-group-{b}','Statistics group',mid):continue
     for i,ids in enumerate(subgroups):
      def sub():
       nav(page,2,i);expect(page.locator('#rcintro')).to_be_visible()
       if len(ids)>1:
        sel=page.locator('#statView129');expect(sel).to_be_visible();assert sel.locator('option').evaluate_all('(opts)=>opts.map(o=>Number(o.value))')==ids
      if not test(f'BR-07-sub-{b}-{i}','Stat view group',sub):continue
      for id in ids:
       def stat():
        if len(ids)>1:page.locator('#statView129').select_option(str(id));expect(page.locator('#statView129')).to_have_value(str(id))
        expect(page.locator('#view08-data')).to_be_visible()
       test(f'BR-07-{id}','Stat view reachable',stat)
    def locked():
     page.locator('#headerLock095').click();expect(page.locator('#gate095')).to_be_visible();expect(page.locator('#screen08')).to_be_hidden();page.locator('#password095').fill('7301');page.locator('#gate095 form button[type=submit]').click();expect(page.locator('#gate095')).to_have_count(0,timeout=20000)
    test('BR-10-lock','Lock and normal unlock',locked)
    def offline():
     page.evaluate('navigator.serviceWorker.ready');page.wait_for_function('navigator.serviceWorker.controller !== null',timeout=15000);keys=page.evaluate('async()=>await caches.keys()');assert 's21-independent-program-v131' in keys
     urls=page.evaluate("async()=> (await (await caches.open('s21-independent-program-v131')).keys()).map(x=>new URL(x.url).pathname)")
     assert set(urls)=={'/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png'}
     c.set_offline(True)
     try:page.reload();expect(page).to_have_title('S-21 v1.31');expect(page.locator('#gate095:visible, #screen08:visible')).to_be_visible(timeout=15000)
     finally:c.set_offline(False)
    test('BR-11','Program-only service-worker cache and offline reload',offline)
   else:blocked(['BR-05','BR-06','BR-07','BR-08','BR-10','BR-11'],'master authentication failed')
   def general():
    cc,pp=context()
    try:
     login(pp,'7302');wait_auth(pp);expect(pp.locator('#nav08-0 button[data-index="5"]')).to_be_hidden();nav(pp,0,4);expect(pp.locator('#view08')).to_be_visible();expect(pp.locator('#currentPdf93')).to_be_hidden()
    finally:cc.close()
   test('BR-09b','General user read-only access',general)
   c.close();browser.close()
 assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
 results.append({'id':'BR-12','status':'PASS','candidate_sha256':sha,'isolated_test_copy_sha256':hashlib.sha256((tmp/'index.html').read_bytes()).hexdigest()})
 if errors:results.append({'id':'BR-JS','status':'FAIL','errors':errors})
 report={'candidate_sha256':sha,'results':results,'uncovered':['BR-08 all Excel/ZIP paths and pixel comparison','BR-10 dirty edit protection','Galaxy/iPad physical devices']}
 (OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print(json.dumps({'pass':sum(x['status']=='PASS' for x in results),'fail':sum(x['status']=='FAIL' for x in results),'blocked':sum(x['status']=='BLOCKED' for x in results)}),flush=True)
 server.shutdown()
 if any(x['status']!='PASS' for x in results):raise SystemExit(1)
