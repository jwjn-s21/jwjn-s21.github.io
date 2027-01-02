"""Residual real Chromium audit. Candidate untouched. Synthetic CP083 archive only."""
import base64, hashlib, http.server, json, pathlib, re, shutil, tempfile, threading, zipfile, io, traceback
import fitz
from openpyxl import load_workbook
from playwright.sync_api import sync_playwright, expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
SITE=ROOT/'candidate' if (ROOT/'candidate').exists() else ROOT
OUT=ROOT/'browser-evidence';OUT.mkdir(exist_ok=True)
FIX=OUT/'residual.zip';FIX.write_bytes(base64.b64decode((ROOT/'tests'/'fixture-residual.b64').read_text()))
original=(SITE/'index.html').read_bytes(); sha=hashlib.sha256(original).hexdigest()
assert sha=='f42bfe47acc5d022f0025ee2dc1fe6bfac05bec2c76518057efac33ea40676a3'
with zipfile.ZipFile(FIX) as z:archive=json.loads(z.read('S21-v2.json'))
pub=archive['body']['publicKey'];pin=hashlib.sha256(json.dumps([pub[k] for k in ['kty','crv','x','y']],separators=(',',':')).encode()).hexdigest()
pattern=rb"(?<=const S21_FIXED_FINGERPRINT=')[a-f0-9]{64}(?=';)"
assert len(re.findall(pattern,original))==1
results=[];errors=[];dialogs=[];downloads=[]
def test(id,desc,fn):
 try:
  detail=fn();results.append(dict(id=id,description=desc,status='PASS',detail=detail));print('PASS',id,desc,detail or '',flush=True);return True
 except Exception as e:
  results.append(dict(id=id,description=desc,status='FAIL',error=traceback.format_exc()[-2400:]));print('FAIL',id,desc,traceback.format_exc()[-1800:],flush=True);return False
def pdfinfo(b,n=None):
 assert b.startswith(b'%PDF-')
 with fitz.open(stream=b,filetype='pdf') as d:
  assert d.page_count>0 and (n is None or d.page_count==n),f'pages {d.page_count}, expected {n}'
  for p in d:
   assert p.rect.width>0 and p.rect.height>0
   assert p.get_images() or p.get_text().strip(),'empty page'
  return d.page_count
def zipinfo(b,n=None,counts=None):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  assert z.testzip() is None
  names=z.namelist();assert len(names)==len(set(names));assert n is None or len(names)==n,(len(names),n,names)
  p={a:pdfinfo(z.read(a)) for a in names if a.endswith('.pdf')}
  x={a:excelinfo(z.read(a)) for a in names if a.endswith('.xlsx')}
  assert len(p)+len(x)==len(names),names
  if counts is not None:assert sorted(p.values())==sorted(counts),(p,counts)
  return dict(pdf=p,xlsx=x)
def excelinfo(b,expected=None):
 w=load_workbook(io.BytesIO(b),data_only=True); ids={}
 for t in w:
  vals=[str(c) for r in t.values for c in r if c is not None and re.fullmatch(r'TEST\d{3}',str(c))]
  assert len(vals)==len(set(vals)),(t.title,vals);ids[t.title]=sorted(vals)
 assert any(ids.values()),ids
 if expected is not None:assert len(ids)==1 and next(iter(ids.values()))==sorted(expected),(ids,expected)
 return ids
with tempfile.TemporaryDirectory(prefix='s21-residual-only-') as tmp:
 tmp=pathlib.Path(tmp)
 for f in ('sw.js','manifest.webmanifest','icon-192.png','icon-512.png'):shutil.copyfile(SITE/f,tmp/f)
 (tmp/'index.html').write_bytes(re.sub(pattern,pin.encode(),original))
 class Handler(http.server.SimpleHTTPRequestHandler):
  def __init__(self,*a,**kw):super().__init__(*a,directory=str(tmp),**kw)
  def log_message(self,*a):pass
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
 with sync_playwright() as p:
  browser=p.chromium.launch(headless=True);c=browser.new_context(viewport={'width':390,'height':844},accept_downloads=True)
  page=c.new_page();page.set_default_timeout(7000);page.on('pageerror',lambda e:errors.append(str(e)))
  choice={'dismiss':False}
  def dialog(d):
   dialogs.append(dict(type=d.type,message=d.message))
   if choice['dismiss']:d.dismiss()
   else:d.accept()
  page.on('dialog',dialog)
  # Canvas observation passes through original drawing API unchanged; no state/logic injection.
  page.add_init_script("""window.__drawLog=[];const originalFill=CanvasRenderingContext2D.prototype.fillText;
  CanvasRenderingContext2D.prototype.fillText=function(t,x,y,...a){if(window.__drawLog.length<100000)window.__drawLog.push({t:String(t),color:this.fillStyle,font:this.font,x,y});return originalFill.call(this,t,x,y,...a);};""")
  def auth():
   page.goto(f'http://127.0.0.1:{server.server_port}/');expect(page.locator('#confirm095')).to_be_enabled(timeout=15000)
   page.locator('#secure095').set_input_files(str(FIX));page.locator('#password095').fill('7301');page.locator('#confirm095').click()
   try:expect(page.locator('#gate095')).to_have_count(0,timeout=15000)
   except Exception:raise AssertionError(page.locator('#gate095 [role="alert"]').inner_text())
   expect(page.locator('#nav08-status')).to_contain_text('4/4')
   return browser.version
  def nav(level,n):page.evaluate('window.scrollTo(0,0)');page.locator(f'#nav08-{level} button[data-index="{n}"]').click()
  def route(g,v):
   nav(0,5);nav(1,g);s=page.locator('#outputView129');s.select_option(v);expect(s).to_have_value(v)
  def select(id,v):page.locator('#'+id).select_option(v)
  def download(button,kind,n=None,ids=None,counts=None):
   loc=page.locator('#'+button) if isinstance(button,str) else button
   expect(loc).to_be_enabled()
   with page.expect_download(timeout=25000) as d:loc.click()
   dl=d.value;path=pathlib.Path(dl.path());b=path.read_bytes();downloads.append((dl.suggested_filename,hashlib.sha256(b).hexdigest()))
   if kind=='pdf':
    assert re.search(r'_\d{6}_\d{4}\.pdf
    if '줌포함' in dl.suggested_filename:
     with fitz.open(stream=b,filetype='pdf') as doc:
      pix=doc[0].get_pixmap(matrix=fitz.Matrix(2,2),colorspace=fitz.csRGB,alpha=False)
      data=pix.samples
      bluepixels=sum(1 for a,q,z in zip(data[0::3],data[1::3],data[2::3]) if z>150 and z>a+70 and z>q+40)
     assert bluepixels>100,bluepixels
     return dict(file=dl.suggested_filename,pages=pages,bluepixels=bluepixels)
    return dict(file=dl.suggested_filename,pages=pages)
   if kind=='zip':return zipinfo(b,n,counts)
   return excelinfo(b,ids)
  def run(g,v,btn,kind,n=None,ids=None,counts=None,setup=None):
   route(g,v)
   if setup:setup()
   return download(btn,kind,n,ids,counts)
  def month(v='2026-11'):
   select('dashYear','2027');select('dashMonth',v)
  def basis():
   page.locator('#view08 input[type=month]').first.fill('2026-11')
  def person():
   select('person','TEST001')
  allids=['TEST001','TEST002','TEST003','TEST004','TEST005']
  if test('R-AUTH','Normal master login; four synthetic workbooks',auth):
   def preview(zoom=True,scope='both'):
    route(3,'3:3');select('s88Scope129',scope);page.locator('#s88Zoom129').set_checked(zoom);page.evaluate('window.__drawLog=[]');page.locator('#s88previewTotal113').click();d=page.locator('#s88Preview113');expect(d).to_be_visible(timeout=15000)
    return d,page.evaluate('window.__drawLog')
   def zoom_values():
    d,logs=preview();blue=[l for l in logs if l['color']=='#2563eb'];black=[l['t'] for l in logs if l['color']=='#111111']
    assert sorted(l['t'] for l in blue)==sorted(['(50)','(25)','(25)','(45)','(23)','(23)','(50)','(25)','(45)','(23)','(23)']),(blue,black)
    assert '2026' in black and '2027' in black and '220' in black and '240' in black and '90' in black,black
    assert all(float(re.search(r'([\d.]+)px',l['font'])[1])<=8.01 for l in blue),[l['font'] for l in blue]
    x=download(d.get_by_role('button',name='PDF 저장'),'pdf',1)
    # Print output inspected by Chromium's print PDF; print UI invocation tracked separately.
    page.evaluate("()=>{window.__printCalls=0;window.__oldPrint=window.print;window.print=()=>{window.__printCalls++};return true}")
    d.get_by_role('button',name='인쇄').click();assert page.evaluate('window.__printCalls')==1,'print invocation count '+str(page.evaluate('window.__printCalls'));page.evaluate('()=>{window.print=window.__oldPrint;return true}')
    printed=page.pdf(print_background=True,prefer_css_page_size=True);pdfinfo(printed,1)
    d.get_by_role('button',name='닫기').click();return dict(blue=[l['t'] for l in blue],pdf=x,print_pages=1)
   test('R-S88-zoom','Nonzero Zoom, missing split annual blank; preview/save/print',zoom_values)
   if page.locator('#s88Preview113').count():page.locator('#s88Preview113').get_by_role('button',name='닫기').click()
   def fallback():
    page.evaluate("""()=>{window.__oldAfter=Element.prototype.after;Element.prototype.after=function(...a){if(a.some(x=>x?.id==='outputView129Row'))throw Error('synthetic mount failure');return window.__oldAfter.apply(this,a)};return true}""")
    try:
     nav(0,5);nav(1,1);r=page.locator('#nav08-2');expect(r).to_be_visible();assert r.locator('button').count()==5
     r.locator('button').nth(2).click();expect(page.locator('#aggReg')).to_be_visible()
     return 'five original routes available'
    finally:page.evaluate('()=>{Element.prototype.after=window.__oldAfter;return true}')
   test('R-FALLBACK','Menu insertion failure preserves original paths',fallback)
   def fallback_stat():
    page.evaluate("""()=>{window.__oldAfter=Element.prototype.after;Element.prototype.after=function(...a){if(a.some(x=>x?.id==='statView129Row'))throw Error('synthetic stat mount failure');return window.__oldAfter.apply(this,a)};return true}""")
    try:
     nav(0,4);nav(1,0);r=page.locator('#nav08-2');expect(r).to_be_visible();assert r.locator('button').count()==3
     r.locator('button').nth(1).click();expect(r.locator('button').nth(1)).to_have_attribute('aria-pressed','true');expect(page.locator('#view08-data')).to_be_visible()
     return 'three original statistics routes available'
    finally:page.evaluate('()=>{Element.prototype.after=window.__oldAfter;return true}')
   test('R-FALLBACK-stat','Statistics menu mount failure preserves paths',fallback_stat)

   def draft():
    nav(0,2);page.get_by_role('button',name='S-21 · S-3 수기 입력').click();d=page.locator('#rc3InputDialog');expect(d).to_be_visible()
    expect(d).to_contain_text('암호화 임시 보관 준비 완료',timeout=20000)
    d.get_by_role('button',name='S-3 집회 참석').click()
    d.locator('.rc47fields label').filter(has_text='보고월').locator('select').select_option('2026-11')
    d.locator('.rc47fields label').filter(has_text='대면').locator('input').fill('81')
    d.locator('.rc47fields label').filter(has_text='줌').locator('input').fill('21')
    d.get_by_role('button',name='기록 등록 / 수정').click()
    expect(d).to_contain_text('기기 암호화 임시 보관 완료',timeout=15000)
    choice['dismiss']=True
    try:d.get_by_role('button',name='닫기',exact=True).first.click();expect(d).to_be_visible();assert '확정하지 않은' in dialogs[-1]['message']
    finally:choice['dismiss']=False
    d.get_by_role('button',name='닫기',exact=True).first.click();expect(d).to_have_count(0)
    page.get_by_role('button',name='S-21 · S-3 수기 입력').click();expect(d).to_contain_text('미확정 수기 입력 복구',timeout=20000)
    d.get_by_role('button',name='S-3 집회 참석').click();expect(d).to_contain_text('2026-11');expect(d).to_contain_text('102')
    d.get_by_role('button',name='닫기',exact=True).first.click();return 'cancel, close, recover encrypted draft; no commit'
   test('R-DRAFT','Cancel/confirm unsaved edit and restore encrypted draft',draft)
  else:results.append(dict(id='R-REST',status='BLOCKED',reason='fixture authentication failed'))
  c.close();browser.close()
 server.shutdown()
assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
if errors:results.append(dict(id='R-JS',status='FAIL',errors=errors))
report={'candidate_sha256':sha,'fixture':'synthetic only','results':results,'downloads':downloads,'dialogs':dialogs,'uncovered':['Physical Galaxy/iPad and physical printing']}
(OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps({k:sum(x['status']==k for x in results) for k in ('PASS','FAIL','BLOCKED')}),flush=True)
if any(x['status']!='PASS' for x in results):raise SystemExit(1)
,dl.suggested_filename),dl.suggested_filename
    pages=pdfinfo(b,n)
    if '줌포함' in dl.suggested_filename:
     with fitz.open(stream=b,filetype='pdf') as doc:
      pix=doc[0].get_pixmap(matrix=fitz.Matrix(2,2),colorspace=fitz.csRGB,alpha=False)
      data=pix.samples
      bluepixels=sum(1 for a,q,z in zip(data[0::3],data[1::3],data[2::3]) if z>150 and z>a+70 and z>q+40)
     assert bluepixels>100,bluepixels
     return dict(file=dl.suggested_filename,pages=pages,bluepixels=bluepixels)
    return dict(file=dl.suggested_filename,pages=pages)
   if kind=='zip':return zipinfo(b,n,counts)
   return excelinfo(b,ids)
  def run(g,v,btn,kind,n=None,ids=None,counts=None,setup=None):
   route(g,v)
   if setup:setup()
   return download(btn,kind,n,ids,counts)
  def month(v='2026-11'):
   select('dashYear','2027');select('dashMonth',v)
  def basis():
   page.locator('#view08 input[type=month]').first.fill('2026-11')
  def person():
   select('person','TEST001')
  allids=['TEST001','TEST002','TEST003','TEST004','TEST005']
  if test('R-AUTH','Normal master login; four synthetic workbooks',auth):
   def preview(zoom=True,scope='both'):
    route(3,'3:3');select('s88Scope129',scope);page.locator('#s88Zoom129').set_checked(zoom);page.evaluate('window.__drawLog=[]');page.locator('#s88previewTotal113').click();d=page.locator('#s88Preview113');expect(d).to_be_visible(timeout=15000)
    return d,page.evaluate('window.__drawLog')
   def zoom_values():
    d,logs=preview();blue=[l for l in logs if l['color']=='#2563eb'];black=[l['t'] for l in logs if l['color']=='#111111']
    assert sorted(l['t'] for l in blue)==sorted(['(50)','(25)','(25)','(45)','(23)','(23)','(50)','(25)','(45)','(23)','(23)']),(blue,black)
    assert '2026' in black and '2027' in black and '220' in black and '240' in black and '90' in black,black
    assert all(float(re.search(r'([\d.]+)px',l['font'])[1])<=8.01 for l in blue),[l['font'] for l in blue]
    x=download(d.get_by_role('button',name='PDF 저장'),'pdf',1)
    # Print output inspected by Chromium's print PDF; print UI invocation tracked separately.
    page.evaluate("()=>{window.__printCalls=0;window.__oldPrint=window.print;window.print=()=>{window.__printCalls++};return true}")
    d.get_by_role('button',name='인쇄').click();assert page.evaluate('window.__printCalls')==1,'print invocation count '+str(page.evaluate('window.__printCalls'));page.evaluate('()=>{window.print=window.__oldPrint;return true}')
    printed=page.pdf(print_background=True,prefer_css_page_size=True);pdfinfo(printed,1)
    d.get_by_role('button',name='닫기').click();return dict(blue=[l['t'] for l in blue],pdf=x,print_pages=1)
   test('R-S88-zoom','Nonzero Zoom, missing split annual blank; preview/save/print',zoom_values)
   if page.locator('#s88Preview113').count():page.locator('#s88Preview113').get_by_role('button',name='닫기').click()
   def fallback():
    page.evaluate("""()=>{window.__oldAfter=Element.prototype.after;Element.prototype.after=function(...a){if(a.some(x=>x?.id==='outputView129Row'))throw Error('synthetic mount failure');return window.__oldAfter.apply(this,a)};return true}""")
    try:
     nav(0,5);nav(1,1);r=page.locator('#nav08-2');expect(r).to_be_visible();assert r.locator('button').count()==5
     r.locator('button').nth(2).click();expect(page.locator('#aggReg')).to_be_visible()
     return 'five original routes available'
    finally:page.evaluate('()=>{Element.prototype.after=window.__oldAfter;return true}')
   test('R-FALLBACK','Menu insertion failure preserves original paths',fallback)
   def fallback_stat():
    page.evaluate("""()=>{window.__oldAfter=Element.prototype.after;Element.prototype.after=function(...a){if(a.some(x=>x?.id==='statView129Row'))throw Error('synthetic stat mount failure');return window.__oldAfter.apply(this,a)};return true}""")
    try:
     nav(0,4);nav(1,0);r=page.locator('#nav08-2');expect(r).to_be_visible();assert r.locator('button').count()==3
     r.locator('button').nth(1).click();expect(r.locator('button').nth(1)).to_have_attribute('aria-pressed','true');expect(page.locator('#view08-data')).to_be_visible()
     return 'three original statistics routes available'
    finally:page.evaluate('()=>{Element.prototype.after=window.__oldAfter;return true}')
   test('R-FALLBACK-stat','Statistics menu mount failure preserves paths',fallback_stat)

   def draft():
    nav(0,2);page.get_by_role('button',name='S-21 · S-3 수기 입력').click();d=page.locator('#rc3InputDialog');expect(d).to_be_visible()
    expect(d).to_contain_text('암호화 임시 보관 준비 완료',timeout=20000)
    d.get_by_role('button',name='S-3 집회 참석').click()
    d.locator('.rc47fields label').filter(has_text='보고월').locator('select').select_option('2026-11')
    d.locator('.rc47fields label').filter(has_text='대면').locator('input').fill('81')
    d.locator('.rc47fields label').filter(has_text='줌').locator('input').fill('21')
    d.get_by_role('button',name='기록 등록 / 수정').click()
    expect(d).to_contain_text('기기 암호화 임시 보관 완료',timeout=15000)
    choice['dismiss']=True
    try:d.get_by_role('button',name='닫기',exact=True).first.click();expect(d).to_be_visible();assert '확정하지 않은' in dialogs[-1]['message']
    finally:choice['dismiss']=False
    d.get_by_role('button',name='닫기',exact=True).first.click();expect(d).to_have_count(0)
    page.get_by_role('button',name='S-21 · S-3 수기 입력').click();expect(d).to_contain_text('미확정 수기 입력 복구',timeout=20000)
    d.get_by_role('button',name='S-3 집회 참석').click();expect(d).to_contain_text('2026-11');expect(d).to_contain_text('102')
    d.get_by_role('button',name='닫기',exact=True).first.click();return 'cancel, close, recover encrypted draft; no commit'
   test('R-DRAFT','Cancel/confirm unsaved edit and restore encrypted draft',draft)
  else:results.append(dict(id='R-REST',status='BLOCKED',reason='fixture authentication failed'))
  c.close();browser.close()
 server.shutdown()
assert hashlib.sha256((SITE/'index.html').read_bytes()).hexdigest()==sha
if errors:results.append(dict(id='R-JS',status='FAIL',errors=errors))
report={'candidate_sha256':sha,'fixture':'synthetic only','results':results,'downloads':downloads,'dialogs':dialogs,'uncovered':['Physical Galaxy/iPad and physical printing']}
(OUT/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps({k:sum(x['status']==k for x in results) for k in ('PASS','FAIL','BLOCKED')}),flush=True)
if any(x['status']!='PASS' for x in results):raise SystemExit(1)
