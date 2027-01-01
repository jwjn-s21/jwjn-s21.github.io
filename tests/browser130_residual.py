"""Residual real Chromium audit. Candidate untouched. Synthetic CP083 archive only."""
import base64, hashlib, http.server, json, pathlib, re, shutil, tempfile, threading, zipfile, io
import fitz
from openpyxl import load_workbook
from playwright.sync_api import sync_playwright, expect
ROOT=pathlib.Path(__file__).resolve().parents[1]
SITE=ROOT/'candidate' if (ROOT/'candidate').exists() else ROOT
OUT=ROOT/'browser-evidence';OUT.mkdir(exist_ok=True)
FIX=OUT/'residual.zip';FIX.write_bytes(base64.b64decode((ROOT/'tests'/'fixture-residual.b64').read_text()))
original=(SITE/'index.html').read_bytes(); sha=hashlib.sha256(original).hexdigest()
assert sha=='b3eda436974049ef6cd2b21bf98c21c6732573e5f5b76797e3d4f34f66eb7b2d'
with zipfile.ZipFile(FIX) as z:archive=json.loads(z.read('S21-v2.json'))
pub=archive['body']['publicKey'];pin=hashlib.sha256(json.dumps([pub[k] for k in ['kty','crv','x','y']],separators=(',',':')).encode()).hexdigest()
pattern=rb"(?<=const S21_FIXED_FINGERPRINT=')[a-f0-9]{64}(?=';)"
assert len(re.findall(pattern,original))==1
results=[];errors=[];dialogs=[];downloads=[]
def test(id,desc,fn):
 try:
  detail=fn();results.append(dict(id=id,description=desc,status='PASS',detail=detail));print('PASS',id,desc,detail or '',flush=True);return True
 except Exception as e:
  results.append(dict(id=id,description=desc,status='FAIL',error=str(e)[:1200]));print('FAIL',id,desc,str(e)[:700],flush=True);return False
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
   if kind=='pdf':return dict(file=dl.suggested_filename,pages=pdfinfo(b,n))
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
   test('R-P01','Individual 2 service years, one page',lambda:run(7,'0:0','onePdf','pdf',1,setup=person))
   for year in ('2026','2027'):
    test('R-P01-'+year,'Individual selected year, one page',lambda y=year:run(7,'0:0','onePdf','pdf',1,setup=lambda:(person(),select('scope',y))))
   route(7,'0:0');select('scope','both')
   for v,btn,n in [('0:1','pubPdf',2),('0:2','regPdf',3),('0:5','allPdf',6),('0:6','pastPdf08',1)]:
    test('R-P-'+btn,'Personal card download, page count',lambda v=v,btn=btn,n=n:run(7,v,btn,'pdf',n))
   test('R-P-regName','Selected regular pioneer',lambda:run(7,'0:2','regName','pdf',1,setup=lambda:select('regPerson','TEST002')))
   test('R-P-special','Reference month special pioneer',lambda:run(7,'0:3','personalBasisPdf113','pdf',1,setup=basis))
   test('R-P-aux','Auxiliary pioneer selected period',lambda:run(7,'0:4','auxPeriodPdf113','pdf',1))
   for i,n in [(0,2),(1,1),(2,2)]:
    test('R-P-G'+str(i+1),'Group personal S-21 pages',lambda i=i,n=n:run(7,f'2:{i}','groupPdf','pdf',n,setup=lambda:select('groupChoice',str(i+1))))
   test('R-P-Gpub','Current group ordinary personal cards',lambda:run(7,'2:3','pubGroup08','pdf',2,setup=lambda:select('autoGroup','1')))
   test('R-P-Greg','Current group regular personal cards',lambda:run(7,'2:4','regGroup','pdf',1,setup=lambda:select('autoGroup','2')))
   for role in ('special','missionary'):
    test('R-P-G'+role,'Independent group category personal card',lambda role=role:run(7,'2:0','groupIndependent084','pdf',1,setup=lambda:(page.get_by_label('현재 집단',exact=True).select_option('3'),page.get_by_label('독립 자격').select_option(role))))
   test('R-P-combine','Selected two persons, combined PDF',lambda:run(7,'5:3','combineSelected','pdf',2,setup=lambda:page.locator('#combineList').select_option(['TEST001','TEST002'])))
   test('R-P-classified','Classified PDF cover + one card',lambda:run(7,'7:0','classifiedPdf110','pdf',2,setup=lambda:select('classifiedChoice110','special')))
   test('R-Z-G','Group ZIP three files and matching pages',lambda:run(7,'2:5','groupZip','zip',3,counts=[2,1,2]))
   test('R-Z-R','Regular group ZIP',lambda:run(7,'2:5','regGroupsZip','zip',1,counts=[1]))
   test('R-Z-class','Classified ZIP raw members and page counts',lambda:run(7,'7:0','classifiedZip110','zip',7,counts=[3,2,2,2,3,2,3]))
   for v,btn,n in [('3:0','att08',None),('3:1','att08',None),('3:2','attPdf',None)]:
    test('R-W-'+v,'Attendance work PDF',lambda v=v,btn=btn,n=n:run(3,v,btn,'pdf',n,setup=month if v=='3:0' else None))
   def s3():
    route(3,'3:0');month();return download(page.get_by_role('button',name='S-3 월별 PDF 저장'),'pdf',1)
   test('R-W-S3','S-3 monthly attendance PDF',s3)
   for v,btn in [('4:0','comparePub'),('4:1','compareReg'),('4:2','compareExtra08'),('4:3','compareExtra08')]:
    test('R-W-'+v,'Annual comparison PDF',lambda v=v,btn=btn:run(4,v,btn,'pdf'))
   test('R-Z-cards','Four legacy card classification ZIP',lambda:run(5,'5:0','zipPdf','zip',4,counts=[2,1,3,6]))
   test('R-Z-visit','Visit ZIP includes 10 PDFs + XLSX',lambda:run(5,'5:1','visitZip','zip',11))
   test('R-Z-shepherd','Group ZIP with whole group + regular',lambda:run(5,'5:2','shepherdZip','zip',2,counts=[1,1],setup=lambda:select('autoGroup','2')))
   for v,ids in [('6:0',allids),('6:1',['TEST001','TEST003']),('6:2',['TEST002']),('6:3',['TEST004']),('6:4',['TEST004','TEST005']),('6:6',['TEST005'])]:
    test('R-X-'+v,'Filtered Excel content exact IDs (no duplicates)',lambda v=v,ids=ids:run(6,v,'roster08','xlsx',ids=ids,setup=(lambda:select('autoGroup','3')) if v=='6:4' else None))
   def workbook():
    r=run(6,'6:0','rosterExport','xlsx');assert r['전체']==allids and len(r)==8,r;return r
   test('R-X-all','Integrated Excel eight sheets, current roster',workbook)
   test('R-X-aux','Monthly auxiliary Excel exact ID',lambda:run(6,'6:7','auxRoster113','xlsx',ids=['TEST003'],setup=month))
   def preview(zoom=True,scope='both'):
    route(3,'3:3');select('s88Scope129',scope);page.locator('#s88Zoom129').set_checked(zoom);page.evaluate('window.__drawLog=[]');page.locator('#s88previewTotal113').click();d=page.locator('#s88Preview113');expect(d).to_be_visible(timeout=15000)
    return d,page.evaluate('window.__drawLog')
   def zoom_values():
    d,logs=preview();blue=[l for l in logs if l['color']=='#2563eb'];black=[l['t'] for l in logs if l['color']=='#111111']
    assert sorted(l['t'] for l in blue)==sorted(['(50)','(25)','(25)','(45)','(23)','(23)','(50)','(25)','(45)','(23)','(23)']),(blue,black)
    assert '2026' in black and '2027' in black and '220' in black and '240' in black and '90' in black,black
    assert all(float(re.search(r'([\d.]+)px',l['font'])[1])<=8 for l in blue)
    x=download(d.get_by_role('button',name='PDF 저장'),'pdf',1)
    # Print output inspected by Chromium's print PDF; print UI invocation tracked separately.
    page.evaluate("window.__printCalls=0;window.print=()=>{window.__printCalls++}")
    d.get_by_role('button',name='인쇄').click();assert page.evaluate('window.__printCalls')==1
    printed=page.pdf(print_background=True,prefer_css_page_size=True);pdfinfo(printed,1)
    d.get_by_role('button',name='닫기').click();return dict(blue=[l['t'] for l in blue],pdf=x,print_pages=1)
   test('R-S88-zoom','Nonzero Zoom, missing split annual blank; preview/save/print',zoom_values)
   def total():
    if page.locator('#s88Preview113').count():page.locator('#s88Preview113').get_by_role('button',name='닫기').click()
    d,logs=preview(False); assert not [l for l in logs if l['color']=='#2563eb'];x=download(d.get_by_role('button',name='PDF 저장'),'pdf',1);d.get_by_role('button',name='닫기').click();return x
   test('R-S88-total','Zoom off preview and PDF',total)
   for y in ('2026','2027'):
    def scope(y=y):
     d,logs=preview(True,y);black=[l['t'] for l in logs];assert y in black and ('2027' if y=='2026' else '2026') not in black
     x=download(d.get_by_role('button',name='PDF 저장'),'pdf',1);d.get_by_role('button',name='닫기').click();return x
    test('R-S88-'+y,'Selected service year only',scope)
   def fallback():
    page.evaluate("""window.__oldAfter=Element.prototype.after;Element.prototype.after=function(...a){if(a.some(x=>x?.id==='outputView129Row'))throw Error('synthetic mount failure');return window.__oldAfter.apply(this,a)}""")
    try:
     nav(0,5);nav(1,1);r=page.locator('#nav08-2');expect(r).to_be_visible();assert r.locator('button').count()==5
     r.locator('button').nth(2).click();expect(page.locator('#aggReg')).to_be_visible()
     return 'five original routes available'
    finally:page.evaluate('Element.prototype.after=window.__oldAfter')
   test('R-FALLBACK','Menu insertion failure preserves original paths',fallback)
   def draft():
    nav(0,2);page.get_by_role('button',name='S-21 · S-3 수기 입력').click();d=page.locator('#rc3InputDialog');expect(d).to_be_visible()
    expect(d).to_contain_text('암호화 임시 보관 준비 완료',timeout=20000)
    d.get_by_role('button',name='S-3 집회 참석').click()
    d.get_by_text('보고월',exact=True).locator('select').select_option('2026-11')
    d.get_by_text('대면',exact=True).locator('input').fill('81')
    d.get_by_text('줌',exact=True).locator('input').fill('21')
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
