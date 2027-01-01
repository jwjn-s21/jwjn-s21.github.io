from pathlib import Path
from openpyxl import load_workbook
import shutil
p=Path(__file__).parent; dest=p/'residual-fixture'; dest.mkdir(exist_ok=True)
w=load_workbook(p/'S21_TEST_Publishers.xlsx')
s=w.worksheets[0]
for r in range(2,5):s.cell(r,6,'2' if r==3 else '1')
s.insert_rows(1);s.cell(1,1,'기준일');s.cell(1,2,'2026-11-30')
for id,name,gender,group,flag in [('TEST004','가상특별','여','3',11),('TEST005','가상선교','남','3',12)]:
 row=[id,name,'1981-01-01','2001-01-01',gender,group,'다른 양']+[None]*11
 row[flag-1]='예';s.append(row)
row=['TEST006','가상전출','여','1','다른 양'] 
w.worksheets[2].append(['TEST006','가상전출','1980-01-01','2000-01-01','여','1','다른 양']+[None]*8+['2026-09-01','전출','확정'])
w.save(dest/'S21_TEST_Publishers.xlsx')
for year in (2026,2027):
 w=load_workbook(p/f'S21_TEST_Report_{year}.xlsx')
 for s in w:
  for r in range(2,5):s.cell(r,10,'2' if r==3 else '1')
  reported=s.title<='2026-11'
  for id,name,cat,h in [('TEST004','가상특별','특',100),('TEST005','가상선교','선',70)]:
   s.append([id,name,s.title,cat,'참여' if reported else None,1 if reported else None,h if reported else None,None,None,'3',None,None])
  if year==2026:s.append(['TEST006','가상전출',s.title,'전','참여',0,None,None,None,'1',None,None])
  if s.title in ('2025-11','2026-11'):
   for label,tot,face,zoom in [('평일집회',[100,120],[80,90],[20,30]),('주말집회',[110,130],[90,105],[20,25])]:
    for sub,vals in [('전체',tot),('대면',face),('줌',zoom)]:s.append([None,label,sub,*vals])
  if s.title=='2026-10':
   for sub,vals in [('전체',[90]),('대면',[]),('줌',[])]:s.append([None,'평일집회',sub,*vals])
 w.save(dest/f'S21_TEST_Report_{year}.xlsx')
shutil.copyfile(p/'S21_TEST_Previous.xlsx',dest/'S21_TEST_Previous.xlsx')
