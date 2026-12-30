"""Offline planning and validation only; never executes scenarios."""
import csv,json,re,argparse
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[1]
FIELDS='run_id,campaign,scenario_id,mitre_id,host,start_utc,end_utc,kind,operator,notes'.split(',')
CAT=json.loads((ROOT/'data/scenarios.yaml').read_text())['scenarios']
BY={s['id']:s for s in CAT}
def utc(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('Fuseau obligatoire')
    return d.astimezone(timezone.utc)
def read(p):
    with open(p,encoding='utf-8-sig',newline='') as f:
        r=csv.DictReader(f)
        if r.fieldnames!=FIELDS: raise ValueError('Colonnes C2 incorrectes')
        return list(r)
def validate(rows):
    seen=set(); windows=[]
    for r in rows:
        if None in r or any(v is None for v in r.values()): raise ValueError('Ligne incomplète')
        rid=r['run_id']; n=int(rid[2:]) if re.fullmatch(r'R-\d{3,}',rid) else -1
        if rid in seen or n<0: raise ValueError('run_id invalide ou dupliqué: '+rid)
        seen.add(rid)
        if r['campaign'] not in ('1','2','3','99') or not r['operator'].strip(): raise ValueError('Campagne/opérateur invalide')
        s=BY.get(r['scenario_id']); k=r['kind']
        if not s or k!=s['kind'] or r['mitre_id']!=s['mitre_id'] or r['host']!=s['host']: raise ValueError('Catalogue incompatible: '+rid)
        if not (100<=n<=499 if k=='attack' else n>=900): raise ValueError('Plage invalide')
        a,b=utc(r['start_utc']),utc(r['end_utc'])
        if any(not r[x].endswith(('Z','+00:00','+0000')) for x in ('start_utc','end_utc')) or b<=a: raise ValueError('UTC ou durée invalide')
        if any(h==r['host'] and a<=y and b>=x for h,x,y in windows): raise ValueError('Fenêtres superposées')
        windows.append((r['host'],a,b))
    return len(rows)
def main():
    p=argparse.ArgumentParser(); p.add_argument('csv'); a=p.parse_args(); n=validate(read(a.csv)); print(f'{n} lignes contrôlées; aucune preuve d’exécution déduite'); return 0 if n else 2
if __name__=='__main__': raise SystemExit(main())
