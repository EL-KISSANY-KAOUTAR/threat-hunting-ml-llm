"""Merge reviewed C2 exports offline; never runs simulations."""
import argparse,csv
from pathlib import Path
from campaigns import read,validate,FIELDS

def merge(existing, incoming, benign_id=None):
    rows=[dict(r) for r in incoming]
    if benign_id is not None:
        if len(rows)!=1 or rows[0]['kind']!='benign':
            raise ValueError('Un seul export benign attendu')
        if 'session complete' not in rows[0]['notes']:
            raise ValueError('Session non confirmee complete')
        rows[0]['run_id']=benign_id
    result=existing+rows
    validate(result)
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('existing');p.add_argument('incoming');p.add_argument('output');p.add_argument('--benign-id');a=p.parse_args()
    result=merge(read(a.existing),read(a.incoming),a.benign_id)
    with open(a.output,'x',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(result)
    print(len(result),'lignes; preuves a verifier separement')
if __name__=='__main__':main()
