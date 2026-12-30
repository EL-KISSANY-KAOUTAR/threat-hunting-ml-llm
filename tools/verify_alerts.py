"""Read-only candidate report. No automatic attribution or attack execution."""
import argparse,csv,json
from campaigns import read,validate,utc
p=argparse.ArgumentParser();p.add_argument('ground_truth');p.add_argument('alerts');p.add_argument('output');a=p.parse_args()
rows=read(a.ground_truth);validate(rows)
counts={r['run_id']:0 for r in rows}; malformed=0
with open(a.alerts,encoding='utf-8') as f,open(a.output,'x',encoding='utf-8',newline='') as out:
 w=csv.writer(out);w.writerow(['run_id','alert_id','timestamp','rule_id','status'])
 for line in f:
  try:
   alert=json.loads(line); t=utc(alert['timestamp']); host=alert['agent']['name']; aid=alert['id']; rule=alert['rule']['id']
  except (ValueError,KeyError,TypeError): malformed+=1;continue
  for r in rows:
   if host==r['host'] and utc(r['start_utc'])<=t<=utc(r['end_utc']):
    counts[r['run_id']]+=1;w.writerow([r['run_id'],aid,alert['timestamp'],rule,'CANDIDATE_REVIEW_REQUIRED'])
 for rid,n in counts.items():
  if not n:w.writerow([rid,'','','','NO_CANDIDATE_IN_INPUT'])
print('Lignes illisibles:',malformed,'; candidats:',sum(counts.values()),'; aucune attribution automatique')
