import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from campaigns import validate,utc
class Tests(unittest.TestCase):
 def row(self):return dict(run_id='R-103',campaign='1',scenario_id='S03',mitre_id='T1059.001',host='SOC-ENDPOINT',start_utc='2026-01-01T10:00:00Z',end_utc='2026-01-01T10:01:00Z',kind='attack',operator='TEST',notes='synthetic test only')
 def test_valid(self):self.assertEqual(validate([self.row()]),1)
 def test_duplicate(self):
  with self.assertRaises(ValueError):validate([self.row(),self.row()])
 def test_overlap(self):
  r=self.row();r['run_id']='R-104'
  with self.assertRaises(ValueError):validate([self.row(),r])
 def test_wrong_host(self):
  r=self.row();r['host']='wrong'
  with self.assertRaises(ValueError):validate([r])
 def test_timezone(self):self.assertEqual(utc('2026-01-01T11:00:00+01:00').hour,10)
 def test_naive(self):
  with self.assertRaises(ValueError):utc('2026-01-01T11:00:00')
if __name__=='__main__':unittest.main()
