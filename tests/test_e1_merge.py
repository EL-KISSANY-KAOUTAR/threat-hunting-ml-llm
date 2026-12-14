import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from merge_e1_ground_truth import merge
class MergeTests(unittest.TestCase):
 def row(self):return dict(run_id='R-001',campaign='1',scenario_id='B01',mitre_id='',host='SOC-ENDPOINT',start_utc='2026-01-01T10:00:00Z',end_utc='2026-01-01T10:30:00Z',kind='benign',operator='TEST',notes='session complete')
 def test_remap(self):self.assertEqual(merge([], [self.row()], 'R-900')[0]['run_id'],'R-900')
 def test_collision(self):
  with self.assertRaises(ValueError):merge(merge([], [self.row()], 'R-900'),[self.row()],'R-900')
 def test_interrupted(self):
  r=self.row();r['notes']='session interrompue'
  with self.assertRaises(ValueError):merge([], [r],'R-900')
