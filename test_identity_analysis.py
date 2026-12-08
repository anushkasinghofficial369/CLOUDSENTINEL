import unittest
from identity_analysis import analyze_inventory

class InventoryTests(unittest.TestCase):
 def test_bounded_analysis_and_partial_graph(self):
  inv={'schemaVersion':'cloudsentinel.iam/v1','entities':[{'type':'user','arn':'u','policies':['p']}], 'policies':[{'arn':'p','document':{'Statement':[{'Effect':'Allow','Action':'*','Resource':'*'}]}}], 'sensitiveResources':[{'arn':'arn:aws:s3:::secret/*'}]}
  out=analyze_inventory(inv)
  self.assertEqual(out['findings'][0]['rule'],'IAM-BROAD-ALLOW')
  self.assertTrue(any(e['type']=='potential_access' and e['certainty']=='partial' for e in out['edges']))
 def test_schema_must_be_explicit(self):
  with self.assertRaises(ValueError): analyze_inventory({'entities':[]})
 def test_explicit_deny_not_flagged_as_allow(self):
  inv={'schemaVersion':'cloudsentinel.iam/v1','entities':[],'policies':[{'arn':'p','document':{'Statement':[{'Effect':'Deny','Action':'*','Resource':'*'}]}}],'sensitiveResources':[]}
  self.assertEqual(analyze_inventory(inv)['findings'],[])
if __name__=='__main__': unittest.main()
