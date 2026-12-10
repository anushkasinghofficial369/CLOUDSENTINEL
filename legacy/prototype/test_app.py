import json, tempfile, unittest
from pathlib import Path
import app

class PipelineTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.old=app.DB; app.DB=Path(self.tmp.name)/'test.sqlite'; app.connect().close()
 def tearDown(self): app.DB=self.old; self.tmp.cleanup()
 def test_normalize_sanitizes_and_is_stable(self):
  raw={'eventID':'evt-1','eventTime':'2025-01-01T00:00:00Z','eventName':'ConsoleLogin','userIdentity':{'principalId':'p'},'secretAccessKey':'do-not-store'}
  one=app.normalize(raw); two=app.normalize(raw)
  self.assertEqual(one['id'],two['id']); self.assertNotIn('do-not-store',one['evidence'])
 def test_malformed_record_rejected(self):
  with self.assertRaises(ValueError): app.normalize({'eventName':'PutUserPolicy'})
  with self.assertRaisesRegex(ValueError,'Malformed JSONL'):
   app.normalize({'_invalidJSONLine':True})
 def test_ingestion_idempotent_and_detections(self):
  c=app.connect()
  records=[{'eventID':f'f{i}','eventTime':f'2025-01-01T00:0{i}:00Z','eventName':'ConsoleLogin','sourceIPAddress':'203.0.113.5','userIdentity':{'principalId':'user-a'},'errorCode':'Failed'} for i in range(5)]
  for r in records:
   e=app.normalize(r); c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence')))
  c.commit(); self.assertGreaterEqual(app.analyze(c),1)
  self.assertEqual(c.execute('select count(*) from findings where rule="CS-AUTH-001"').fetchone()[0],1)
  self.assertEqual(app.analyze(c),0)
 def test_failed_login_window_is_forward_and_ten_minutes(self):
  c=app.connect()
  rows=[]
  for i,minute in enumerate((0,2,4,6,8)):
   raw={'eventID':f'boundary-{i}','eventTime':f'2025-01-01T00:{minute:02}:00Z','eventName':'ConsoleLogin','sourceIPAddress':'203.0.113.8','userIdentity':{'principalId':f'user-{i}'},'errorCode':'Denied'}
   e=app.normalize(raw); c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence')))
  c.commit(); app.analyze(c)
  self.assertGreaterEqual(c.execute('select count(*) from findings where rule="CS-AUTH-001"').fetchone()[0],1)
 def test_trust_and_storage_changes_are_review_findings(self):
  c=app.connect()
  for i,name in enumerate(('UpdateAssumeRolePolicy','PutPublicAccessBlock')):
   e=app.normalize({'eventID':f'config-{i}','eventTime':f'2025-01-01T00:0{i}:00Z','eventName':name,'userIdentity':{'principalId':'operator'}})
   c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence')))
  c.commit(); app.analyze(c)
  self.assertEqual(c.execute('select count(*) from findings where rule in ("CS-IAM-003","CS-S3-001")').fetchone()[0],2)
 def test_unknown_mfa_not_flagged(self):
  c=app.connect(); e=app.normalize({'eventID':'login','eventTime':'2025-01-01T00:00:00Z','eventName':'ConsoleLogin','userIdentity':{'principalId':'u'}})
  c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence'))); c.commit(); app.analyze(c)
  self.assertEqual(c.execute('select count(*) from findings where rule="CS-AUTH-002"').fetchone()[0],0)
if __name__=='__main__': unittest.main()
