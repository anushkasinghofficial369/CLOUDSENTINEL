import json, tempfile, threading, unittest, urllib.request, urllib.error
from pathlib import Path
from http.server import ThreadingHTTPServer
import app

class ApiTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory(); cls.old=app.DB; app.DB=Path(cls.tmp.name)/'api.sqlite'; app.connect().close()
  cls.server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler); cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True); cls.thread.start(); cls.base=f'http://127.0.0.1:{cls.server.server_address[1]}'
 @classmethod
 def tearDownClass(cls):
  cls.server.shutdown(); cls.server.server_close(); app.DB=cls.old; cls.tmp.cleanup()
 def request(self,path,body=None,method=None,ctype='application/json'):
  data=None if body is None else (body if isinstance(body,bytes) else json.dumps(body).encode()); req=urllib.request.Request(self.base+path,data=data,headers={'Content-Type':ctype} if data else {},method=method)
  try:
   with urllib.request.urlopen(req) as r:return r.status,r.headers.get('Content-Type'),r.read()
  except urllib.error.HTTPError as e:return e.code,e.headers.get('Content-Type'),e.read()
 def test_ingest_then_report_status_and_note(self):
  event={'eventID':'api-iam-1','eventTime':'2025-01-01T00:00:00Z','eventName':'AttachRolePolicy','userIdentity':{'principalId':'analyst-test'}}
  status,_,data=self.request('/api/v1/ingestion',event,'POST'); self.assertEqual(status,200); self.assertEqual(json.loads(data)['accepted'],1)
  findings=json.loads(self.request('/api/v1/findings')[2])['items']; fid=findings[0]['id']
  self.assertEqual(self.request(f'/api/v1/findings/{fid}/status',{'status':'Investigating'},'POST')[0],200)
  self.assertEqual(self.request(f'/api/v1/findings/{fid}/notes',{'note':'Review actor context'},'POST')[0],201)
  self.assertEqual(self.request(f'/api/v1/reports/{fid}')[0],200)
  self.assertIn('text/csv',self.request(f'/api/v1/reports/{fid}.csv')[1])
  self.assertGreaterEqual(len(json.loads(self.request('/api/v1/audit')[2])['items']),3)
 def test_import_inventory_endpoint(self):
  doc=json.loads((Path(__file__).parents[2]/'sample-data/iam-inventory.json').read_text())
  self.assertEqual(self.request('/api/v1/identities/import',doc,'POST')[0],200)
  graph=json.loads(self.request('/api/v1/attack-graph')[2]); self.assertTrue(graph['loaded']); self.assertGreater(len(graph['nodes']),0)
 def test_invalid_inventory_rejected(self):
  self.assertEqual(self.request('/api/v1/identities/import',{'schemaVersion':'wrong'},'POST')[0],400)
 def test_jsonl_invalid_line_is_counted_without_dropping_valid_record(self):
  valid={'eventID':'jsonl-event','eventTime':'2025-01-01T00:00:00Z','eventName':'ListBuckets'}
  payload=[valid,{'_invalidJSONLine':True}]; c=app.connect()
  accepted=invalid=0
  for row in payload:
   try:
    e=app.normalize(row); c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence'))); accepted+=1
   except ValueError: invalid+=1
  c.commit(); self.assertEqual((accepted,invalid),(1,1))
if __name__=='__main__':unittest.main()
