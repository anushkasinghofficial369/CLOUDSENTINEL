"""CloudSentinel local-first defensive CloudTrail analysis service."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json, sqlite3, hashlib, os, urllib.parse, uuid, datetime, ipaddress, csv, io
from identity_analysis import analyze_inventory, graph_hash

ROOT=Path(__file__).parent
DB=Path(os.getenv('CLOUDSENTINEL_DB', ROOT/'cloudsentinel.db'))
MAX_UPLOAD=5*1024*1024
RULES=[
 {'id':'CS-AUTH-001','name':'Repeated failed console authentication','severity':'High','detail':'Five failures for an identity or source IP within ten minutes.'},
 {'id':'CS-AUTH-002','name':'Console login without MFA evidence','severity':'Medium','detail':'Successful login with explicit MFA false; missing evidence is unknown.'},
 {'id':'CS-ROOT-001','name':'Root account activity','severity':'High','detail':'Root identity activity is surfaced for review.'},
 {'id':'CS-IAM-001','name':'IAM access or privilege change','severity':'High','detail':'Selected access-key and IAM policy mutation APIs.'},
 {'id':'CS-CT-001','name':'CloudTrail configuration changed','severity':'High','detail':'StopLogging, DeleteTrail, UpdateTrail observations.'},
 {'id':'CS-IAM-002','name':'Role assumption observed','severity':'Low','detail':'AssumeRole API activity; not a maliciousness verdict.'},
 {'id':'CS-IAM-003','name':'Role trust policy modified','severity':'Medium','detail':'UpdateAssumeRolePolicy requires contextual review.'},
 {'id':'CS-S3-001','name':'S3 access controls modified','severity':'Medium','detail':'Bucket policy, ACL, or public-access controls changed; exposure is not asserted.'},
]

def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute('''CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, time TEXT, name TEXT, source TEXT, account TEXT, region TEXT, principal TEXT, arn TEXT, ip TEXT, outcome TEXT, evidence TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, rule TEXT, title TEXT, severity TEXT, status TEXT DEFAULT 'New', principal TEXT, first_seen TEXT, evidence TEXT, UNIQUE(rule,evidence))''')
    c.execute('''CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, action TEXT, target TEXT, created TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY CHECK(id=1), content TEXT NOT NULL, digest TEXT NOT NULL, updated TEXT NOT NULL)''')
    c.execute('''CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, note TEXT NOT NULL, created TEXT NOT NULL)''')
    return c

def safe(obj):
    """Redact sensitive values recursively before persistence."""
    if isinstance(obj,dict):
        out={}
        for k,v in obj.items():
            if any(x in k.lower() for x in ('secretaccesskey','sessiontoken','authorization','password')): out[k]='[REDACTED]'
            else: out[k]=safe(v)
        return out
    if isinstance(obj,list): return [safe(x) for x in obj]
    return obj

def normalize(raw):
    if not isinstance(raw,dict): raise ValueError('Each event must be a JSON object')
    if raw.get('_invalidJSONLine') is not None: raise ValueError('Malformed JSONL line')
    # CloudTrail record and supported OCSF-ish event fields
    identity=raw.get('userIdentity') or {}
    if not isinstance(identity,dict): identity={}
    event_time=raw.get('eventTime') or raw.get('time') or raw.get('time_dt')
    name=raw.get('eventName') or raw.get('activity_name') or raw.get('type_name')
    if not event_time or not name: raise ValueError('eventTime and eventName are required')
    try: dt=datetime.datetime.fromisoformat(str(event_time).replace('Z','+00:00'))
    except ValueError: raise ValueError('Invalid event timestamp')
    if dt.tzinfo is None: dt=dt.replace(tzinfo=datetime.timezone.utc)
    ip=raw.get('sourceIPAddress') or raw.get('src_endpoint',{}).get('ip') if isinstance(raw.get('src_endpoint',{}),dict) else raw.get('sourceIPAddress')
    identity_arn=identity.get('arn') or raw.get('user_arn') or raw.get('actor',{}).get('user',{}).get('uid') if isinstance(raw.get('actor',{}),dict) else identity.get('arn')
    principal=identity.get('principalId') or raw.get('principal') or identity_arn or 'unknown'
    sanitized=safe(raw)
    stable=raw.get('eventID') or raw.get('uid') or hashlib.sha256(json.dumps(sanitized,sort_keys=True).encode()).hexdigest()
    return dict(id=str(stable),fingerprint=hashlib.sha256(str(stable).encode()).hexdigest(),time=dt.astimezone(datetime.timezone.utc).isoformat(),name=str(name),source=str(raw.get('eventSource') or raw.get('cloud',{}).get('provider') or 'unknown'),account=str(raw.get('recipientAccountId') or raw.get('account_id') or ''),region=str(raw.get('awsRegion') or raw.get('region') or ''),principal=str(principal),arn=str(identity_arn or ''),ip=str(ip or ''),outcome='failure' if raw.get('errorCode') or raw.get('status') in ('Failure','failed') else 'success',evidence=json.dumps(sanitized,separators=(',',':')))

def analyze(c):
    rows=c.execute('SELECT * FROM events ORDER BY time').fetchall()
    created=0
    def finding(rule,title,severity,principal,when,evidence):
        nonlocal created
        fid=hashlib.sha256((rule+evidence).encode()).hexdigest()
        cur=c.execute('INSERT OR IGNORE INTO findings(id,rule,title,severity,principal,first_seen,evidence) VALUES(?,?,?,?,?,?,?)',(fid,rule,title,severity,principal,when,evidence))
        created+=cur.rowcount
    failures={}
    for r in rows:
        ev=json.loads(r['evidence']); n=r['name'].lower(); identity=ev.get('userIdentity') or {}
        if r['outcome']=='failure' and r['name']=='ConsoleLogin':
            keys=['identity:'+r['principal']]
            if r['ip']: keys.append('ip:'+r['ip'])
            for key in keys: failures.setdefault(key,[]).append(r)
        if identity.get('type')=='Root' or r['principal'].lower().startswith('root'):
            finding('CS-ROOT-001','Root account activity','High',r['principal'],r['time'],r['id'])
        if r['name'] in ('CreateAccessKey','AttachUserPolicy','AttachRolePolicy','PutUserPolicy','PutRolePolicy','CreatePolicyVersion','SetDefaultPolicyVersion'):
            finding('CS-IAM-001','IAM access or privilege change','High',r['principal'],r['time'],r['id'])
        if r['name'] in ('StopLogging','DeleteTrail','UpdateTrail'):
            finding('CS-CT-001','CloudTrail configuration changed','High',r['principal'],r['time'],r['id'])
        if r['name']=='UpdateAssumeRolePolicy':
            finding('CS-IAM-003','Role trust policy modified; review required','Medium',r['principal'],r['time'],r['id'])
        if r['name'] in ('PutBucketPolicy','PutBucketAcl','PutPublicAccessBlock','DeletePublicAccessBlock'):
            finding('CS-S3-001','S3 access or public-access controls modified; review required','Medium',r['principal'],r['time'],r['id'])
        if r['name']=='ConsoleLogin' and r['outcome']=='success':
            mfa=identity.get('sessionContext',{}).get('sessionIssuer',{}).get('mfaAuthenticated') if isinstance(identity.get('sessionContext'),dict) else None
            if mfa is None: mfa=identity.get('sessionContext',{}).get('attributes',{}).get('mfaAuthenticated') if isinstance(identity.get('sessionContext'),dict) else None
            if mfa is False or str(mfa).lower()=='false': finding('CS-AUTH-002','Console login without MFA evidence','Medium',r['principal'],r['time'],r['id'])
        if r['name'] in ('AssumeRole','AssumeRoleWithSAML','AssumeRoleWithWebIdentity'):
            finding('CS-IAM-002','Role assumption observed','Low',r['principal'],r['time'],r['id'])
    for principal,events in failures.items():
        for event in events:
            start=datetime.datetime.fromisoformat(event['time'])
            recent=[x for x in events if 0 <= (datetime.datetime.fromisoformat(x['time'])-start).total_seconds() <= 600]
            if len(recent)>=5:
                actor=recent[0]['principal'] if principal.startswith('identity:') else 'source:'+principal[3:]
                finding('CS-AUTH-001','Repeated failed console authentication','High',actor,event['time'],','.join(sorted(x['id'] for x in recent))); break
    c.commit(); return created

class Handler(BaseHTTPRequestHandler):
    server_version='CloudSentinel/0.1'
    def log_message(self,*args): pass
    def send(self,status,data,ctype='application/json'):
        body=data if isinstance(data,bytes) else (json.dumps(data).encode() if ctype=='application/json' else data.encode())
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body))); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer'); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        path=urllib.parse.urlparse(self.path).path
        if path=='/' or path=='/index.html': return self.send(200,(ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        c=connect()
        if path=='/api/v1/health': return self.send(200,{'status':'ok','database':'sqlite','mode':'local-demo'})
        if path=='/api/v1/overview':
            return self.send(200,{'events':c.execute('select count(*) from events').fetchone()[0],'findings':c.execute("select count(*) from findings where status!='Resolved'").fetchone()[0],'high':c.execute("select count(*) from findings where severity='High' and status!='Resolved'").fetchone()[0],'active_rules':len(RULES),'recent': [dict(x) for x in c.execute('select id,time,name,principal,ip,outcome,region from events order by time desc limit 8')], 'severity':[dict(x) for x in c.execute("select severity,count(*) count from findings where status!='Resolved' group by severity") ]})
        if path=='/api/v1/events': return self.send(200,{'items':[dict(x) for x in c.execute('select id,time,name,source,account,region,principal,arn,ip,outcome from events order by time desc limit 500')]})
        if path=='/api/v1/detections': return self.send(200,{'items':[{**r,'enabled':True,'last_triggered':c.execute('select max(first_seen) from findings where rule=?',(r['id'],)).fetchone()[0]} for r in RULES]})
        if path=='/api/v1/findings': return self.send(200,{'items':[dict(x) for x in c.execute('select * from findings order by first_seen desc')]})
        if path=='/api/v1/audit': return self.send(200,{'items':[dict(x) for x in c.execute('select * from audit order by id desc limit 100')]})
        if path in ('/api/v1/identities','/api/v1/attack-graph','/api/v1/attack-graph/export'):
            row=c.execute('select content,digest,updated from inventory where id=1').fetchone()
            if not row: return self.send(200,{'loaded':False,'items':[],'nodes':[],'edges':[],'findings':[]})
            result=analyze_inventory(json.loads(row['content']))
            if path.endswith('identities'): return self.send(200,{'loaded':True,'updated':row['updated'],'digest':row['digest'],'items':result['entities'],'policies':result['policies'],'findings':result['findings'],'limitations':result['limitations']})
            graph={'loaded':True,'updated':row['updated'],'digest':row['digest'],'nodes':result['nodes'],'edges':result['edges'],'limitations':result['limitations']}
            if path.endswith('/export'): return self.send(200,graph)
            return self.send(200,graph)
        if path.startswith('/api/v1/reports/'):
            fid=path.rsplit('/',1)[-1].removesuffix('.csv'); finding=c.execute('select * from findings where id=?',(fid,)).fetchone()
            if not finding: return self.send(404,{'error':'Finding not found'})
            evidence=[]
            for eid in str(finding['evidence']).split(','):
                ev=c.execute('select id,time,name,source,account,region,principal,arn,ip,outcome,evidence from events where id=?',(eid,)).fetchone()
                if ev: evidence.append(dict(ev))
            notes=[dict(x) for x in c.execute('select note,created from notes where finding_id=? order by created',(fid,))]
            report={'finding':dict(finding),'events':evidence,'notes':notes,'limitations':['This report reflects only imported local evidence and bounded implemented detection rules. No assertion of compromise or complete authorization analysis is made.']}
            if urllib.parse.urlparse(self.path).path.endswith('.csv'):
                out=io.StringIO(); writer=csv.writer(out); writer.writerow(['finding_id','rule','title','severity','status','principal','first_seen','evidence_events']); writer.writerow([finding['id'],finding['rule'],finding['title'],finding['severity'],finding['status'],finding['principal'],finding['first_seen'],finding['evidence']]); writer.writerow([]); writer.writerow(['event_id','time','event_name','principal','source_ip','outcome']);
                for ev in evidence: writer.writerow([ev['id'],ev['time'],ev['name'],ev['principal'],ev['ip'],ev['outcome']])
                return self.send(200,out.getvalue(),'text/csv; charset=utf-8')
            return self.send(200,report)
        return self.send(404,{'error':'Not found'})
    def do_POST(self):
        path=urllib.parse.urlparse(self.path).path
        if path=='/api/v1/identities/import':
            length=int(self.headers.get('Content-Length','0'))
            if length>MAX_UPLOAD: return self.send(413,{'error':'Upload exceeds 5 MiB limit'})
            try:
                doc=json.loads(self.rfile.read(length)); result=analyze_inventory(doc)
            except (ValueError,TypeError,json.JSONDecodeError) as ex: return self.send(400,{'error':str(ex)[:200]})
            content=json.dumps(safe(doc),sort_keys=True); digest=hashlib.sha256(content.encode()).hexdigest(); now=datetime.datetime.now(datetime.timezone.utc).isoformat(); c=connect()
            c.execute('INSERT INTO inventory(id,content,digest,updated) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET content=excluded.content,digest=excluded.digest,updated=excluded.updated',(content,digest,now))
            c.execute('INSERT INTO audit(action,target,created) VALUES(?,?,?)',('identity.inventory_imported',digest,now)); c.commit()
            return self.send(200,{'status':'completed','entities':len(result['entities']),'policies':len(result['policies']),'resources':len(result['resources']),'analysis_findings':len(result['findings']),'digest':digest})
        if path.startswith('/api/v1/findings/') and path.endswith('/notes'):
            fid=path.split('/')[-2]; c=connect()
            if not c.execute('select 1 from findings where id=?',(fid,)).fetchone(): return self.send(404,{'error':'Finding not found'})
            try: body=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0')))); note=str(body['note']).strip()
            except Exception: return self.send(400,{'error':'Expected JSON note'})
            if not note or len(note)>2000: return self.send(400,{'error':'Note must contain 1 to 2000 characters'})
            now=datetime.datetime.now(datetime.timezone.utc).isoformat(); nid=str(uuid.uuid4()); c.execute('insert into notes values(?,?,?,?)',(nid,fid,note,now)); c.execute('insert into audit(action,target,created) values(?,?,?)',('finding.note_added',fid,now)); c.commit()
            return self.send(201,{'id':nid,'finding_id':fid,'note':note,'created':now})
        if path=='/api/v1/ingestion':
            length=int(self.headers.get('Content-Length','0'))
            if length>MAX_UPLOAD: return self.send(413,{'error':'Upload exceeds 5 MiB limit'})
            try:
                payload=json.loads(self.rfile.read(length))
                records=payload.get('Records') if isinstance(payload,dict) and 'Records' in payload else payload
                if not isinstance(records,list): records=[records]
                if len(records)>20000: return self.send(413,{'error':'Maximum 20,000 records per import'})
            except Exception: return self.send(400,{'error':'Invalid JSON input'})
            c=connect(); ok=bad=dupes=0; errors=[]
            for i,raw in enumerate(records):
                try:
                    e=normalize(raw)
                    cur=c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',tuple(e[k] for k in ('id','fingerprint','time','name','source','account','region','principal','arn','ip','outcome','evidence')))
                    if cur.rowcount: ok+=1
                    else: dupes+=1
                except (ValueError,TypeError,KeyError) as ex:
                    bad+=1
                    if len(errors)<20: errors.append({'record':i,'error':str(ex)[:180]})
            c.commit(); generated=analyze(c)
            c.execute('INSERT INTO audit(action,target,created) VALUES(?,?,?)',('ingestion.completed',f'{ok} accepted, {bad} invalid, {dupes} duplicate',datetime.datetime.now(datetime.timezone.utc).isoformat())); c.commit()
            return self.send(200,{'status':'completed_with_errors' if bad else 'completed','accepted':ok,'invalid':bad,'duplicates':dupes,'findings_created':generated,'errors':errors})
        if path.startswith('/api/v1/findings/') and path.endswith('/status'):
            try: body=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0')))); status=body['status']
            except Exception: return self.send(400,{'error':'Expected JSON status'})
            if status not in ('New','Acknowledged','Investigating','Resolved','False Positive'): return self.send(400,{'error':'Invalid finding status'})
            c=connect(); fid=path.split('/')[-2]; cur=c.execute('UPDATE findings SET status=? WHERE id=?',(status,fid)); c.execute('INSERT INTO audit(action,target,created) VALUES(?,?,?)',('finding.status_changed',fid,datetime.datetime.now(datetime.timezone.utc).isoformat())); c.commit()
            return self.send(200 if cur.rowcount else 404,{'updated':bool(cur.rowcount),'status':status})
        return self.send(404,{'error':'Not found'})

def main():
    connect().close(); port=int(os.getenv('PORT','8000')); print(f'CloudSentinel local demo listening on 0.0.0.0:{port}',flush=True); ThreadingHTTPServer(('0.0.0.0',port),Handler).serve_forever()
if __name__=='__main__': main()
