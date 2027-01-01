# SPDX-License-Identifier: Apache-2.0
"""Local append-only API. Caller supplies a verified identity and trusted workspace ACL."""
import sqlite3,json,hashlib,time,os
from pathlib import Path
def encode(x):
    return json.dumps(x,ensure_ascii=False,allow_nan=False,separators=(',',':'),sort_keys=True)
def digest(x):
    return hashlib.sha256(encode(x).encode()).hexdigest()
class Journal:
    def __init__(self,path,acl):
        self.acl=dict(acl)
        self.db=sqlite3.connect(path)
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS log(org TEXT,seq INTEGER,body TEXT,hash TEXT,PRIMARY KEY(org,seq));
        CREATE TRIGGER IF NOT EXISTS immutable BEFORE UPDATE ON log BEGIN SELECT RAISE(ABORT,'immutable'); END;
        CREATE TRIGGER IF NOT EXISTS retain BEFORE DELETE ON log BEGIN SELECT RAISE(ABORT,'retained'); END;
        """)
    def role(self,user,org,allowed):
        if self.acl.get((org,user)) not in allowed:raise PermissionError()
    def history(self,user,org,anchor=None):
        self.role(user,org,('analyst','reviewer','audit'))
        rows=[];prev=''
        for i,body,h in self.db.execute('SELECT seq,body,hash FROM log WHERE org=? ORDER BY seq',(org,)):
            x=json.loads(body)
            if i!=len(rows)+1 or x['org']!=org or x['seq']!=i or x['previous']!=prev or digest(x)!=h:raise ValueError('chain')
            rows.append(x);prev=h
        if anchor is not None and prev!=anchor:raise ValueError('external anchor mismatch')
        return rows,prev
    def append(self,user,org,previous,kind,payload):
        if kind not in ('case','dissent','revision','forecast','outcome','hold','retention'):raise ValueError('kind')
        self.role(user,org,('reviewer',) if kind in ('hold','retention','dissent') else ('analyst','reviewer'))
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            rows,head=self.history(user,org)
            if head!=previous:raise ValueError('offline conflict')
            item=dict(org=org,seq=len(rows)+1,actor=user,kind=kind,stamp=time.time_ns(),payload=payload,previous=head)
            h=digest(item)
            self.db.execute('INSERT INTO log VALUES(?,?,?,?)',(org,item['seq'],encode(item),h))
            return h
    def summary(self,user,org,anchor):
        rows,_=self.history(user,org,anchor)
        return dict(events=len(rows),holds=sum(x['kind']=='hold' for x in rows),dissent=sum(x['kind']=='dissent' for x in rows))
    def backup(self,path):
        # Trusted local operator only. Never expose a cross-workspace backup to clients.
        os.close(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600))
        target=sqlite3.connect(path)
        try:self.db.backup(target)
        finally:target.close()
