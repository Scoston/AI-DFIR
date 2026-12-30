# SPDX-License-Identifier: Apache-2.0
"""Offline adapter. Supply authenticated identities, trusted public keys and UTC seconds externally."""
import sqlite3, hashlib, json, re, os, base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def verify(packet,keys):
    meta=packet['manifest']
    keys[(meta['tenant'],meta['actor'])].verify(base64.b64decode(packet['signature'],validate=True),canonical(meta))
    if hashlib.sha256(canonical(packet['record'])).hexdigest()!=meta['digest']:raise ValueError('digest')
    return meta
class Store:
    def __init__(self,path,roles,keys):
        self.roles=roles
        self.keys=keys
        self.db=sqlite3.connect(path,isolation_level=None)
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS jobs(tenant,task,owner,until,epoch,done,PRIMARY KEY(tenant,task));
        CREATE TABLE IF NOT EXISTS evidence(tenant,caseid,version,packet,PRIMARY KEY(tenant,caseid,version));
        CREATE TABLE IF NOT EXISTS holds(tenant,caseid,PRIMARY KEY(tenant,caseid));
        CREATE TRIGGER IF NOT EXISTS immutable BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'immutable'); END;
        CREATE TRIGGER IF NOT EXISTS held BEFORE DELETE ON evidence WHEN EXISTS(
        SELECT 1 FROM holds WHERE tenant=OLD.tenant AND caseid=OLD.caseid)
        BEGIN SELECT RAISE(ABORT,'legal hold'); END;
        """)
    def require(self,t,user,role):
        if role not in self.roles.get((t,user),()):raise PermissionError(role)
    def enqueue(self,t,user,task):
        self.require(t,user,'queue')
        self.db.execute('INSERT OR IGNORE INTO jobs VALUES(?,?,NULL,0,0,0)',(t,task))
    def lease(self,t,user,now):
        self.require(t,user,'worker')
        return self.db.execute("""UPDATE jobs SET owner=?,until=?,epoch=epoch+1 WHERE rowid=(
        SELECT rowid FROM jobs WHERE tenant=? AND until<=? AND done=0 ORDER BY rowid LIMIT 1)
        RETURNING task,epoch""",(user,now+300,t,now)).fetchone()
    def finish(self,t,user,now,task,epoch):
        self.require(t,user,'worker')
        return self.db.execute('UPDATE jobs SET done=1 WHERE tenant=? AND task=? AND owner=? AND epoch=? AND until>? AND done=0',(t,task,user,epoch,now)).rowcount==1
    def append(self,t,user,case,record,version,now,retain,key):
        self.require(t,user,'write')
        if retain<now or version<1:raise ValueError('retention or version')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.db.execute('SELECT version,packet FROM evidence WHERE tenant=? AND caseid=? ORDER BY version DESC LIMIT 1',(t,case)).fetchone()
            if version!=(old[0]+1 if old else 1):raise ValueError('stale head')
            if old and verify(json.loads(old[1]),self.keys)['at']>now:raise ValueError('time reversal')
            m=dict(tenant=t,actor=user,case=case,version=version,at=now,retain=retain,
                   previous=hashlib.sha256(old[1]).hexdigest() if old else None,digest=hashlib.sha256(canonical(record)).hexdigest())
            packet=dict(manifest=m,record=record,signature=base64.b64encode(key.sign(canonical(m))).decode())
            verify(packet,self.keys)
            self.db.execute('INSERT INTO evidence VALUES(?,?,?,?)',(t,case,version,canonical(packet)))
            self.db.commit()
            return hashlib.sha256(canonical(packet)).hexdigest()
        except Exception:
            self.db.rollback()
            raise
    def export(self,t,user,case,anchor):
        self.require(t,user,'read')
        parent=None
        packets=[]
        for raw, in self.db.execute('SELECT packet FROM evidence WHERE tenant=? AND caseid=? ORDER BY version',(t,case)):
            p=json.loads(raw)
            m=verify(p,self.keys)
            if (m['tenant'],m['case'],m['version'],m['previous'])!=(t,case,len(packets)+1,parent):raise ValueError('chain')
            parent=hashlib.sha256(raw).hexdigest()
            packets.append(p)
        if not packets or parent!=anchor:raise ValueError('head')
        return packets
    def hold(self,t,user,case):
        self.require(t,user,'custodian')
        self.db.execute('INSERT OR IGNORE INTO holds VALUES(?,?)',(t,case))
    def expire(self,t,user,case,anchor,now):
        self.require(t,user,'custodian')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            if any(p['manifest']['retain']>now for p in self.export(t,user,case,anchor)):raise ValueError('retained')
            self.db.execute('DELETE FROM evidence WHERE tenant=? AND caseid=?',(t,case))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

def redact(text):
    return re.sub(r'(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|\b\d{3}-\d{2}-\d{4}\b|\b(?:bearer\s+|(?:api[_-]?key|password)\s*[:=]\s*)\S+','[redacted]',text)
