# SPDX-License-Identifier: Apache-2.0
"""Local service layer. Trusted host must authenticate principals, protect DB and anchor heads externally."""
import sqlite3, hashlib, json, time

class Cases:
    def __init__(self,path):
        self.db=sqlite3.connect(path,isolation_level='IMMEDIATE')
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS acl(k TEXT,u TEXT,role TEXT,PRIMARY KEY(k,u));
        CREATE TABLE IF NOT EXISTS changes(k TEXT,n INTEGER,body TEXT,h TEXT,PRIMARY KEY(k,n));
        """)
    def role(self,k,u):
        row=self.db.execute('SELECT role FROM acl WHERE k=? AND u=?',(k,u)).fetchone()
        if not row: raise PermissionError
        return row[0]
    def create(self,k,u):
        if not k or not u: raise ValueError
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            if self.db.execute('SELECT 1 FROM acl WHERE k=?',(k,)).fetchone():raise ValueError
            self.db.execute("INSERT INTO acl VALUES(?,?,'owner')",(k,u))
            self._record(k,u,'create',{})
    def _record(self,k,u,event,data):
        _,prev=self.read(k,u)
        n=self.db.execute('SELECT count(*) FROM changes WHERE k=?',(k,)).fetchone()[0]+1
        body=json.dumps([k,n,time.time_ns(),u,event,data,prev],sort_keys=True,allow_nan=False)
        self.db.execute('INSERT INTO changes VALUES(?,?,?,?)',(k,n,body,hashlib.sha256(body.encode()).hexdigest()))
    def write(self,k,u,event,data):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            role=self.role(k,u)
            if event=='grant' and role=='owner':
                target,level=data
                if not target or target==u or level not in ('reviewer','reader','remove'):raise ValueError
                self.db.execute('DELETE FROM acl WHERE k=? AND u=?',(k,target))
                if level!='remove':self.db.execute('INSERT INTO acl VALUES(?,?,?)',(k,target,level))
            elif not (role=='owner' and event=='evidence' or role=='reviewer' and event=='dissent'):raise PermissionError
            self._record(k,u,event,data)
    def read(self,k,u,anchor=None):
        self.role(k,u)
        prev=''; records=[]
        for n,b,h in self.db.execute('SELECT n,body,h FROM changes WHERE k=? ORDER BY n',(k,)):
            row=json.loads(b)
            if row[:2]!=[k,len(records)+1] or row[-1]!=prev or hashlib.sha256(b.encode()).hexdigest()!=h: raise ValueError('integrity')
            prev=h;records.append(row)
        if anchor is not None and prev!=anchor:raise ValueError('head mismatch')
        return records,prev
if __name__=='__main__':
    from unittest import TestCase
    t=TestCase();s=Cases(':memory:');s.create('1','a');s.create('2','b')
    s.write('1','a','grant',['b','reviewer']);s.write('1','a','evidence',{'sample':1})
    t.assertRaises(PermissionError,s.read,'2','a')
    t.assertRaises(PermissionError,s.write,'1','b','evidence',{})
    s.write('1','b','dissent','missing')
    _,h=s.read('1','a');s.write('1','a','grant',['b','remove'])
    t.assertRaises(PermissionError,s.read,'1','b')
    t.assertRaises(ValueError,s.read,'1','a',h)
    s.db.execute("UPDATE changes SET body='[]' WHERE n=2")
    t.assertRaises(ValueError,s.read,'1','a')
    print('Case isolation, review roles, revocation and integrity checks passed')
