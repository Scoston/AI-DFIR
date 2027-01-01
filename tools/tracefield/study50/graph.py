# SPDX-License-Identifier: Apache-2.0
"""Private, offline SQLite time slices. Run this CLI only in an empty scratch directory."""
from pathlib import Path
import hashlib,sqlite3,os,json,sys,platform,shutil,tempfile
N=1_000_000
def check(x):
    if not x:raise ValueError('graph invariant failed')
def digest(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def host():
    boot=Path('/proc/sys/kernel/random/boot_id')
    return hashlib.sha256((platform.node()+(boot.read_text() if boot.exists() else '')).encode()).hexdigest()
def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS edge (id INTEGER PRIMARY KEY,origin TEXT NOT NULL,entity TEXT NOT NULL,observed INTEGER NOT NULL,ends INTEGER NOT NULL,recorded INTEGER NOT NULL,CHECK(ends>observed))')
    c.execute('CREATE INDEX IF NOT EXISTS lookup ON edge(entity,observed,ends,recorded)')
def asof(c,entity,t,cut):
    return c.execute('SELECT DISTINCT origin FROM edge WHERE entity=? AND observed<=? AND ends>? AND recorded<=? ORDER BY origin',(entity,t,t,cut)).fetchall()
def shard(k):
    check(k in (0,1))
    name='out'+str(k)
    if Path(name).exists():raise FileExistsError(name)
    c=sqlite3.connect(name);init(c)
    with c:
        c.executemany('INSERT INTO edge VALUES(?,?,?,?,?,?)',((i,'s'+str(i//4),'e'+str(i%1000),i,i+100,i+1) for i in range(k,N,2)))
    c.close()
    # Interrupted transaction. Uncommitted rows must disappear on close.
    c=sqlite3.connect(name);c.execute('DELETE FROM edge WHERE id=?',(k,));c.close()
    c=sqlite3.connect(name);check(c.execute('SELECT count(*) FROM edge').fetchone()[0]==N//2);c.close()
    Path('meta'+str(k)).write_text(json.dumps(dict(host=host(),sha=digest(name))))
def merge(order,dest):
    c=sqlite3.connect(dest);init(c)
    for k in order:
        name='out'+str(k)
        check(digest(name)==json.loads(Path('meta'+str(k)).read_text())['sha'])
        c.execute('ATTACH DATABASE ? AS part',(name,))
        with c:c.execute('INSERT INTO edge SELECT * FROM part.edge')
        c.execute('DETACH DATABASE part')
    check(c.execute("SELECT count(*),min(id),max(id),sum(origin!='s'||cast(id/4 AS INTEGER) OR entity!='e'||(id%1000) OR observed!=id OR ends!=id+100 OR recorded!=id+1) FROM edge").fetchone()==(N,0,N-1,0))
    check(asof(c,'e5',5,5)==[] and asof(c,'e5',5,6)==[('s1',)] and asof(c,'e5',105,106)==[])
    check(c.execute('PRAGMA integrity_check').fetchone()==('ok',))
    return c
def verify(multi):
    hosts={host(),*[json.loads(Path('meta'+str(k)).read_text())['host'] for k in (0,1)]}
    if multi:check(len(hosts)==3)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        a=merge([0,1],root/'a');b=merge([1,0],root/'b')
        try:
            with a:a.execute('INSERT INTO edge SELECT * FROM edge WHERE id=0')
        except sqlite3.IntegrityError:pass
        else:raise AssertionError
        backup=sqlite3.connect(root/'backup');a.backup(backup);backup.close();a.close()
        (root/'a').unlink()
        shutil.copy(root/'backup',root/'restore')
        r=sqlite3.connect(root/'restore')
        r.execute('ATTACH DATABASE ? AS reference',(str(root/'b'),))
        for x,y in [('main','reference'),('reference','main')]:
            check(r.execute(f'SELECT * FROM {x}.edge EXCEPT SELECT * FROM {y}.edge LIMIT 1').fetchone() is None)
        b.close();r.close()
        with open('out0','ab') as f:f.write(b'x')
        try:merge([0,1],root/'bad')
        except ValueError:pass
        else:raise AssertionError
        finally:
            with open('out0','r+b') as f:f.truncate(os.stat('out0').st_size-1)
    print(json.dumps(dict(records=N,origins=N//4,distinctRunnerFingerprints=len(hosts),reversed=True,restored=True,corruptRejected=True,duplicateRejected=True)))
if __name__=='__main__':
    if sys.argv[1]=='verify':verify(True)
    elif sys.argv[1]=='local':
        with tempfile.TemporaryDirectory() as td:
            os.chdir(td);shard(0);shard(1);verify(False)
    else:shard(int(sys.argv[1]))
