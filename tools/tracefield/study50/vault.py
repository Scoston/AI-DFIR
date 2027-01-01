# SPDX-License-Identifier: Apache-2.0
"""Local encrypted evidence store. Inject keys from a trusted process outside the public site."""
import hashlib,sqlite3,os,json,time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def encode(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def sha(x):return hashlib.sha256(x).hexdigest()
class Vault:
    def __init__(self,path,keys,version,auditor,peers):
        self.keys,self.version,self.auditor,self.peers=keys,version,auditor,peers
        if str(path)!=':memory:':
            fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_EXCL,0o600) if not os.path.exists(path) else None
            if fd is not None:os.close(fd)
            if os.stat(path).st_mode&0o077:raise PermissionError('Owner-only file required')
        self.db=sqlite3.connect(path)
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,owner TEXT,scope TEXT,kid TEXT,nonce BLOB,cipher BLOB);
        CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,entry BLOB,sig BLOB);
        CREATE TABLE IF NOT EXISTS releases(id TEXT PRIMARY KEY,peer TEXT,sig BLOB);
        ''')
    def append(self,op,key,detail):
        prev=self.db.execute('SELECT entry,sig FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        raw=encode([time.time_ns(),op,sha(key.encode()),detail,sha(b''.join(prev)) if prev else None])
        self.db.execute('INSERT INTO audit(entry,sig) VALUES (?,?)',(raw,self.auditor.sign(raw)))
    def seal(self,key,owner,scope,data,version):
        nonce=os.urandom(12)
        return nonce,AESGCM(self.keys[version]).encrypt(nonce,encode(data),encode([key,owner,scope,version]))
    def put(self,key,owner,scope,data):
        if not owner or not key or scope not in ['restricted','summary']:raise ValueError
        nonce,cipher=self.seal(key,owner,scope,data,self.version)
        with self.db:
            self.db.execute('INSERT INTO records VALUES(?,?,?,?,?,?)',(key,owner,scope,self.version,nonce,cipher))
            self.append('seal',key,sha(cipher))
    def read(self,key):
        owner,scope,kid,n,c=self.db.execute('SELECT owner,scope,kid,nonce,cipher FROM records WHERE id=?',(key,)).fetchone()
        return owner,scope,json.loads(AESGCM(self.keys[kid]).decrypt(n,c,encode([key,owner,scope,kid])))
    def rotate(self,new):
        if new==self.version or new not in self.keys:raise ValueError
        with self.db:
            for key, in self.db.execute('SELECT id FROM records').fetchall():
                owner,scope,data=self.read(key)
                n,c=self.seal(key,owner,scope,data,new)
                self.db.execute('UPDATE records SET kid=?,nonce=?,cipher=? WHERE id=?',(new,n,c,key))
                self.append('rotate',key,sha(c))
        self.version=new
    def request(self,key):
        owner,scope,data=self.read(key)
        if scope!='summary' or len(data['items'])<40:raise PermissionError('Summary withheld')
        return encode(['TF5-summary',key,owner,sha(encode(data)),len(data['items'])])
    def export(self,key,peer,signature):
        payload=self.request(key)
        if peer==json.loads(payload)[2] or peer not in self.peers:raise PermissionError
        self.peers[peer].verify(signature,payload)
        with self.db:
            self.db.execute('INSERT INTO releases VALUES(?,?,?)',(key,peer,signature))
            self.append('summary',key,sha(signature))
        return {'reports':json.loads(payload)[-1]}
    def proof(self):
        return [(bytes(e),bytes(s)) for e,s in self.db.execute('SELECT entry,sig FROM audit ORDER BY seq')]
def verify(proof,pub,anchor):
    last=None
    for entry,sig in proof:
        pub.verify(sig,entry)
        if json.loads(entry)[-1]!=last:raise ValueError('Broken sequence')
        last=sha(entry+sig)
    if not last or last!=anchor:raise ValueError('External anchor mismatch')
    return last
