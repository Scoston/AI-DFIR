from study63.store import *
import tempfile,unittest
class TestStore(unittest.TestCase):
    def test_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            k=Ed25519PrivateKey.generate()
            roles={('A','a'):{'read','write','queue','worker','custodian'},('A','b'):{'worker'}}
            keys={('A','a'):k.public_key()}
            def open_db(name):return Store(tmp+'/'+name,roles,keys)
            a=open_db('one')
            for _ in range(2):a.enqueue('A','a','task')
            self.assertEqual(a.lease('A','a',1),('task',1))
            a.db.close()
            b=open_db('one')
            self.assertIsNone(b.lease('A','b',300))
            self.assertEqual(b.lease('A','b',301),('task',2))
            self.assertFalse(b.finish('A','a',302,'task',1))
            self.assertTrue(b.finish('A','b',302,'task',2))
            self.assertIsNone(b.lease('A','a',700))
            args=('A','a','case')
            prev=b.append(*args,{'claim':'example'},1,4,100,k)
            anchor=b.append(*args,{'dissent':'unresolved'},2,5,120,k)
            with self.assertRaises(ValueError):b.append(*args,{},2,5,120,k)
            with self.assertRaises(PermissionError):b.export('B','a','case',anchor)
            with self.assertRaises(PermissionError):b.export('A','b','case',anchor)
            with self.assertRaises(ValueError):b.export(*args,prev)
            with self.assertRaises(ValueError):b.expire(*args,anchor,110)
            with self.assertRaises(sqlite3.IntegrityError):b.db.execute("UPDATE evidence SET packet='bad'")
            b.hold(*args)
            with self.assertRaises(sqlite3.IntegrityError):b.expire(*args,anchor,200)
            copy=open_db('backup')
            b.db.backup(copy.db)
            b.db.close()
            packets=copy.export(*args,anchor)
            self.assertEqual(len(packets),2)
            packets[0]['record']['claim']='altered'
            with self.assertRaises(ValueError):verify(packets[0],keys)
            packets[1]['manifest']['at']=9
            with self.assertRaises(InvalidSignature):verify(packets[1],keys)
            copy.db.close()
            self.assertEqual(redact('a@x.org Bearer test password=x'),'[redacted] [redacted] [redacted]')
