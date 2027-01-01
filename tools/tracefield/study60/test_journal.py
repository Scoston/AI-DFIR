from .journal import Journal
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest,sqlite3
class Test(unittest.TestCase):
    def test_restore(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)
            acl={('a','u'):'analyst',('b','r'):'reviewer',('a','s'):'reviewer',('a','v'):'audit'}
            j=Journal(path/'db',acl)
            first=j.append('u','a','','case',{'question':'sample'})
            with self.assertRaises(PermissionError):j.history('r','a')
            with self.assertRaises(PermissionError):j.append('v','a',first,'case',{})
            with self.assertRaises(ValueError):j.append('u','a','','revision',{})
            second=j.append('s','a',first,'dissent',{'reason':'ambiguous'})
            with self.assertRaises(sqlite3.IntegrityError):j.db.execute('DELETE FROM log')
            j.db.rollback()
            j.backup(path/'copy')
            r=Journal(path/'copy',acl)
            self.assertEqual(r.history('v','a',second),j.history('v','a',second))
            self.assertEqual(r.summary('v','a',second),dict(events=2,holds=0,dissent=1))
            with self.assertRaises(ValueError):r.history('v','a',first)
            r.db.close();j.db.close()
