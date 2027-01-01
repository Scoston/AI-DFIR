# SPDX-License-Identifier: Apache-2.0
from .vault import *
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature,InvalidTag
from pathlib import Path
import unittest,tempfile
class Test(unittest.TestCase):
    def test_controls(self):
        with tempfile.TemporaryDirectory() as td:
            audit,peer=[Ed25519PrivateKey.generate() for _ in range(2)]
            keys={k:os.urandom(32) for k in ['old','new']}
            path=Path(td)/'private.db'
            v=Vault(path,keys,'old',audit,{'peer':peer.public_key()})
            d={'items':['sensitive-canary']*41}
            v.put('a','owner','restricted',d);v.put('b','owner','summary',d)
            self.assertNotIn(b'sensitive-canary',path.read_bytes())
            with self.assertRaises(PermissionError):v.request('a')
            v.rotate('new');del keys['old']
            self.assertEqual(v.read('a')[2],d)
            sig=peer.sign(v.request('b'))
            with self.assertRaises(PermissionError):v.export('b','owner',sig)
            with self.assertRaises(InvalidSignature):v.export('b','peer',peer.sign(b'other'))
            self.assertEqual(v.export('b','peer',sig),{'reports':41})
            with self.assertRaises(sqlite3.IntegrityError):v.export('b','peer',sig)
            proof=v.proof();root=sha(b''.join(proof[-1]))
            verify(proof,audit.public_key(),root)
            with self.assertRaises(ValueError):verify(proof[:-1],audit.public_key(),root)
            v.db.execute("update records set scope='summary' where id='a'")
            with self.assertRaises(InvalidTag):v.read('a')
            v.db.close()
