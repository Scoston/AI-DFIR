import unittest,tempfile
from pathlib import Path
from PIL import Image
from custody40 import seal,verify,Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

class Custody(unittest.TestCase):
    def test_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);key=Ed25519PrivateKey.generate()
            rows=[]
            for i,ext in enumerate(['jpg','png']):
                path='image.'+ext
                Image.new('RGB',(32-i,32-i),'blue').save(root/path)
                rows.append(dict(id=str(i),path=path,origin='exercise',locator='frame 0',operator='test',kind='image',acquired='2026-01-01T12:00:00Z'))
            rows[1].update(parent='0',transformation='simulated crop')
            packet=seal(root,rows,key,True)
            print('Credential state',packet['records'][0]['credentialState'][:90])
            self.assertEqual(verify(root,packet,key.public_key()),2)
            self.assertRaises(InvalidSignature,verify,root,packet,Ed25519PrivateKey.generate().public_key())
            self.assertRaises(ValueError,seal,root,rows[::-1],key)
            (root/'image.png').write_bytes(b'changed')
            self.assertRaises(ValueError,verify,root,packet,key.public_key())
