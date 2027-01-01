# SPDX-License-Identifier: Apache-2.0
from .receipts import screen
from custody40 import seal
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from datetime import datetime,timezone,timedelta
import tempfile,unittest
class Test(unittest.TestCase):
    def test_separation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);packets={};trust={};items=[]
            now=(datetime.now(timezone.utc)-timedelta(minutes=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
            case=dict(inputs=dict(owner='owner',reviewer='reviewer',domain='harbor',target='Pier 7',expected='closed',window='noon',alternative='partial closure',challenge='other berth',response='check entity',trigger='update',assumptions='same interval'),items=items,entities=[dict(id='p',name='Pier 7')],targetId='p')
            for i,text in enumerate(['Pier 7 is closed','Pier 7 closed']):
                key=Ed25519PrivateKey.generate();origin='origin'+str(i);name=origin+'.txt'
                (root/name).write_text(text)
                packet=seal(root,[dict(id=name,path=name,origin=origin,operator=origin,locator=name,kind='text',acquired=now)],key)
                packets[origin]=packet;trust[origin]=key.public_key()
                items.append(dict(entity='Pier 7',origin=origin,locator=name,acquisition=name,reviewedBy='reviewer',period='noon',independence='Direct observation',independenceStatus='verified',text=text,quote=text,value='closed',digest=packet['records'][0]['sha256'],collected=now,ingested=now))
            self.assertEqual(screen(case,root,packets,trust),dict(families=2,release=False))
            with self.assertRaises(ValueError):screen(case,root,packets,{})
            with self.assertRaises(ValueError):screen(case,root,packets,{**trust,origin:trust['origin0']})
            with self.assertRaises(InvalidSignature):screen(case,root,packets,{**trust,origin:Ed25519PrivateKey.generate().public_key()})
            items[1]['quote']='closed'
            with self.assertRaises(ValueError):screen(case,root,packets,trust)
            items[1]['quote']=text
            (root/name).write_text(text+' yesterday')
            with self.assertRaises(ValueError):screen(case,root,packets,trust)
