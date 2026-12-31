# SPDX-License-Identifier: Apache-2.0
import base64, gzip, json, tempfile, unittest
from archive import MIN, SLOT, OFFSET, choose, fresh, connect, enqueue, replay, report

T = 1000000*SLOT+OFFSET


def sample(slots, message='OK'):
    t = T + SLOT*max(slots)
    rows = [[i+1, '@heartbeat', T+i*SLOT, 1, message, 0] for i in slots]
    tables = dict(tf_pulse=[['main',t,t]], tf_history=rows,
                  tf_status=[['s',t,t,t+SLOT,0,'',1,'[]','']])
    return json.dumps(dict(state=dict(last=t, heartbeat='current',
                           feeds=[dict(id='s', attempt=t, ok=t, due=t+SLOT, reason='',
                                       total=1, usable=True, state='ok')]),
                           archive=base64.b64encode(gzip.compress(json.dumps(tables).encode(),mtime=0)).decode())).encode()


class ArchiveTests(unittest.TestCase):
    def test_restart_and_backfill(self):
        with tempfile.TemporaryDirectory() as td:
            db=connect(td+'/local.db')
            now=T+4*SLOT
            enqueue(db,sample([0,2,3]),now)
            db.close()
            db=connect(td+'/local.db')
            self.assertEqual(report(db,now)['pending'],1)
            replay(db)
            self.assertEqual(report(db,now)['missingRanges'],[[T+SLOT,T+2*SLOT]])
            enqueue(db,sample([0,1]),now)
            enqueue(db,sample([0,1]),now)
            replay(db)
            replay(db)
            self.assertEqual(report(db,now)['covered'],3)
            self.assertEqual(report(db,now)['last'],T+3*SLOT)
            self.assertEqual(db.execute('SELECT count(*) FROM observation').fetchone()[0],4)
            self.assertFalse(report(db,T+7*SLOT)['heartbeatOverdue'])
            self.assertTrue(report(db,T+7*SLOT+1)['heartbeatOverdue'])
            db.close()

    def test_atomic_conflict(self):
        db=connect(':memory:')
        enqueue(db,sample([2]),T+2*SLOT)
        replay(db)
        with self.assertRaises(ValueError):
            enqueue(db,sample([2],'bad'),T+2*SLOT)
        enqueue(db,sample([0,2,3],'bad'),T+3*SLOT)
        with self.assertRaises(ValueError):
            replay(db)
        self.assertEqual(db.execute('SELECT count(*) FROM observation').fetchone()[0],1)
        self.assertEqual(report(db,T+3*SLOT)['pending'],1)
        db.close()

    def test_integrity(self):
        db=connect(':memory:')
        with self.assertRaises(ValueError):
            enqueue(db,sample([0]),T-1)
        enqueue(db,sample([0]),T)
        db.execute("UPDATE spool SET sha='edited'")
        db.commit()
        with self.assertRaises(ValueError):
            replay(db)
        db.close()

    def test_policy(self):
        state=json.loads(sample([0]))['state']
        f=state['feeds'][0]
        self.assertTrue(fresh(state,f,T+17*MIN))
        self.assertFalse(fresh(state,f,T+17*MIN+1))
        self.assertFalse(fresh(dict(state,mirror='delayed'),f,T))
        self.assertIsNone(choose([('a','filing',state,dict(f,deferred=True)),
                                  ('b','price',state,f)],'filing',T))
        self.assertEqual(choose([('a','filing',state,dict(f,reason='HTTP 403')),
                                 ('b','filing',state,f)],'filing',T),'b')


if __name__ == '__main__':
    unittest.main()
