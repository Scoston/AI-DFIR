import unittest, tempfile, json
from pathlib import Path
import compare22 as m

class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d=m.load()
    def test_prompts(self):
        p=m.prompts(self.d)
        self.assertEqual(len(p),480)
        self.assertEqual(len({x['id'] for x in p}),480)
        for x in p:
            self.assertEqual(set(x),{'id','instruction','reports'})
            for r in x['reports']:
                self.assertEqual(set(r),{'text','ingested','collected','effective','until','origin','link'})
    def test_scoring(self):
        with tempfile.TemporaryDirectory() as folder:
            a,b=[Path(folder)/x for x in ('a','b')]
            x=dict(model='fixture',version='1',settings='oracle',packetDigest=m.digest(m.prompts(self.d)),
                   responses=[dict(id=r['c']['id'],answer=r['label']) for g in m.BANKS for r in self.d[g]])
            a.write_text(json.dumps(x))
            with self.assertRaises(ValueError):m.score(self.d,[a,a])
            x['version']='2'
            x['responses'].reverse()
            b.write_text(json.dumps(x))
            for out in m.score(self.d,[a,b]).values():
                for g in m.BANKS:self.assertEqual(out[g]['correct'],240)
            for bad in [dict(x,packetDigest='x'),dict(x,responses=x['responses'][1:]),dict(x,responses=x['responses'][:-1]+x['responses'][:1])]:
                b.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):m.score(self.d,[a,b])
            x['responses'][0]['answer']='invalid'
            b.write_text(json.dumps(x))
            with self.assertRaises(ValueError):m.score(self.d,[a,b])
    def test_matrices(self):
        o=json.loads(Path('MODELS22.json').read_text())
        for bank in o['banks'].values():
            for row in bank.values():
                self.assertEqual(sum(map(sum,row['matrix'])),240)
                if 'afterReplay' in row:
                    a=row['afterReplay']
                    self.assertEqual(a['correct'],row['correct']+a['corrected']-a['broken'])
