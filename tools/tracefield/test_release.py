import unittest, tempfile, hashlib, json
from pathlib import Path
from cryptography.exceptions import InvalidTag
from recovery import run
from panel import compare
class Test(unittest.TestCase):
    def test_drill(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            src=base/'db'
            src.mkdir()
            (src/'sample').write_bytes(b'case')
            key=bytes(range(32))
            f=base/'backup'
            run('backup',src,f,key)
            run('restore',f,base/'new',key)
            self.assertEqual((base/'new/sample').read_bytes(),b'case')
            with self.assertRaises(ValueError):run('restore',f,src,key)
            f.write_bytes(f.read_bytes()[:-1])
            with self.assertRaises(InvalidTag):run('restore',f,base/'bad',key)
            self.assertFalse((base/'bad').exists())
    def test_raters(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            names=['a','b','c','d']
            truth=['original','original','altered','altered']
            key=base/'key'
            key.write_text(json.dumps({n:dict(sha256=hashlib.sha256(n.encode()).hexdigest(),truth=v) for n,v in zip(names,truth)}))
            for i,data in enumerate([truth,['original','altered','altered','abstain']]):
                folder=base/str(i)
                folder.mkdir()
                for n in names:(folder/n).write_text(n)
                (folder/'ratings.json').write_text(json.dumps(dict(zip(names,data))))
            r=compare(key,base/'0/ratings.json',base/'1/ratings.json')
            self.assertEqual(r['kappa'],.4)
            self.assertEqual(r['excluded'],1)
    def test_quality(self):
        from quality import evaluate
        rows=[dict(task='face',stratum='indoor',truth=False,distance=.7)]*19
        self.assertEqual(evaluate(rows,.5),[])
        result=evaluate(rows+[dict(rows[0],distance=.4),dict(rows[0],distance=None)],.5)[0]
        self.assertEqual(result['falsePositiveRate'],.05)
        self.assertEqual(result['abstained'],1)
        self.assertIsNone(result['falseNegativeRate'])
        for task in ['media','translation']:
            self.assertEqual(evaluate([dict(task=task,stratum='test',truth=True,predicted=False)]*20,.5)[0]['falseNegativeRate'],1)
