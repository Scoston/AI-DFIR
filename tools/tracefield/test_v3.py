import unittest,tempfile
from pathlib import Path
import benchmark30 as b
class Benchmark(unittest.TestCase):
    def test_pairs(self):
        r=dict(participant='A',case=1,initial='closed',final='open',truth='closed',arm='AI',advice='open')
        self.assertEqual(b.switches([r])['AI']['switchedToWrong'],1)
        self.assertRaises(ValueError,b.switches,[r,r])
    def test_plan(self):
        packets,jobs=b.plan()
        config={f:dict(model=f+'-fixture',port=11000+i) for i,f in enumerate(b.FAMILIES)}
        def fake(port,body):
            self.assertEqual(len(body['messages']),1)
            return dict(model=body['model'],choices=[dict(message=dict(content='open'))])
        with tempfile.TemporaryDirectory() as tmp:
            stats=b.collect(config,packets,jobs,Path(tmp)/'mock',fake)
            self.assertEqual(len(stats),8)
            self.assertTrue(all(x['valid']==2400 for x in stats))
            file=Path(tmp)/'mock'
            result=b.paired_report(file,packets,jobs)
            self.assertTrue(all(r['caseBootstrap95']==[0,0] and r['perArm']==2400 for r in result.values()))
            first=file.read_text().splitlines()[0]
            with file.open('a') as out:out.write(first+'\n')
            self.assertRaises(ValueError,b.paired_report,file,packets,jobs)
            file.write_text(first+'\n')
            self.assertRaises(ValueError,b.paired_report,file,packets,jobs)
            row=b.json.loads(first)
            row['request']='changed'
            file.write_text(b.json.dumps(row)+'\n')
            self.assertRaisesRegex(ValueError,'Request mismatch',b.paired_report,file,packets,jobs)
