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
            self.assertEqual(row['runVersion'],4)
            row['answer']='closed'
            file.write_text(b.json.dumps(row)+'\n')
            self.assertRaisesRegex(ValueError,'Changed label',b.paired_report,file,packets,jobs)
            row['request']='changed'
            file.write_text(b.json.dumps(row)+'\n')
            self.assertRaisesRegex(ValueError,'Request mismatch',b.paired_report,file,packets,jobs)

    def test_record_integrity(self):
        packets,jobs=b.plan()
        f,r,a,i=next(j for j in jobs if j[1]==1)
        p=packets[i]
        row=dict(family=f,repeat=r,arm=a,id=p['id'],model='fixture-1',
                 request=b.digest(b.request_body(p,a,'fixture-1')),answer='open',response='a'*64)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'sample'
            for patch,reason in [({'repeat':True},'field type'),({'repeat':1.0},'field type'),
                                 ({'response':'broken'},'response digest'),({'error':'Timeout'},'error row'),
                                 ({'model':'latest'},'pinned model')]:
                with self.subTest(patch=patch):
                    path.write_text(b.json.dumps(row|patch))
                    self.assertRaisesRegex(ValueError,reason,b.paired_report,path,packets,jobs)
            path.write_text('{"answer":"closed",'+b.json.dumps(row)[1:])
            self.assertRaisesRegex(ValueError,'Duplicate JSON',b.paired_report,path,packets,jobs)

    def test_direction_and_missing_calls(self):
        packets,jobs=b.plan()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'control'
            with path.open('w') as out:
                for f,r,a,i in jobs:
                    p=packets[i]
                    model=f+'-fixture'
                    item=dict(family=f,repeat=r,arm=a,id=p['id'],model=model,
                              request=b.digest(b.request_body(p,a,model)))
                    if a=='prepared':
                        item.update(answer=b.reference({'rows':p['reports']}),response='a'*64)
                    else:
                        item.update(answer=None,error='TimeoutError')
                    print(b.json.dumps(item),file=out)
            for score in b.paired_report(path,packets,jobs).values():
                self.assertEqual(score['accuracyDelta'],1)
                self.assertEqual(score['caseBootstrap95'],[1,1])
                self.assertEqual(score['improved'],2400)
                self.assertEqual(score['arms']['raw']['valid'],0)
