import tempfile, unittest,json
from pathlib import Path
from llm22 import collect
from compare22 import load,score,prompts
class LocalCollector(unittest.TestCase):
    def test_collector(self):
        d=load();p=prompts(d)
        models=[{'model':'stub-a','version':'test'},{'model':'stub-b','version':'test'}]
        def fake(port,body):
            self.assertEqual(len(body['messages']),2)
            self.assertEqual(body['temperature'],0)
            self.assertNotIn('label',body['messages'][1]['content'])
            return {'model':body['model'],'choices':[{'finish_reason':'stop','message':{'content':'conflict'}}]}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'run'
            with self.assertRaises(ValueError):collect(p,models[:1],root,1234,fake)
            r=collect(p,models,root,1234,fake)
            self.assertEqual([x['valid'] for x in r],[480,480])
            self.assertEqual(len(score(d,sorted(root.glob('model-*.json')))),2)
            self.assertEqual(len((root/'raw.jsonl').read_text().splitlines()),960)
            with self.assertRaises(FileExistsError):collect(p,models,root,1234,fake)
            r=collect(p[:2],models,Path(tmp)/'failed',1234,lambda *_:{'model':'wrong'})
            self.assertEqual([x['valid'] for x in r],[0,0])
