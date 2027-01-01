import json,subprocess,unittest,csv
from pathlib import Path
from study23 import score
class Pilot(unittest.TestCase):
    def test_archive(self):
        subprocess.run(['python','-B','study23/score.py','--verify'],check=True)
        result=score.compute()
        self.assertEqual([x['valid'] for x in result['firstTurn'].values()],[24,24,24,0])
        self.assertIsNone(result['firstTurn']['Llama 4 Maverick']['correct'])
        self.assertEqual(next(iter(result['followUp'].values()))['correct'],6)
    def test_exact_packet(self):
        raw=json.loads(subprocess.check_output(['node','model-bank.cjs']))
        lines=Path('study23/prompt.txt').read_text().splitlines()[1:]
        for line,entry in zip(lines,raw['base'][:12]+raw['revisions'][:12],strict=True):
            cid,reports=line.split(' ',1)
            self.assertEqual(cid,entry['c']['id'])
            self.assertEqual(score.classify(reports),entry['label'])
            self.assertEqual(score.classify(';'.join(reversed(reports.split(';')))),entry['label'])
            for r,s in zip(entry['c']['rows'],reports.split(';'),strict=True):
                self.assertEqual(s.split(','),[r['link'].split('/')[-1],r['origin'].replace('Desk ','D'),r['text'][0].upper()]+[str(int(r[k][11:13])) for k in ['collected','ingested','effective','until']])
    def test_tied_versions_and_expiry(self):
        self.assertEqual(score.classify('a,N,O,12,12,12,14;a,N,C,12,12,6,14'),'conflict')
        self.assertEqual(score.classify('a,N,O,12,12,6,12;b,S,O,12,12,6,14'),'insufficient')
