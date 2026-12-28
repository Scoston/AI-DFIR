import unittest
from benchmark import prepare, score

class Assessment(unittest.TestCase):
    def test_roundtrip(self):
        p,k=prepare()
        self.assertEqual(score(p,k)['correct'],0)
        p['answers']=k['answers'].copy()
        self.assertEqual(score(p,k)['correct'],40)
    def test_changed_evidence(self):
        p,k=prepare()
        p['tasks'][0]['prompt']='different'
        with self.assertRaises(ValueError):
            score(p,k)
