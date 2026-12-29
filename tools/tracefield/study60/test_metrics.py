import unittest
from .metrics import history,scenario,forecasts
class Test(unittest.TestCase):
    def test_scores(self):
        a=dict(source='A',event=1,resolved=2,correct=True)
        self.assertEqual(history([a],2),{})
        self.assertEqual(history([a],3)['A']['posteriorMean'],2/3)
        with self.assertRaises(ValueError):history([a,a],4)
        r=dict(family='A',independent=True,likelihoodRatio=3)
        self.assertEqual(scenario([r,r],.5,2,4),scenario([r],.5,2,4))
        self.assertAlmostEqual(scenario([r],.5,2,4)['hypotheticalProbability'],.75)
        self.assertIn('hold',scenario([r,dict(r,likelihoodRatio=2)],.5,2,4))
        f=[dict(event=1,probability=.75,issued=1,deadline=3)]
        self.assertEqual(forecasts(f,[])['pending'],1)
        self.assertEqual(forecasts(f,[dict(event=1,resolved=4,value=1)])['brier'],.0625)
        with self.assertRaises(ValueError):forecasts(f,[dict(event=1,resolved=1,value=0)])
