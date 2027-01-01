import unittest
from study40.exchange import summarize,combine

class Exchange(unittest.TestCase):
    def test_release(self):
        rows=[dict(eventId=str(i),correct=i%2==0) for i in range(40)]
        packet=summarize(rows,40,lambda n:1)
        self.assertEqual(packet,dict(schema='TF4-RR-1',n=40,randomized=20))
        self.assertAlmostEqual(combine([packet])['estimate'],.5)
        self.assertRaises(ValueError,summarize,rows[:39],39)
        self.assertRaises(ValueError,summarize,[rows[0]]*40,40)
        self.assertRaises(ValueError,combine,[packet|{'name':'private'}])
