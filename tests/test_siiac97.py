import unittest
from scripts.siiac97_check import check

class TestReadback(unittest.TestCase):
    def test_content_and_recovery(self):
        rows=[]
        for i in range(1,1001):
            row=(i,i%7,1,2026,i%11,None if not i%3 else 8)
            rows.extend([row]*(3 if not i%2 else 1))
        for phase in ('leitura','antes_commit','apos_commit'):
            marks=[(i,10 if i<4 or (i==4 and phase=='apos_commit') else 11) for i in range(10)]
            audit=[(4,phase)]
            check(rows[::-1],marks,audit,phase,10,11)
            for bad in [(rows[:-1],marks,audit),(rows+[rows[0]],marks,audit),
                        (rows[:-1]+[rows[0]],marks,audit),(rows,marks[:-1],audit),
                        (rows,marks,[]),(rows,marks,audit*2),(rows,[(0,11)]+marks[1:],audit)]:
                with self.assertRaises(ValueError):
                    check(*bad,phase,10,11)
