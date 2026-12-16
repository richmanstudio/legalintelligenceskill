import sys, unittest, random
from fractions import Fraction
from pathlib import Path
from datetime import date, timedelta
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from calc_segments import calculate
from test_calculations import row

class ValidationTests(unittest.TestCase):
    def test_bad_ids(self):
        for v in [None, 42, False, [], {}, '', '  ', 'a\n', 'x'*129]:
            with self.subTest(v=v), self.assertRaises(ValueError): calculate([row(obligation=v)])
    def test_bad_dates(self):
        for v in [None,20260101,'20260101','2026-W01-1','2026-02-30','2026-1-1']:
            with self.subTest(v=v), self.assertRaises(ValueError): calculate([row(start=v)])
    def test_bad_decimals(self):
        for v in ['1e100','1e-100',' 1','+1','1_000','1.1234567890123','1'*19,'Infinity','-0','١٢']:
            with self.subTest(v=v), self.assertRaises(ValueError): calculate([row(principal=v)])
    def test_missing_field(self):
        r=row();del r['end']
        with self.assertRaises(ValueError): calculate([r])
    def test_extra_field(self):
        with self.assertRaises(ValueError): calculate([row(extra='unexpected')])
    def test_non_object(self):
        with self.assertRaises(ValueError): calculate([None])
    def test_id_whitespace_collision(self):
        with self.assertRaises(ValueError): calculate([row(),row(obligation=' A ')])
    def test_high_precision(self):
        r=row(principal='999999999999999999.999999999999',daily_percent='999999999999999999.999999999999')
        expected=Fraction(r['principal'])*Fraction(r['daily_percent'])*10/100
        cents=(expected*100+Fraction(1,2)).__floor__()
        self.assertEqual(calculate([r])['total'],f'{cents//100}.{cents%100:02d}')
    def test_seeded_500(self):
        rng=random.Random(20261216)
        for i in range(500):
            start=date(2026,1,1);rows=[];expected=Fraction(0)
            for k in range(rng.randint(1,7)):
                days=rng.randint(1,90);end=start+timedelta(days=days-1)
                p=f'{rng.randint(0,10000000)}.{rng.randint(0,99):02d}'
                rate=f'0.{rng.randint(0,999999):06d}'
                rows.append(row(start=str(start),end=str(end),principal=p,daily_percent=rate))
                expected+=Fraction(p)*Fraction(rate)*days/100;start=end+timedelta(days=1)
            cents=(expected*100+Fraction(1,2)).__floor__()
            with self.subTest(i=i): self.assertEqual(calculate(rows)['total'],f'{cents//100}.{cents%100:02d}')
