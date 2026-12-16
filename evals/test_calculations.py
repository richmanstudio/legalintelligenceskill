import sys
import unittest
from pathlib import Path
from decimal import Decimal
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from calc_segments import calculate

def row(**kwargs):
    return dict(obligation='A', start='2026-01-01', end='2026-01-10', principal='100000', daily_percent='0.1') | kwargs

class CalcTests(unittest.TestCase):
    def test_partial_payment(self):
        self.assertEqual(calculate([row(), row(start='2026-01-11', end='2026-01-20', principal='80000')])['total'], '1800.00')
    def test_overlap(self):
        with self.assertRaises(ValueError): calculate([row(), row(start='2026-01-10', end='2026-01-11')])
    def test_inverted(self):
        with self.assertRaises(ValueError): calculate([row(end='2025-12-31')])
    def test_single_day(self):
        self.assertEqual(calculate([row(end='2026-01-01')])['total'], '100.00')
    def test_negative(self):
        with self.assertRaises(ValueError): calculate([row(principal='-1')])
    def test_final_rounding(self):
        self.assertEqual(calculate([row(end='2026-01-01', principal='1', daily_percent='0.5')])['total'], '0.01')
    def test_distinct_obligations(self):
        self.assertEqual(calculate([row(), row(obligation='B')])['total'], '2000.00')
    def test_float_rejected(self):
        with self.assertRaises(ValueError): calculate([row(principal=100.1)])
    def test_nan_rejected(self):
        with self.assertRaises(ValueError): calculate([row(daily_percent='NaN')])
    def test_empty(self):
        with self.assertRaises(ValueError): calculate([])

if __name__ == '__main__': unittest.main()
