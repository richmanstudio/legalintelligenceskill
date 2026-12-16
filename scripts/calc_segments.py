#!/usr/bin/env python3
"""Pure arithmetic for explicit inclusive date segments; not a legal calculator."""
import argparse
import json
import re
from datetime import date
from decimal import Decimal, ROUND_HALF_UP, localcontext
from pathlib import Path

CENT = Decimal('0.01')
FIELDS = {'obligation', 'start', 'end', 'principal', 'daily_percent'}
DATE_PATTERN = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
# Explicit fixed-point inputs; bound digits to keep arithmetic exact at precision 80.
NUMBER_PATTERN = re.compile(r'[0-9]{1,18}(?:\.[0-9]{1,12})?')

def parse_date(value):
    if not isinstance(value, str) or not DATE_PATTERN.fullmatch(value):
        raise ValueError('Date must be YYYY-MM-DD')
    return date.fromisoformat(value)

def parse_number(value):
    if not isinstance(value, str) or not NUMBER_PATTERN.fullmatch(value):
        raise ValueError('Expected unsigned decimal string: max 18 integer and 12 fractional digits')
    return Decimal(value)

def calculate(rows):
    if not isinstance(rows, list) or not rows or len(rows) > 10000:
        raise ValueError('Expected 1–10000 segments')
    out = []
    ranges = {}
    with localcontext() as ctx:
        ctx.prec = 80
        total = Decimal(0)
        for r in rows:
            if not isinstance(r, dict) or set(r) != FIELDS:
                raise ValueError('Segment must contain exactly the required fields')
            raw_id = r['obligation']
            if not isinstance(raw_id, str) or not raw_id.strip() or len(raw_id) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in raw_id):
                raise ValueError('Expected non-empty string obligation identifier (max 128 characters, no controls)')
            obligation = raw_id.strip()
            start, end = parse_date(r['start']), parse_date(r['end'])
            if end < start:
                raise ValueError(f'Inverted interval: {obligation}')
            for a, b in ranges.get(obligation, []):
                if start <= b and a <= end:
                    raise ValueError(f'Overlapping intervals: {obligation}')
            ranges.setdefault(obligation, []).append((start, end))
            principal, rate = parse_number(r['principal']), parse_number(r['daily_percent'])
            days = (end - start).days + 1
            charge = principal * rate / 100 * days
            total += charge
            out.append({'obligation': obligation, 'start': start.isoformat(), 'end': end.isoformat(), 'days': days, 'principal': str(principal), 'daily_percent': str(rate), 'unrounded_charge': str(charge)})
        return {'segments': out, 'total': str(total.quantize(CENT, rounding=ROUND_HALF_UP)), 'rounding': 'final total only, HALF_UP, 0.01', 'warning': 'Arithmetic only; verify legal dates, rates, basis, caps, payment allocation and rounding before use.'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    print(json.dumps(calculate(json.loads(args.input.read_text(encoding='utf-8'))), ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
