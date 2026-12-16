#!/usr/bin/env python3
"""Deterministic arithmetic; law/rates/calendars supplied and verified per case. No legal inference."""
import argparse,calendar,json
from datetime import date,timedelta
from decimal import Decimal,localcontext,ROUND_HALF_UP
from fractions import Fraction
from pathlib import Path
from calc_segments import parse_date,parse_number
D=Decimal

def num(x): return Fraction(parse_number(x))
def money(x):
    x=Fraction(x); sign='-' if x<0 else ''; x=abs(x); cents=(x*100+Fraction(1,2)).__floor__();return f'{sign}{cents//100}.{cents%100:02d}'
def exact(x): return str(x.numerator)+'/'+str(x.denominator)
def span(a,b):
    a,b=parse_date(a),parse_date(b)
    if a>b: raise ValueError('inverted interval')
    return a,b

def source(row):
    if not isinstance(row.get('source'),str) or not row['source'].strip():raise ValueError('source ID required')
    return row['source']

def intervals(rows,start,end):
    parsed=[]
    for r in rows:
        a,b=span(r['start'],r['end']);source(r);parsed.append((a,b,r))
    parsed.sort(key=lambda t:t[0]);cursor=start.toordinal();stop=end.toordinal()
    for a,b,r in parsed:
        if a.toordinal()!=cursor or b.toordinal()>stop:raise ValueError('rate coverage gap, overlap or outside requested interval')
        cursor=b.toordinal()+1
    if cursor!=stop+1:raise ValueError('incomplete rate coverage')
    return parsed

def accrual(p,mode):
    start,end=span(p['start'],p['end']);balance=num(p['principal']); changes={};rate_rows=intervals(p['rates'],start,end)
    for r in p.get('changes',[]):
        d=parse_date(r['effective']);source(r)
        if not start<=d<=end:raise ValueError('balance change outside accrual; specify effective day explicitly')
        if r['type'] not in ('payment','increase'):raise ValueError('invalid change type')
        changes[d]=changes.get(d,Fraction(0)) + num(r['amount'])*(1 if r['type']=='increase' else -1)
    lines=[];total=Fraction(0)
    for a,b,r in rate_rows:
        rate=num(r['percent']);cuts={a.toordinal(),b.toordinal()+1}|{d.toordinal() for d in changes if a<=d<=b}
        if mode=='annual':
            cuts|={date(y,1,1).toordinal() for y in range(a.year+1,b.year+1)}
        cuts=sorted(cuts)
        for lo,hi in zip(cuts,cuts[1:]):
            d=date.fromordinal(lo);balance+=changes.get(d,0)
            if balance<0:raise ValueError('payment exceeds balance')
            denom=366 if mode=='annual' and calendar.isleap(d.year) else 365 if mode=='annual' else 150 if mode=='wage' else 1
            if mode=='factor':
                denom=r['denominator']
                if type(denom)!=int or denom<=0:raise ValueError('positive denominator required')
            mult=num(r.get('multiplier','1'));days=hi-lo;value=balance*rate*mult*days/(100*denom);total+=value
            lines.append({'start':str(d),'end':str(date.fromordinal(hi-1)),'days':days,'principal':money(balance),'percent':r['percent'],'denominator':denom,'multiplier':str(mult),'exact':exact(value),'source':r['source']})
    cap=num(p['cap']) if 'cap' in p else None
    if cap is not None and not p.get('cap_source'):raise ValueError('cap source required')
    return {'segments':lines,'uncapped':money(total),'total':money(min(total,cap) if cap is not None else total),'exact':exact(min(total,cap) if cap is not None else total),'balance':money(balance)}

def fee(p):
    amount=num(p['claim']);source(p)
    if p.get('fixed') is not None:
        if p.get('bands'):raise ValueError('fixed and bands mutually exclusive')
        total=num(p['fixed'])
    else:
        bands=p['bands']; previous=Fraction(0); base=None;total=None; prior_rate=None
        for i,b in enumerate(bands):
            lower=num(b['lower']);upper=num(b['upper']) if b.get('upper') is not None else None;fixed=num(b['base']);rate=num(b['percent'])
            if lower!=previous or (upper is not None and upper<=lower) or (upper is None and i!=len(bands)-1):raise ValueError('invalid fee band sequence')
            if base is not None and fixed!=base:raise ValueError('discontinuous fee bands')
            if lower<=amount and (upper is None or amount<=upper) and total is None:total=fixed+(amount-lower)*rate/100
            if upper is not None:base=fixed+(upper-lower)*rate/100;previous=upper
        if total is None:raise ValueError('fee bands do not cover amount')
    if 'cap' in p:total=min(total,num(p['cap']))
    if 'minimum' in p:total=max(total,num(p['minimum']))
    if 'reduction_percent' in p:
        if not p.get('reduction_source'):raise ValueError('reduction source required')
        reduction=num(p['reduction_percent']);
        if reduction>100:raise ValueError('reduction exceeds 100%')
        total*=1-reduction/100
    return {'total':money(total),'exact':exact(total)}

def months(d,n):
    index=d.year*12+d.month-1+n;y,m=divmod(index,12);m+=1
    return date(y,m,min(d.day,calendar.monthrange(y,m)[1]))

def deadline(p):
    source(p);trigger=parse_date(p['trigger']);n=p['count'];unit=p['unit'];
    if type(n)!=int or not 1<=n<=10000:raise ValueError('invalid count')
    cal=p.get('calendar'); working={}
    if unit=='working_days' or p.get('roll_forward'):
        if not cal:raise ValueError('verified calendar required')
        source(cal);a,b=span(cal['start'],cal['end']); off={parse_date(d) for d in cal['nonworking']};on={parse_date(d) for d in cal.get('working_overrides',[])}
        if off&on or any(not a<=d<=b for d in off|on):raise ValueError('calendar contradiction')
        def isworking(d):
            if not a<=d<=b:raise ValueError('calendar coverage missing')
            return d in on or (d.weekday()<5 and d not in off)
    if unit=='working_days':
        d=trigger;remaining=n
        while remaining:
            d+=timedelta(days=1);remaining-=isworking(d)
    elif unit=='calendar_days':d=trigger+timedelta(days=n)
    elif unit=='months':d=months(trigger,n)
    elif unit=='years':d=months(trigger,12*n)
    else:raise ValueError('unknown unit')
    raw=d
    if p.get('roll_forward'):
        while not isworking(d):d+=timedelta(days=1)
    return {'unadjusted':str(raw),'candidate':str(d),'warning':'Trigger, inclusivity, special rules, suspension/restoration and filing method need legal review.'}

def limitation(p):
    # Only adjudged/verified legal effects are accepted, not inferred from event names.
    source(p);original=parse_date(p['trigger']);q=dict(p);last=original;effects=[]
    for e in p.get('restarts',[]):
        source(e);d=parse_date(e['date'])
        if d<last or not e.get('legal_reason'):raise ValueError('restart chronology/reason missing')
        last=d;effects.append({'effect':'restart','date':str(d),'source':e['source'],'reason':e['legal_reason']})
    q['trigger']=str(last);q['roll_forward']=False
    out=deadline(q);candidate=parse_date(out['candidate'])
    # Legal reviewer supplies resolved extension, e.g. after suspension or court proceedings.
    # We deliberately do not equate days elapsed with statutory extension.
    for e in p.get('extensions',[]):
        source(e);d=parse_date(e['new_expiry'])
        if d<candidate or not e.get('legal_reason'):raise ValueError('invalid extension/reason')
        effects.append({'effect':'extension','old_expiry':str(candidate),'new_expiry':str(d),'source':e['source'],'reason':e['legal_reason']});candidate=d
    if p.get('outer_limit'):
        if not p.get('outer_limit_source'):raise ValueError('outer limit source required')
        limit=parse_date(p['outer_limit']);candidate=min(candidate,limit);effects.append({'effect':'outer_limit','date':str(limit),'source':p['outer_limit_source']})
    raw=candidate
    if p.get('roll_forward'):
        # Reuse explicit calendar with a one-day calendar interval ending on candidate.
        t=dict(p,trigger=str(candidate-timedelta(days=1)),count=1,unit='calendar_days');candidate=parse_date(deadline(t)['candidate'])
    return {'unadjusted':str(raw),'candidate':str(candidate),'initial_trigger':str(original),'effective_trigger':str(last),'effects':effects,'warning':'Conditional only; verify legal effects of each event, outer limits, exceptions and any application by a party.'}

def ledger(p):
    bal=num(p.get('opening','0')); lines=[]; ids=set();last=None
    for r in p['entries']:
        source(r);d=parse_date(r['date']);id=r['id']
        if not isinstance(id,str) or not id.strip() or id in ids or (last and d<last):raise ValueError('duplicate/empty ID or unsorted ledger')
        ids.add(id);last=d;amount=num(r['amount']);typ=r['type']
        if typ not in ('charge','payment','credit'):raise ValueError('bad entry type')
        bal+=amount if typ=='charge' else -amount
        if bal<0 and not p.get('allow_credit'):raise ValueError('negative balance')
        lines.append({'id':id,'balance':money(bal)})
    return {'entries':lines,'total':money(bal)}

def items(p):
    ids=set();total=Fraction(0);lines=[]
    for r in p['items']:
        source(r);id=r['id']
        if not isinstance(id,str) or not id.strip() or id in ids:raise ValueError('duplicate/empty item ID')
        ids.add(id);value=num(r['quantity'])*num(r['unit_price']);credit=num(r.get('credit','0'))
        if credit>value:raise ValueError('credit exceeds item')
        value-=credit;total+=value;lines.append({'id':id,'total':money(value),'exact':exact(value)})
    return {'items':lines,'total':money(total),'exact':exact(total)}
def settlement(p):
    principal=num(p['principal']);total=Fraction(0);last=None;lines=[]
    for r in p['payments']:
        source(r);d=parse_date(r['date'])
        if last and d<=last:raise ValueError('dates must increase')
        last=d;total+=num(r['amount']);lines.append({'date':str(d),'remaining':money(principal-total)})
        if total>principal:raise ValueError('overpayment')
    return {'payments':lines,'total':money(total),'remaining':money(principal-total),'complete':principal==total}
def support(p):
    ids=set();total=Fraction(0);lines=[]
    for r in p['periods']:
        source(r);id=r['period'];
        if id in ids:raise ValueError('duplicate period')
        ids.add(id);paid=num(r.get('paid','0'))
        if r['mode']=='share':
            share=num(r['share_percent']);
            if share>100:raise ValueError('share >100')
            due=num(r['income'])*share/100
        elif r['mode']=='fixed':due=num(r['amount'])*num(r.get('index_factor','1'))
        else:raise ValueError('invalid support mode')
        if paid>due:raise ValueError('overpayment requires explicit allocation')
        total+=due-paid;lines.append({'period':id,'due':money(due),'arrears':money(due-paid)})
    return {'periods':lines,'total':money(total)}
def compare(p):
    source(p);full,claimed,awarded=[num(p[k]) for k in ('calculated','claimed','awarded')]
    return {'calculated':money(full),'claimed':money(claimed),'awarded':money(awarded),'unclaimed':money(full-claimed),'difference':money(claimed-awarded),'warning':'Comparison only; art.333 reduction is judicial assessment, not arithmetic entitlement.'}
MODES={'penalty':lambda p:accrual(p,'daily'),'interest395':lambda p:accrual(p,'annual'),'wage236':lambda p:accrual(p,'wage'),'ddu':lambda p:accrual(p,'factor'),'fee':fee,'deadline':deadline,'limitation':limitation,'ledger':ledger,'alimony':support,'losses':items,'defects':items,'settlement':settlement,'reduction333':compare}
def calculate(req):
    mode=req['mode'];p=req['parameters'];
    if not req.get('legal_basis_refs') or not req.get('assumptions'):raise ValueError('legal source references and assumptions required')
    if mode not in MODES:raise ValueError('unknown calculator')
    out=MODES[mode](p)
    return {'mode':mode,'status':'ARITHMETIC_ONLY','legal_basis_refs':req['legal_basis_refs'],'assumptions':req['assumptions'],'result':out,'warning':'Not an independent legal conclusion; confirm source, applicability, inputs, rounding and exceptions.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('input');a=p.parse_args();print(json.dumps(calculate(json.loads(Path(a.input).read_text(encoding='utf-8'))),ensure_ascii=False,indent=2))
