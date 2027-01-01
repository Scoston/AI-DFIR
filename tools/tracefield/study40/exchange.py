"""One bounded contribution per event in a fixed public cohort. Release only the randomized total."""
import argparse, json, secrets, math
from pathlib import Path

def summarize(rows, n, rand=secrets.randbelow):
    if type(n) is not int or n < 40 or len(rows)!=n:
        raise ValueError('Require the declared fixed size of at least 40 events')
    keys=set()
    total=0
    for r in rows:
        if not isinstance(r['eventId'],str) or not r['eventId'].strip() or r['eventId'] in keys:
            raise ValueError('Check event identifiers')
        keys.add(r['eventId'])
        if type(r['correct']) is not bool:raise ValueError('Binary score required')
        # Randomized response. Truth with probability 3/4, inverse with probability 1/4.
        total += r['correct'] ^ (rand(4)==0)
    return dict(schema='TF4-RR-1',n=n,randomized=total)

def combine(packets):
    if not packets:raise ValueError('No packets')
    for p in packets:
        if set(p)!={'schema','n','randomized'} or p['schema']!='TF4-RR-1' or type(p['n']) is not int or p['n']<40 or type(p['randomized']) is not int or not 0<=p['randomized']<=p['n']:
            raise ValueError('Invalid summary')
    n=sum(p['n'] for p in packets)
    estimate=2*sum(p['randomized'] for p in packets)/n-.5
    return dict(n=n,unclipped=estimate,estimate=min(1,max(0,estimate)),randomizationSE=math.sqrt(.75/n))

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('files',type=Path,nargs='+')
    cli.add_argument('--size',type=int)
    args=cli.parse_args()
    data=[json.loads(p.read_text()) for p in args.files]
    if args.size is not None and len(data)!=1:cli.error('Release one fixed cohort at a time')
    print(json.dumps(summarize(data[0],args.size) if args.size is not None else combine(data)))
