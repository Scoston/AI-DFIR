"""Prepare blind, randomized synthetic assessments. Keep the key separate."""
import hashlib
import json
import secrets
import argparse
from pathlib import Path

def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def prepare():
    rows=[]
    for i in range(10):
        n=secrets.randbelow(4)+2
        delay=secrets.randbelow(40)+5
        offset=secrets.randbelow(50)+1
        rows.extend([
            (f'{n} reports all cite one underlying source. Count underlying sources.', '1'),
            (f'Audio begins at 08:00:{offset:02d} UTC. Give time {delay} seconds later as HH:MM:SS.',
             f'08:{(offset+delay)//60:02d}:{(offset+delay)%60:02d}'),
            (f'Two reports have different labels and no documented upstream provenance. Is independence established? yes/no','no'),
            (f'{n} independently captured records have distinct verified origins. Count origins.',str(n))])
    secrets.SystemRandom().shuffle(rows)
    tasks=[dict(id=secrets.token_hex(8),prompt=q) for q,a in rows]
    packet=dict(tasks=tasks,answers={t['id']:'' for t in tasks})
    key=dict(digest=fingerprint(tasks),answers={t['id']:r[1] for t,r in zip(tasks,rows)})
    return packet,key

def score(packet,key):
    if fingerprint(packet['tasks'])!=key['digest'] or packet['answers'].keys()!=key['answers'].keys():
        raise ValueError('Exercise or identifiers changed.')
    correct=sum(str(packet['answers'][k]).lower().strip()==v for k,v in key['answers'].items())
    return dict(correct=correct,total=len(key['answers']),response_sha256=fingerprint(packet))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['prepare','score'])
    p.add_argument('exercise', type=Path)
    p.add_argument('key', type=Path)
    a=p.parse_args()
    if a.action=='prepare':
        for file,data in zip((a.exercise,a.key),prepare()):
            with file.open('x') as f:
                json.dump(data,f,indent=2)
    else:
        print(json.dumps(score(json.loads(a.exercise.read_text()),json.loads(a.key.read_text()))))
