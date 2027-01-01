"""Blind media coding with independent ground truth and per-class error counts."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import secrets
import shutil


def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def prepare(manifest,dest,key):
    with manifest.open(encoding='utf8') as f:
        rows=list(csv.DictReader(f))
    if {r['truth'] for r in rows}!={'original','altered'} or dest.exists() or key.exists():
        raise ValueError('Supply both classes and unused output paths')
    if key.resolve().is_relative_to(dest.resolve()):
        raise ValueError('Keep the answer key outside the reviewer directory')
    secrets.SystemRandom().shuffle(rows)
    ids={}
    seen=set()
    for r in rows:
        path=manifest.parent/r['file']
        if path.suffix.lower() not in ('.mp4','.wav','.webm','.jpg','.png','.flac','.mp3'):
            raise ValueError('Unsupported media extension')
        sha=digest(path)
        if sha in seen:
            raise ValueError('Duplicate asset')
        seen.add(sha)
        ids[secrets.token_hex(10)+path.suffix.lower()]=(path,sha,r['truth'])
    dest.mkdir()
    answers={}
    for name,(path,sha,truth) in ids.items():
        shutil.copyfile(path,dest/name)
        if digest(dest/name)!=sha:
            raise ValueError('Source changed during copying')
        answers[name]=dict(sha256=sha,truth=truth)
    key.write_text(json.dumps(answers))
    (dest/'ratings.json').write_text(json.dumps({n:'' for n in answers},indent=2))


def score(key,ratings):
    labels=json.loads(key.read_text())
    responses=json.loads(ratings.read_text())
    if labels.keys()!=responses.keys():
        raise ValueError('Expected every asset exactly once')
    counts={k:0 for k in ('correct','false_alarm','miss','abstained')}
    for n,d in labels.items():
        r=responses[n]
        if r not in ('original','altered','abstain') or d['sha256']!=digest(ratings.parent/n):
            raise ValueError('Invalid response or altered test media')
        k='abstained' if r=='abstain' else 'correct' if d['truth']==r else 'false_alarm' if r=='altered' else 'miss'
        counts[k]+=1
    return dict(counts=counts,total=len(labels),responseSha256=digest(ratings))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['prepare','score'])
    p.add_argument('input',type=Path)
    p.add_argument('key',type=Path)
    p.add_argument('--dest',type=Path)
    args=p.parse_args()
    if args.action=='prepare':
        if not args.dest:
            p.error('Use --dest for an unused reviewer directory')
        prepare(args.input,args.dest,args.key)
    else:
        print(json.dumps(score(args.key,args.input)))
