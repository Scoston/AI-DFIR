"""Score de-identified, aligned transcript samples using raw word edits."""
import json
import re
import sys


def score(reference, hypothesis):
    a, b = [re.findall(r'\w+', x.casefold()) for x in (reference, hypothesis)]
    if not a:
        raise ValueError('Empty reference')
    row = list(range(len(b)+1))
    for i, x in enumerate(a, 1):
        nxt = [i]
        for j, y in enumerate(b, 1):
            nxt.append(min(nxt[-1]+1, row[j]+1, row[j-1]+int(x != y)))
        row = nxt
    return row[-1], len(a)


if __name__ == '__main__':
    cases = json.load(open(sys.argv[1], encoding='utf8'))
    results = {}
    for case in cases:
        key = case['language']
        edits, words = score(case['reference'], case['hypothesis'])
        rec = results.setdefault(key, {'samples': 0, 'edits': 0, 'words': 0})
        rec['samples'] += 1
        rec['edits'] += edits
        rec['words'] += words
        rec['wer'] = rec['edits']/rec['words']
    print(json.dumps(results, indent=2))
