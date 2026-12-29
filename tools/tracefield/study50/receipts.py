# SPDX-License-Identifier: Apache-2.0
"""Offline verification of controlled text claims using independently pinned acquisition keys."""
from pathlib import Path
import json,subprocess
from custody40 import verify
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
def require(value):
    if not value:raise ValueError('Receipt incomplete, disputed or inconsistent')
def screen(case,root,packets,trust):
    """trust maps origin to a public key pinned by the operator outside the case."""
    root=Path(root).resolve(strict=True)
    items=case['items'];require(2<=len(items)<=500)
    receipts={};seen=set()
    for origin,packet in packets.items():
        require(origin in trust)
        key=trust[origin]
        fingerprint=key.public_bytes(Encoding.Raw,PublicFormat.Raw)
        require(fingerprint not in seen);seen.add(fingerprint)
        verify(root,packet,key)
        for r in packet['records']:
            require(origin==r['origin'] and r['id'] not in receipts)
            receipts[r['id']]=r
    for x in items:
        require(x['acquisition'] in receipts)
        r=receipts[x['acquisition']]
        require(not r.get('parent') and r['kind']=='text' and r['bytes']<=2_000_000)
        require((r['sha256'],r['acquired'],r['origin'],r['locator'])==(x['digest'],x['collected'],x['origin'],x['locator']))
        p=(root/r['path']).resolve(strict=True);require(p.is_relative_to(root))
        raw=p.read_bytes()
        import hashlib
        require(hashlib.sha256(raw).hexdigest()==r['sha256'])
        # Avoid clipped quotes that omit a condition or contradiction.
        require(x['quote']==x['text']==raw.decode('utf-8').strip())
    program="""const A=require('./dist/assurance'),R=require('./dist/reliability40')
const d=JSON.parse(require('node:fs').readFileSync(0,'utf8'))
const review=A.review(d,Date.now(),R.interpret)
if(d.items.some(r=>R.check(r,d.inputs,Date.now()).length)||review.issues.length)process.exit(2)
console.log(JSON.stringify({families:review.families,release:false}))"""
    result=subprocess.run(['node','-e',program],input=json.dumps(case).encode(),cwd=Path(__file__).resolve().parents[1],capture_output=True,timeout=30)
    require(result.returncode==0)
    return json.loads(result.stdout)
