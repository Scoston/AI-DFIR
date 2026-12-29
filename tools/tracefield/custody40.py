"""Offline case media manifest with an external Ed25519 trust anchor. Never publish private manifests."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,hashlib,json,base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

def encode(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()

def manifest(root,rows,c2pa=False):
    root=Path(root).resolve(strict=True)
    entries={}
    for r in rows:
        if not all(isinstance(r.get(k),str) and r[k].strip() for k in ('id','path','origin','locator','acquired','operator','kind')):
            raise ValueError('Incomplete acquisition record')
        if r['id'] in entries or not r['acquired'].endswith('Z') or datetime.fromisoformat(r['acquired'])>datetime.now(timezone.utc):
            raise ValueError('Duplicate or future acquisition')
        p=(root/r['path']).resolve(strict=True)
        if not p.is_relative_to(root) or not p.is_file():raise ValueError('Outside case')
        parent=r.get('parent')
        if parent is not None and (parent not in entries or not r.get('transformation') or datetime.fromisoformat(entries[parent]['acquired'])>datetime.fromisoformat(r['acquired'])):
            raise ValueError('Missing or later parent or missing transformation')
        with p.open('rb') as stream:checksum=hashlib.file_digest(stream,'sha256').hexdigest()
        row={**r,'sha256':checksum,'bytes':p.stat().st_size}
        if c2pa:
            from authenticity import inspect_asset
            status=inspect_asset(p)
            if status['asset_sha256']!=checksum:raise ValueError('Changed asset')
            row['credentialState']=status['c2pa']
        entries[r['id']]=row
    if not entries:raise ValueError('Empty manifest')
    return list(entries.values())

def seal(root,rows,key,check_credentials=False):
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('Expected Ed25519 private key')
    data=manifest(root,rows,check_credentials)
    return {'records':data,'signature':base64.b64encode(key.sign(encode(data))).decode()}

def verify(root,packet,key):
    if not isinstance(key,Ed25519PublicKey):raise ValueError('Expected independent public key')
    data=packet['records']
    key.verify(base64.b64decode(packet['signature'],validate=True),encode(data))
    if manifest(root,data)!=data:raise ValueError('Media mismatch')
    return len(data)

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('operation',choices=['seal','verify'])
    cli.add_argument('root',type=Path)
    cli.add_argument('input',type=Path)
    cli.add_argument('key',type=Path)
    cli.add_argument('--c2pa',action='store_true')
    args=cli.parse_args()
    obj=json.loads(args.input.read_text())
    key=args.key.read_bytes()
    if args.operation=='seal':
        print(json.dumps(seal(args.root,obj,serialization.load_pem_private_key(key,password=None),args.c2pa)))
    else:print(verify(args.root,obj,serialization.load_pem_public_key(key)),'files matched')
