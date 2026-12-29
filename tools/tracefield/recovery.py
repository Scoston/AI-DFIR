"""Cold backup. Stop the team and collector services first. Use an encrypted volume."""
from pathlib import Path
import io, os, tarfile, argparse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def run(action,source,out,key):
    source,out=Path(source),Path(out)
    if out.exists() or source.is_symlink():
        raise ValueError('Use an unused destination and a real source')
    cipher=AESGCM(key)
    tag=b'TraceField-1.1'
    if action=='backup':
        if not source.is_dir() or source.resolve() in out.resolve().parents:
            raise ValueError('Expected a directory and external destination')
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w:gz',dereference=True) as tf:
            total=0
            for p in sorted(source.rglob('*')):
                if p.is_symlink() or not (p.is_file() or p.is_dir()):
                    raise ValueError('Special file')
                total+=p.stat().st_size
                if total>256*1024**2: raise ValueError('Pilot limit 256 MiB')
                tf.add(p,arcname=p.relative_to(source),recursive=False)
        if not total: raise ValueError('Empty source')
        nonce=os.urandom(12)
        raw=nonce+cipher.encrypt(nonce,buf.getvalue(),tag)
        with os.fdopen(os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    elif action=='restore':
        raw=source.read_bytes()
        payload=cipher.decrypt(raw[:12],raw[12:],tag)
        with tarfile.open(fileobj=io.BytesIO(payload),mode='r:gz') as tf:
            if any(not (m.isdir() or m.isfile()) for m in tf): raise ValueError('Special member')
            out.mkdir(mode=0o700)
            tf.extractall(out,filter='data')
    else: raise ValueError('Unknown action')

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('action',choices=['backup','restore'])
    a.add_argument('source')
    a.add_argument('dest')
    args=a.parse_args()
    key=bytes.fromhex(os.environ['TRACE_BACKUP_KEY'])
    if len(key)!=32: raise ValueError('Provide a 32-byte key as hex')
    run(args.action,args.source,args.dest,key)
