"""Reproduce on pinned C2PA reference fixtures. Test anchors apply only inside this process."""
from authenticity import inspect_asset
from pathlib import Path
import sys,tomllib,tempfile,c2pa,json,hashlib
root=Path(sys.argv[1])
settings=tomllib.loads((root/'test_settings.toml').read_text())
settings['verify']['remote_manifest_fetch']=False
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def check(p):
    r=inspect_asset(p)
    codes=[x['code'] for x in r.get('manifest',{}).get('validation_status',[])]
    with c2pa.Settings.from_dict(settings) as s,c2pa.Context(s) as ctx,c2pa.Reader(p,context=ctx) as reader:
        state=str(reader.get_validation_state())
    return dict(default=r['c2pa'],fixtureRoots=state,codes=codes,sha256=digest(p))
result={'settingsSHA256':digest(root/'test_settings.toml')}
with tempfile.TemporaryDirectory() as td:
    for name in ['C.jpg','CA.jpg','CACA.jpg']:
        p=root/name
        a=check(p);assert a['default']=='Valid' and 'signingCredential.untrusted' in a['codes'] and a['fixtureRoots']=='Trusted'
        q=Path(td,name);q.write_bytes(p.read_bytes()+b'X')
        b=check(q);assert b['default']==b['fixtureRoots']=='Invalid' and 'assertion.dataHash.mismatch' in b['codes']
        result[name]=[a,b]
for name in ['no_manifest.jpg','cloud.jpg','cloudx.jpg']:
    p=root/name;state=inspect_asset(p)['c2pa'].split(':')[0]
    assert state==('ManifestNotFound' if name=='no_manifest.jpg' else 'Remote')
    result[name]=dict(state=state,sha256=digest(p))
Path('validation40/media.json').write_text(json.dumps(result,indent=2)+'\n')
