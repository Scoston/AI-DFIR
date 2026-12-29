# SPDX-License-Identifier: Apache-2.0
"""Two transient lab signers, no timestamp network calls or global trust changes."""
import io,json,c2pa
from PIL import Image
from pathlib import Path
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as z
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
def key():return ec.generate_private_key(ec.SECP256R1())
def cert(name,k,parent=None):
    now=datetime.now(timezone.utc)
    who=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,'TraceField test only'),x509.NameAttribute(NameOID.COMMON_NAME,name)])
    issuer,signer=(parent[0].subject,parent[1]) if parent else (who,k)
    template=x509.CertificateBuilder().subject_name(who).issuer_name(issuer).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=7))
    for ext,critical in [(x509.BasicConstraints(parent is None,None),True),(x509.KeyUsage(True,False,False,False,False,not parent,not parent,False,False),True),(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False),(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False)]:
        template=template.add_extension(ext,critical)
    if parent:template=template.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),False)
    return template.sign(signer,hashes.SHA256())
def generate(i):
    ca=key();root=cert('Lab root '+i,ca);k=key();leaf=cert('Fixture '+i,k,(root,ca))
    pem=root.public_bytes(z.Encoding.PEM)
    info=c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256,leaf.public_bytes(z.Encoding.PEM)+pem,k.private_bytes(z.Encoding.PEM,z.PrivateFormat.PKCS8,z.NoEncryption()),None)
    original=io.BytesIO();Image.new('RGB',(64,64),'teal').save(original,'JPEG');original.seek(0)
    out=io.BytesIO()
    with c2pa.Signer.from_info(info) as signer,c2pa.Builder({'title':'Synthetic calibration patch','claim_generator':'TraceField/5.0','format':'image/jpeg','assertions':[{'label':'c2pa.actions','data':{'actions':[{'action':'c2pa.created','digitalSourceType':'http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia'}]}}]}) as b:
        b.sign(signer,'image/jpeg',original,out)
    return pem.decode(),out.getvalue()
def read(root,data):
    cfg={'verify':{'trusted':True,'remote_manifest_fetch':False},'trust':{'trust_anchors':root}}
    with c2pa.Settings.from_dict(cfg) as s,c2pa.Context(s) as ctx,c2pa.Reader('image/jpeg',io.BytesIO(data),context=ctx) as r:
        return str(r.get_validation_state())
samples=[generate(i) for i in 'AB']
results=[]
for i,(pem,b) in enumerate(samples):
    out=[read(pem,b),read(samples[1-i][0],b),read(pem,b+b'X')]
    print(i,out)
    assert out==['Trusted','Valid','Invalid']
    results.append(out)
Path('study50/media.json').write_text(json.dumps(results)+'\n')
