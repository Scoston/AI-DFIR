import tempfile,subprocess,c2pa,base64,json
from pathlib import Path
from authenticity import inspect_asset,extract_text
def run(*args):subprocess.run(['openssl',*args],check=True,capture_output=True,cwd=d)
with tempfile.TemporaryDirectory() as d:
 fixture=Path(__file__).with_name('dist')/'training.js'
 image=Path(d)/'image.jpg'
 image.write_bytes(base64.b64decode(json.loads(fixture.read_text().split('=',1)[1].splitlines()[0])['jpg']))
 assert 'Quay 7' in extract_text(image)
 assert inspect_asset(image)['c2pa'].startswith('ManifestNotFound')
 run('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','root.key','-out','root.pem','-subj','/CN=Test CA/O=Example','-days','10','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
 run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','sign.key','-out','sign.csr','-subj','/CN=Test Signer/O=Example')
 Path(d,'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
 run('x509','-req','-in','sign.csr','-CA','root.pem','-CAkey','root.key','-CAcreateserial','-out','sign.pem','-days','5','-extfile','ext')
 info=c2pa.C2paSignerInfo('es256',Path(d,'sign.pem').read_bytes()+Path(d,'root.pem').read_bytes(),Path(d,'sign.key').read_bytes(),None)
 with c2pa.Signer.from_info(info) as signer,c2pa.Builder({'assertions':[{'label':'c2pa.actions.v2','data':{'actions':[{'action':'c2pa.created','digitalSourceType':'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation'}]}}],'title':'Synthetic asset','claim_generator_info':[{'name':'TraceField test'}]}) as builder:
  builder.sign_file(image,Path(d,'out.jpg'),signer)
 a=inspect_asset(Path(d,'out.jpg'));assert a['c2pa']=='Valid' and 'unconfirmed' in a['interpretation']
 b=bytearray(Path(d,'out.jpg').read_bytes());b[-50]^=1;Path(d,'edit.jpg').write_bytes(b)
 assert inspect_asset(Path(d,'edit.jpg'))['c2pa']=='Invalid'
 print('OCR and C2PA unsigned, untrusted and edited fixture checks passed')
