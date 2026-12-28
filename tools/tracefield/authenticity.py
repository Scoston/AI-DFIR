"""Review local media provenance. Optional ONNX binary image screen."""
import argparse
import hashlib
import json
import subprocess
import re
from pathlib import Path


def inspect_asset(file):
    import c2pa
    with file.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    result = {'asset_sha256': digest, 'conclusion': 'Unresolved. Verify capture independently.'}
    with c2pa.Settings.from_dict({'verify': {'remote_manifest_fetch': False}}) as cfg:
        with c2pa.Context(cfg) as ctx:
            try:
                with c2pa.Reader(file, context=ctx) as reader:
                    result['c2pa'] = str(reader.get_validation_state())
                    result['manifest'] = json.loads(reader.json())
            except c2pa.C2paError as exc:
                result['c2pa'] = str(exc)[:512]
    state = result['c2pa']
    codes = [s.get('code') for s in result.get('manifest', {}).get('validation_status', []) or []]
    if state.startswith('ManifestNotFound'):
        result['interpretation'] = 'No embedded credentials found. Remote lookup disabled.'
    elif state == 'Invalid':
        result['interpretation'] = 'Validation failed. Review the manifest and error codes.'
    elif 'signingCredential.untrusted' in codes or state == 'Valid':
        result['interpretation'] = 'Valid binding. Signer trust is unconfirmed.'
    elif state == 'Trusted':
        result['interpretation'] = 'Trusted under the configured validator trust policy.'
    else:
        result['interpretation'] = 'Unresolved. Inspect the validation output.'
    return result


def extract_text(file, languages='eng'):
    if not re.fullmatch(r'[A-Za-z_]+(?:[+][A-Za-z_]+)*', languages):
        raise ValueError('Use installed Tesseract language codes.')
    return subprocess.run(['tesseract', str(file.resolve()), 'stdout', '-l', languages],
                          capture_output=True, check=True, timeout=90,
                          text=True).stdout.strip()


def model_screen(file, model, size):
    import onnxruntime as ort
    import numpy as np
    from PIL import Image, ImageOps
    if size not in range(32, 1025):
        raise ValueError('Specify input size between 32 and 1024.')
    session = ort.InferenceSession(str(model), providers=['CPUExecutionProvider'])
    with Image.open(file) as img:
        image = ImageOps.exif_transpose(img).convert('RGB').resize((size, size), Image.Resampling.BILINEAR)
        tensor = np.asarray(image, dtype='float32').transpose(2, 0, 1)[None] / 255
    logits = session.run(None, {session.get_inputs()[0].name: tensor})[0]
    if logits.shape != (1, 2) or not np.isfinite(logits).all():
        raise ValueError('Expected two finite logits (original, manipulated).')
    w = np.exp(logits[0] - logits.max())
    return {'model_sha256': hashlib.sha256(model.read_bytes()).hexdigest(),
            'input_size': size, 'uncalibrated_manipulated_class_weight': float(w[1]/w.sum()),
            'warning': 'Image screening only. Never interpret as an authenticity probability.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('asset', type=Path)
    p.add_argument('--ocr', nargs='?', const='eng')
    p.add_argument('--model', type=Path)
    p.add_argument('--size', type=int, default=224)
    args = p.parse_args()
    result = inspect_asset(args.asset)
    if args.ocr:
        result['ocr'] = extract_text(args.asset, args.ocr)
    if args.model:
        result['screen'] = model_screen(args.asset, args.model, args.size)
    with args.asset.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != result['asset_sha256']:
            raise ValueError('File changed during inspection.')
    print(json.dumps(result, indent=2))
