"""Review local media provenance. Optional ONNX binary image screen."""
import argparse
import hashlib
import json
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
    return result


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
    p.add_argument('--model', type=Path)
    p.add_argument('--size', type=int, default=224)
    args = p.parse_args()
    result = inspect_asset(args.asset)
    if args.model:
        result['screen'] = model_screen(args.asset, args.model, args.size)
    print(json.dumps(result, indent=2))
