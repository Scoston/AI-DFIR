"""Read authorized 16 kHz mono signed 16-bit little-endian PCM from stdin."""
import argparse
from pathlib import Path
import sys
import json


def captions(stream, model, seconds=6, language=None):
    import numpy as np
    offset = 0
    while raw := stream.read(32000 * seconds):
        if len(raw) % 2:
            raise ValueError('Incomplete 16-bit audio sample')
        samples = np.frombuffer(raw, dtype='<i2').astype(np.float32) / 32768
        if np.max(np.abs(samples)) > 0.001:
            segments, info = model.transcribe(samples, task='translate', language=language,
                                               beam_size=2, condition_on_previous_text=False)
            for seg in segments:
                if seg.text.strip():
                    yield dict(start=round(offset + seg.start, 3), end=round(offset + seg.end, 3),
                               source=info.language, draftEnglish=seg.text.strip())
        offset += len(samples) / 16000


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('multilingual_model', type=Path)
    parser.add_argument('--seconds', type=int, choices=range(3, 31), default=6)
    parser.add_argument('--language', help='Optional source ISO language code, e.g. es')
    args = parser.parse_args()
    from faster_whisper import WhisperModel
    model = WhisperModel(str(args.multilingual_model.resolve(strict=True)),
                         device='cpu', compute_type='int8', local_files_only=True)
    if not model.model.is_multilingual:
        parser.error('Use a multilingual translation-capable Whisper model.')
    for item in captions(sys.stdin.buffer, model, args.seconds, args.language):
        print(json.dumps(item, ensure_ascii=False), flush=True)
