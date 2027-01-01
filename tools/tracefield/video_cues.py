"""Generate a TraceField transcript sidecar using local faster-whisper weights."""
import argparse
import hashlib
import json
from pathlib import Path


def digest(path):
    with path.open('rb') as data:
        return hashlib.file_digest(data, 'sha256').hexdigest()


def generate(path, model, output):
    before = digest(path)
    segments, info = model.transcribe(str(path.resolve()), task='transcribe', beam_size=3)
    cues = [dict(start=s.start, end=s.end, text=s.text.strip()) for s in segments if s.text.strip()]
    if not cues or len(cues) > 3000:
        raise ValueError('Expected 1–3,000 speech segments. Review the file or split a long recording.')
    if digest(path) != before:
        raise ValueError('Media changed during transcription.')
    packet = dict(mediaSha256=before, language=info.language, segments=cues,
                  status='Machine draft. Check the original recording.')
    data = json.dumps(packet, ensure_ascii=False, allow_nan=False).encode()
    if len(data) > 2000000:
        raise ValueError('Transcript exceeds 2 MB.')
    with output.open('xb') as stream:
        stream.write(data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('video', 'model_directory', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    from faster_whisper import WhisperModel
    engine = WhisperModel(str(args.model_directory.resolve()), device='cpu',
                          compute_type='int8', local_files_only=True)
    generate(args.video, engine, args.output)
