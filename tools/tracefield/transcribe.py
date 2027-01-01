"""Create a new TraceField case containing a draft transcript for a hashed asset."""
import argparse
import os
import math
import hashlib
import json
from pathlib import Path


def enrich(case, path, model, task):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    matches = [r for r in case['events'] if any(
        m['sha256'] == digest for m in r['media'])]
    if not matches:
        raise ValueError('No matching digest. Review the media in TraceField and export again.')
    result = model.transcribe(str(path.resolve()), task=task, fp16=False)
    def signal(s):
        logp = s.get('avg_logprob')
        silence = s.get('no_speech_prob')
        if logp is None or silence is None:
            return 'unknown'
        return (f'token geometric mean {math.exp(logp):.3f}, '
                f'no-speech {silence:.3f}, ' +
                ('check closely' if logp < -0.7 or silence > 0.5 else 'review'))
    segments = '\n'.join(f"[{s['start']:.2f}–{s['end']:.2f}s · {signal(s)}] {s['text'].strip()}"
                         for s in result['segments'])
    language = result.get('language', 'unknown')
    for item in matches:
        item['note'] += f"\n[Unverified Whisper small {task} · source {language} · {digest}]\n{segments}\n"
        item['review'] = 'Unreviewed'
    return case


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('case', 'media', 'output'):
        parser.add_argument(arg, type=Path)
    parser.add_argument('--english', action='store_true')
    args = parser.parse_args()
    if os.environ.get('TRACE_WHISPER_MODEL'):
        from faster_whisper import WhisperModel

        class Local:
            engine = WhisperModel(os.environ['TRACE_WHISPER_MODEL'], device='cpu',
                                  compute_type='int8', local_files_only=True)

            def transcribe(self, path, task, fp16=False):
                segments, info = self.engine.transcribe(path, task=task, beam_size=3)
                return {'language': info.language, 'segments': [dict(start=s.start, end=s.end, text=s.text,
                                         avg_logprob=s.avg_logprob, no_speech_prob=s.no_speech_prob)
                                     for s in segments]}
        model = Local()
    else:
        import whisper
        model = whisper.load_model('small')
    case = enrich(json.loads(args.case.read_text(encoding='utf8')), args.media,
                  model, 'translate' if args.english else 'transcribe')
    with args.output.open('x', encoding='utf8') as output:
        json.dump(case, output, ensure_ascii=False)
