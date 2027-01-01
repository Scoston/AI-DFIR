"""Offline review of local recordings. No automatic attribution or identification."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path


def run(*cmd):
    return subprocess.check_output(list(map(str,cmd)), stdin=subprocess.DEVNULL)


def review(path, folder):
    path = path.resolve(strict=True)
    folder.mkdir(parents=True, exist_ok=False)
    with path.open('rb') as f:
        original = hashlib.file_digest(f, 'sha256').hexdigest()
    args = ['-v', 'error', '-protocol_whitelist', 'file', '-format_whitelist',
            'wav,mp3,flac,ogg,mov,matroska,webm,aac,avi,mp4', '-i', path]
    info = json.loads(run('ffprobe', *args, '-show_streams', '-show_format', '-of', 'json'))
    info['sha256'] = original
    info['scope'] = 'First 60 seconds of first streams. Derivatives only. Timestamps relative to decode.'
    kinds = {s['codec_type'] for s in info['streams']}
    ff = ['ffmpeg', '-nostdin', '-n', *args]
    if 'audio' in kinds:
        stats = run(*ff, '-map', '0:a:0', '-t', '60', '-af',
                    'astats=metadata=1:reset=0,ametadata=mode=print:file=-',
                    '-f', 'null', '-').decode()
        info['audio'] = dict(s.split('=',1) for s in stats.splitlines()
                             if s.startswith('lavfi.astats.Overall.') and '=' in s)
        run(*ff, '-filter_complex',
            '[0:a:0]atrim=duration=60,showspectrumpic=s=1000x450:legend=1',
            '-frames:v', '1', folder/'spectrum.png')
        run(*ff, '-map', '0:a:0', '-t', '60', '-af', 'highpass=f=80,lowpass=f=7000',
            '-c:a', 'pcm_s16le', folder/'listening-copy.wav')
    if 'video' in kinds:
        run(*ff, '-map', '0:v:0', '-vf',
            'trim=duration=60,fps=1/5:start_time=0:round=up,scale=320:-2',
            '-frames:v', '12', folder/'frame-%02d.png')
    # Independently check decoded frame timing and detect sustained uniform signals.
    checks = {}
    for stream, filters, keys in [
        ('audio', 'silencedetect=noise=-50dB:d=0.5', ('silence_start:', 'silence_end:')),
        ('video', 'freezedetect=n=-50dB:d=0.5,blackdetect=d=0.5', ('freeze_start:', 'freeze_end:', 'black_start:'))
    ]:
        if stream not in kinds:
            continue
        prefix = stream[0]
        proc = subprocess.run([*map(str,ff), '-loglevel','info','-map','0:'+prefix+':0','-t','60',
                               '-'+prefix+'f',filters,'-f','null','-'], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=True)
        checks[stream] = [line[:300] for line in proc.stderr.splitlines() if any(k in line for k in keys)][:200]
        timing = json.loads(run('ffprobe', *args, '-read_intervals','%+60','-select_streams',prefix+':0',
                                '-show_entries','frame=best_effort_timestamp_time','-of','json'))
        times = [float(x['best_effort_timestamp_time']) for x in timing['frames'] if 'best_effort_timestamp_time' in x]
        if len(times)>1:
            import statistics
            gaps = [b-a for a,b in zip(times,times[1:])]
            median = statistics.median(gaps)
            checks[stream+'_timing'] = {'frames':len(times), 'median_step_s':median,
                    'review_positions_s':[times[i] for i,g in enumerate(gaps) if g<=0 or g>3*median][:200]}
    info['continuity'] = checks
    info['interpretation'] = 'Review flags can reflect ordinary pauses, still scenes, compression or variable frame rate. No determination of manipulation.'
    info['derivatives'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in folder.iterdir() if p.is_file()}
    (folder/'manifest.json').write_text(json.dumps(info, indent=2), encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('new_directory', type=Path)
    args = parser.parse_args()
    review(args.input, args.new_directory)
