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
    info['derivatives'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in folder.iterdir() if p.is_file()}
    (folder/'manifest.json').write_text(json.dumps(info, indent=2), encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('new_directory', type=Path)
    args = parser.parse_args()
    review(args.input, args.new_directory)
