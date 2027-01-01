"""Local inventory of optional dependencies. Never prints keys or filenames."""
import os
import sys
import shutil
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path

print("Python", sys.version.split()[0], "· optional local feature inventory")
for app in ('node', 'npm', 'ffmpeg', 'ffprobe', 'tesseract', 'openssl'):
    print(app, 'found' if shutil.which(app) else 'missing')
for pkg in ('c2pa-python', 'numpy', 'faster-whisper', 'av', 'openai-whisper',
            'huggingface-hub', 'onnxruntime', 'Pillow', 'sgp4'):
    try:
        print(pkg, version(pkg))
    except PackageNotFoundError:
        print(pkg, 'not installed')
model = os.getenv('TRACE_WHISPER_MODEL')
print('Local speech model files', 'detected' if model and all(
    (Path(model)/item).is_file() for item in ('model.bin','config.json','tokenizer.json'))
    else 'not configured')
print("Presence alone does not verify inference, credentials or provider access.")
