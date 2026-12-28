"""Produce review-only masked derivatives. Never overwrites an existing destination."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import cv2
import numpy as np


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def mask(image, detector, boxes, ocr):
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    faces = detector.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=4, minSize=(24, 24))
    regions = list(boxes)
    for x, y, w, h in faces:
        regions.append((x-w//4, y-h//3, w+w//2, h+h//2))
    if ocr:
        out = subprocess.run(['tesseract','stdin','stdout','--psm','11','tsv'],
                             input=cv2.imencode('.png', gray)[1].tobytes(),
                             check=True, capture_output=True, timeout=60)
        for row in csv.DictReader(io.StringIO(out.stdout.decode()), delimiter='\t'):
            if (row.get('text') or '').strip():
                regions.append(tuple(int(row[k]) for k in ('left','top','width','height')))
    for x,y,w,h in regions:
        cv2.rectangle(image, (max(0,x-5),max(0,y-5)), (x+w+5,y+h+5), (0,0,0), -1)
    return len(regions)


def process(src, dest, boxes=(), ocr=True):
    if dest.exists() or not src.is_file() or dest.suffix.lower() not in ('.png','.mp4'):
        raise ValueError('Use an existing source and a new PNG or silent MP4 destination.')
    before = sha(src)
    detector = cv2.CascadeClassifier(cv2.data.haarcascades+'haarcascade_frontalface_default.xml')
    n = regions = 0
    with tempfile.TemporaryDirectory() as folder:
        output = Path(folder)/('masked'+dest.suffix)
        if dest.suffix.lower()=='.png':
            image = cv2.imread(str(src))
            if image is None:
                raise ValueError('Cannot read image')
            regions = mask(image, detector, boxes, ocr)
            n = 1
            if not cv2.imwrite(str(output), image):
                raise ValueError('Cannot write derivative')
        else:
            cap = cv2.VideoCapture(str(src))
            fps = cap.get(cv2.CAP_PROP_FPS)
            expected = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            if not cap.isOpened() or not 0 < fps <= 240:
                raise ValueError('Unsupported video or frame rate')
            writer = None
            try:
                while True:
                    ok, image = cap.read()
                    if not ok:
                        break
                    h,w = image.shape[:2]
                    if writer is None:
                        if w%2 or h%2:
                            raise ValueError('Use even frame dimensions')
                        writer = cv2.VideoWriter(str(output),cv2.VideoWriter_fourcc(*'mp4v'),fps,(w,h))
                        if not writer.isOpened():
                            raise ValueError('Video encoder unavailable')
                    regions += mask(image, detector, boxes, ocr)
                    writer.write(image)
                    n += 1
            finally:
                cap.release()
                if writer is not None:
                    writer.release()
            if n==0 or (expected>0 and n!=expected):
                raise ValueError('Incomplete decode. Review the original.')
        if sha(src)!=before:
            raise ValueError('Source changed')
        import shutil
        with output.open('rb') as inp, dest.open('xb') as out:
            shutil.copyfileobj(inp,out)
    return dict(source_sha256=before, derivative_sha256=sha(dest), frames=n, regions=regions,
                status='Unverified working copy. Review all frames. Video audio removed.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--box',nargs=4,type=int,action='append',default=[])
    parser.add_argument('--skip-ocr',action='store_true')
    args=parser.parse_args()
    if any(min(b)<0 or min(b[2:])==0 for b in args.box):
        parser.error('Use nonnegative x y and positive width height')
    print(json.dumps(process(args.original,args.output,args.box,not args.skip_ocr)))
