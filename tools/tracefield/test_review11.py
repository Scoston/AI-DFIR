import json
from pathlib import Path
import tempfile
import unittest
import subprocess
import cv2
import numpy as np
from redact_media import process
from model_review import pairs
from blind_media import prepare,score


class TestReview(unittest.TestCase):
    def test_similarity(self):
        docs=[dict(link=str(i),author=str(i),language=l) for i,l in enumerate(['fr','en','es'])]
        self.assertEqual(len(pairs(docs,[[1,0],[1,0],[0,1]],.9)),1)
        with self.assertRaises(ValueError):
            pairs(docs,[[float('nan')]],.9)

    def test_mask_and_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a,b=root/'original.png',root/'masked.png'
            img=np.full((256,700,3),255,dtype=np.uint8)
            cv2.putText(img,'TEST RECORD',(50,150),cv2.FONT_HERSHEY_SIMPLEX,2,(0,0,0),4)
            cv2.imwrite(str(a),img)
            result=process(a,b,[(20,20,20,20)])
            self.assertGreater(result['regions'],1)
            self.assertFalse(cv2.imread(str(b))[30,30].any())
            with self.assertRaises(ValueError):
                process(a,b)
            manifest=root/'cases.csv'
            manifest.write_text('file,truth\noriginal.png,original\nmasked.png,altered\n')
            key,folder=root/'key.json',root/'blind'
            prepare(manifest,folder,key)
            ratings=folder/'ratings.json'
            ratings.write_text(json.dumps({n:'altered' for n in json.loads(ratings.read_text())}))
            self.assertEqual(score(key,ratings)['counts']['false_alarm'],1)
            (folder/next(iter(json.loads(ratings.read_text())))).write_bytes(b'bad')
            with self.assertRaises(ValueError):
                score(key,ratings)

    def test_silent_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/'input.mp4',Path(tmp)/'video.mp4'
            subprocess.run(['ffmpeg','-loglevel','error','-f','lavfi','-i','color=white:s=160x120:d=1:r=5','-f','lavfi','-i','sine=duration=1','-c:v','mpeg4',str(a)],check=True)
            self.assertEqual(process(a,b,[(0,0,45,45)],False)['frames'],5)
            kinds=subprocess.check_output(['ffprobe','-v','error','-show_entries','stream=codec_type','-of','csv=p=0',str(b)])
            self.assertEqual(kinds.strip(),b'video')
