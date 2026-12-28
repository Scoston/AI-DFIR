from pathlib import Path
import tempfile
import unittest
import hashlib
import subprocess
import json
from media_review import review
from validation import score


class Review(unittest.TestCase):
    def test_score(self):
        self.assertEqual(score('two test words','two more words'), (1,3))

    def test_recording(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'test.mp4'
            out = Path(tmp)/'out'
            subprocess.run(['ffmpeg','-v','error','-f','lavfi','-i',
                            'testsrc2=size=320x240:duration=5','-f','lavfi','-i',
                            'sine=frequency=410:duration=5','-c:v','mpeg4','-c:a','aac',str(p)],check=True)
            before = hashlib.sha256(p.read_bytes()).hexdigest()
            review(p,out)
            m = json.loads((out/'manifest.json').read_text())
            self.assertEqual(before,m['sha256'])
            self.assertEqual(before,hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertIn('lavfi.astats.Overall.DC_offset', m['audio'])
            self.assertEqual(len(m['derivatives']),3)
            for name,digest in m['derivatives'].items():
                self.assertEqual(hashlib.sha256((out/name).read_bytes()).hexdigest(),digest)
            with self.assertRaises(FileExistsError):
                review(p,out)
