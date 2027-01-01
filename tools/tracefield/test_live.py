import io
from types import SimpleNamespace
import unittest
from live_english import captions


class Live(unittest.TestCase):
    def test_chunks(self):
        class Stub:
            def transcribe(self, samples, **kwargs):
                self.options = kwargs
                return [SimpleNamespace(start=0, end=.2, text=' Draft ')], SimpleNamespace(language='es')
        model = Stub()
        raw = bytes(32000) + b'\0\x40' * 24000
        out = list(captions(io.BytesIO(raw), model, 1, 'es'))
        self.assertEqual([v['start'] for v in out], [1, 2])
        self.assertEqual(out[0]['draftEnglish'], 'Draft')
        self.assertEqual(model.options['task'], 'translate')
        self.assertEqual(model.options['language'], 'es')
        with self.assertRaises(ValueError):
            list(captions(io.BytesIO(b'a'), model))
