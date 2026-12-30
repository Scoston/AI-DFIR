# SPDX-License-Identifier: Apache-2.0
"""Refresh the embedded review assets in a prebuilt TraceField worker."""
from pathlib import Path
import gzip,base64,re
worker=Path('dist/server/index.js')
source=worker.read_text()
for name in ['index.html','review60.html','review60.js','research/index.html']:
    regex=r'("/'+re.escape(name)+r'":\["[^"]+",")([^"]+)("\])'
    raw=(Path('dist')/name).read_bytes()
    data=base64.b64encode(gzip.compress(raw,mtime=0)).decode()
    source,count=re.subn(regex,lambda m:m[1]+data+m[3],source)
    assert count==1 and gzip.decompress(base64.b64decode(re.search(regex,source)[2]))==raw
worker.write_text(source)
