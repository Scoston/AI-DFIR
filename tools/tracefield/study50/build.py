# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
d=Path('dist')
code='\n;\n'.join((d/(f+'.js')).read_text() for f in ['evidence','reliability40','review40','assurance'])
assert '</script' not in code.lower()
(d/'assurance.html').write_text(Path('study50/review.template').read_text().replace('/* INCLUDE */',code))
