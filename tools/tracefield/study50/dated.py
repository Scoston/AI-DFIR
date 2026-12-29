# SPDX-License-Identifier: Apache-2.0
"""Dated comparison at an identical NASA GIBS tile address. No inference of physical change."""
import json,io,hashlib,subprocess
from pathlib import Path
from PIL import Image
import numpy as np
def fetch(day):
    url=f'https://gibs.earthdata.nasa.gov/wmts/epsg4326/best/VIIRS_NOAA20_CorrectedReflectance_TrueColor/default/{day}/250m/7/27/43.jpeg'
    data=subprocess.check_output(['curl','--max-time','30','-fsS',url])
    im=Image.open(io.BytesIO(data))
    assert im.format=='JPEG'
    array=np.asarray(im.convert('RGB'),dtype=np.int16)
    assert array.std()>1
    return array,dict(day=day,url=url,sha256=hashlib.sha256(data).hexdigest(),size=im.size)
a,x=fetch('2026-12-20');b,y=fetch('2026-12-27')
assert a.shape==b.shape and x['sha256']!=y['sha256']
def count(left,right):return int((np.abs(left-right).sum(axis=2)>=135).sum())
assert count(a,a)==0 and count(a,b)==count(b,a)
stats=dict(tiles=[x,y],threshold=45,pixels=int(a.shape[0]*a.shape[1]),flagged=count(a,b),sameImage=count(a,a))
Path('study50/dated.json').write_text(json.dumps(stats,indent=2)+'\n')
print(stats['flagged'],stats['pixels'])
