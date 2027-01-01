# SPDX-License-Identifier: Apache-2.0
"""Offline array checks. Only compare georeferenced, same-grid, time-aligned tiles."""
import numpy as np
from scipy.ndimage import shift,median_filter
from math import radians,sin,cos,asin,sqrt,isfinite
def landsat(red,nir,qa):
    # Collection 2 level 2 OLI surface reflectance, QA_PIXEL bits 0 through 5.
    x,y=[np.asarray(a,dtype=float)*0.0000275-0.2 for a in (red,nir)]
    q=np.asarray(qa,dtype=np.uint16)
    if not x.shape==y.shape==q.shape:raise ValueError('grid')
    ok=((q&63)==0)&(x>=0)&(y>=0)&((x+y)>0)
    return np.divide(y-x,x+y,out=np.full_like(x,np.nan),where=ok)
def radar(before,after):
    a,b=map(lambda x:np.asarray(x,dtype=float),(before,after))
    if a.shape!=b.shape:raise ValueError('grid')
    return 10*np.log10(np.divide(b,a,out=np.full_like(a,np.nan),where=(a>0)&(b>0)))
def register(a,b,limit=8):
    if a.shape!=b.shape or a.ndim!=2:raise ValueError('grid')
    def prepare(x):
        if not np.isfinite(x).any() or np.nanstd(x)<1e-8:raise ValueError('no texture')
        return np.nan_to_num(x-np.nanmean(x))
    f=np.fft.fft2(prepare(a))*np.fft.fft2(prepare(b)).conj()
    phase=np.fft.ifft2(f/np.maximum(abs(f),1e-10)).real
    p=np.array(np.unravel_index(phase.argmax(),phase.shape))
    delta=np.where(p>np.array(a.shape)//2,p-a.shape,p)
    if max(abs(delta))>limit or phase.max()<0.08:raise ValueError('registration uncertain')
    return shift(b.astype(float),delta,order=0,cval=np.nan),delta.tolist()
def anomaly(current,season):
    ref=np.asarray(season,dtype=float)
    if len(ref)<3 or ref.shape[1:]!=current.shape:raise ValueError('need three matched seasonal tiles')
    return current-np.nanmedian(ref,axis=0)
def distance(a,b):
    lat,lon,lat2,lon2=map(radians,(a['lat'],a['lon'],b['lat'],b['lon']))
    return 12742*asin(sqrt(min(1,sin((lat-lat2)/2)**2+cos(lat)*cos(lat2)*sin((lon-lon2)/2)**2)))
def track(rows,kind,limit,gap):
    # Caller supplies maximum plausible km/h and sampling gap in seconds.
    if kind not in ('AIS','ADS-B') or not rows or min(limit,gap)<=0:raise ValueError('parameters')
    flags=[]
    for i,x in enumerate(rows):
        if not x['id'] or x['id']!=rows[0]['id'] or not isfinite(x['time']) or not abs(x['lat'])<=90 or not abs(x['lon'])<=180 or not 0<=x['radiusKm']<=20015:raise ValueError('invalid observation')
        if not i:continue
        prev=rows[i-1]
        dt=x['time']-prev['time']
        lower=max(0,distance(x,prev)-x['radiusKm']-prev['radiusKm'])
        if dt<=0:flags.append((i,'order'))
        elif lower*3600/dt>limit:flags.append((i,'speed'))
        if dt>gap:flags.append((i,'gap'))
    return flags
def compare(a,b,window):
    if abs(a['time']-b['time'])>window:return 'unmatched time'
    return 'disjoint' if distance(a,b)>a['radiusKm']+b['radiusKm'] else 'overlapping uncertainty'
if __name__=='__main__':
    from pathlib import Path
    import sys,json
    from PIL import Image
    root=Path(sys.argv[1])
    scores=[]
    for p in sorted(root.glob('A_test*.png')):
        if not (root/('label_'+p.name[2:])).is_file():continue
        a=np.asarray(Image.open(p).convert('L'),dtype=float)
        b=shift(a,(3,-4),order=0,cval=np.nan)
        c,d=register(a,b)
        assert d==[-3,4] and np.nanmax(abs(c-a))==0
        scores.append([p.name,d])
    assert len(scores)==7
    assert np.isnan(landsat([10000],[20000],[8])[0])
    assert 0<landsat([10000],[20000],[0])[0]<1
    assert np.allclose(radar([1,10],[10,1]),[10,-10])
    assert np.allclose(anomaly(np.array([4]),[[1],[2],[3]]),[2])
    a=dict(id='fixture',lat=0,lon=179.999,time=0,radiusKm=.2)
    b=dict(a,lon=-179.999,time=60)
    assert compare(a,b,60)=='overlapping uncertainty'
    assert compare(a,b,59)=='unmatched time'
    for kind in ['AIS','ADS-B']:
        assert track([a,b,dict(b,time=60),dict(b,lat=80,time=900)],kind,1000,600)==[(2,'order'),(3,'speed'),(3,'gap')]
    print(json.dumps(scores,indent=2))
