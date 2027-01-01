"""Compare browser predictions against Python sgp4 and independent observer geometry."""
import json
import math
import subprocess
from sgp4.api import Satrec

tle = """TEST
1 25544U 98067A   24001.50000000  .00014500  00000-0  26500-3 0  9999
2 25544  51.6400 120.0000 0005000  60.0000 300.0000 15.50000000400000"""
sat = Satrec.twoline2rv(*tle.splitlines()[1:])
program = """
global.window={};require('./dist/orbit')
const o=window.Orbit8,s=o.catalogue(process.argv[1]).sats[0]
console.log(JSON.stringify(Array.from({length:25},(_,i)=>o.track(s,new Date(Date.UTC(2024,0,1,12+i)),{lat:0,lon:0}))))
"""
positions = json.loads(subprocess.check_output(['node','-e',program,tle]))
errors = []
for i,p in enumerate(positions):
    jd = 2460311 + i/24
    code,(x,y,z),_ = sat.sgp4(2460311, i/24)
    assert not code
    angle = math.radians((280.46061837 + 360.98564736629*(jd-2451545)) % 360)
    east = y*math.cos(angle)-x*math.sin(angle)
    up = x*math.cos(angle)+y*math.sin(angle)-6378.137
    distance = math.hypot(up,east,z)
    el = math.degrees(math.asin(up/distance))
    errors.append((abs(p['range']-distance),abs(p['el']-el)))
km,deg = map(max,zip(*errors))
print(f'{len(errors)} synthetic epochs · max range difference {km:.6f} km · max elevation difference {deg:.7f} degrees')
assert km < .01 and deg < .001
