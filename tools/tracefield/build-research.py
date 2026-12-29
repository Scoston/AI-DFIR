"""Static mirror for the workbench and GitHub Pages. Inputs are allowlisted."""
from pathlib import Path
import json,subprocess,html
out=Path('dist/research')
out.mkdir(exist_ok=True)
repo='https://github.com/Scoston/AI-DFIR/'
gh=repo+'blob/feature/tracefield/tools/tracefield'
work='https://tracefield.stephencoston27.chatgpt.site'
groups=[
('Evidence, provenance and replay','Record eligibility, source families, competing claims and local revision checks.','dist/evidence.js dist/ledger.js dist/observations.js dist/science.js dist/mission.js verify20.cjs'),
('Experiments and statistics','Synthetic tests, blinded packets, assessment scoring, source-pair classification and model comparisons.','study.py validate11.py lab20.py trial.cjs adjudicate.cjs model-bank.cjs compare22.py'),
('Intelligence workflow','Case review, link analysis, forecasting, service dependencies, briefs, review exchange and degradation monitoring.','dist/desk.js dist/network.js dist/analysis.js ops20.cjs V2.md'),
('Media and language','Media review helpers, provenance, bilingual checks and optional local adapters. A discrepancy does not establish deception or identity.','media_review.py authenticity.py blind_media.py live_english.py MEDIA.md'),
('Location and transport','Orbital display, maritime observations and local radio sources depend on available data and provider access.','src/orbit.js dist/maritime.js ais-live.cjs orbit_check.py SETUP.md'),
('Sources and defensive monitoring','Authorized feeds, claims about crawler identity and public disclosures require source review.','dist/social.js dist/sources.js dist/monitor.js dist/register.js dist/watch.js SOCIAL.md'),
('Operations and quality controls','Local team service, retention, setup and regression checks.','OPERATIONS.md team.cjs retention.cjs v2-test.cjs trial-test.cjs review22-test.cjs test_compare22.py')]
modules=''
for title,body,files in groups:
    links=[]
    for f in files.split():
        assert Path(f).is_file(),f
        links.append(f'<a href="{gh}/{f}">{f}</a>')
    modules+='<details><summary>'+title+'</summary><p>'+body+'</p><p>'+' · '.join(links)+'</p></details>'
forms=pages=''
paths=sorted(Path('study22').glob('0*.md'))
assert len(paths)==6
for i,p in enumerate(paths,1):
    title=html.escape(p.read_text().splitlines()[0].split(' · ')[1])
    forms+=f'<li><a href="packet.html#doc{i}">{title}</a> · <a href="{gh}/{p}">Source</a></li>'
    doc=subprocess.check_output(['pandoc','--from=gfm','--to=html5','--wrap=none',str(p)],text=True)
    pages+=f'<article id="doc{i}">'+doc+'</article>'
packet="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TraceField | Review materials</title>
<style>body{font:16px/1.58 system-ui;color:#13323a;width:min(93%,850px);margin:30px auto}article{border-top:2px solid #19856f;margin-top:25px}h1{font:36px Georgia}h2{font-size:21px}h1,h2{break-after:avoid}p,li{orphans:3;widows:3}a{color:#006556}pre{white-space:pre-wrap}pre,td{overflow-wrap:anywhere}table{border-collapse:collapse;table-layout:fixed;width:100%}th,td{padding:7px;border:1px solid #ccd5d5;text-align:left}button{padding:10px;margin:10px} @media print{nav{display:none}body{font-size:10.5pt;width:auto;margin:0}article+article{break-before:page}tr{break-inside:avoid}}</style></head><body><nav><a href="./">← Research</a> <button onclick="window.print()">Print or save as PDF</button><ol>"""+forms+'</ol></nav>'+pages+'</body></html>'
(out/'packet.html').write_text(packet)
data=Path('MODELS22.json').read_text()
(out/'scores.json').write_text(data)
page=Path('research-template.html').read_text().replace('MODULES',modules).replace('FORMS',forms).replace('WORK/',work+'/').replace('GH/',gh+'/').replace('REPO',repo+'tree/feature/tracefield/tools/tracefield').replace('DATA',json.dumps(json.loads(data),separators=(',',':')))
(out/'index.html').write_text(page)
