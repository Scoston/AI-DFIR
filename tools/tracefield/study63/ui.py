import os
from playwright.sync_api import sync_playwright
from pathlib import Path
import json
with sync_playwright() as pw:
    b=pw.chromium.launch(headless=True,executable_path=os.environ.get('CHROME_BIN'))
    for w in [375,1280]:
        p=b.new_page(viewport={'width':w,'height':880})
        p.goto(Path('dist/review60.html').resolve().as_uri())
        assert 'Shared document' in p.inner_text('#out')
        assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
        d=json.loads(p.input_value('#case'))
        d['reports'][1]['origin']='Observer B'
        def check(d,what):
            p.fill('#case',json.dumps(d))
            p.click('#run')
            assert what in p.inner_text('#out'),p.inner_text('#out')
        check(d,'Peer review only')
        with p.expect_download() as download:p.click('#save')
        assert json.load(open(download.value.path()))['input']==d
        for k,v,word in [('stance','challenges','contradictory'),('language','ru','Translation'),('expires','2020-01-01','Expired'),('quote','absent','Quotation'),('entityVerified',False,'entity mapping'),('media',{},'media policy'),('location',{},'uncertainty')]:
            item=d['reports'][1];old=item.copy();item[k]=v
            check(d,word);d['reports'][1]=old
        d['scenario']={'prior':.5,'missCost':10,'falseCost':4}
        for r in d['reports']:r['lr']=2
        check(d,'80.0%')
        assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
        with p.expect_download() as download:p.click('#save')
        assert json.load(open(download.value.path()))['assessment']['scenario']['posterior']==.8
        p.click('#clear');assert p.is_disabled('#save')
        p.close()
    b.close()
print('Desktop and mobile decision tests passed')
