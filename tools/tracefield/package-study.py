from zipfile import ZipFile, ZIP_DEFLATED
with ZipFile('dist/TraceField-study-1.0.zip','w',ZIP_DEFLATED) as z:
    for file in ['STUDY.md','CITATION.cff','study.py','study.cjs','results.json','translations.tsv',
                 'dist/social.js','dist/sources.js','dist/observations.js']:
        z.write(file)
