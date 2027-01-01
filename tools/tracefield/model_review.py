"""Optional local inference. Supply reviewed weights. Scores are leads only."""
import argparse
import os
import json
import hashlib
from pathlib import Path
os.environ['HF_HUB_OFFLINE']='1'
os.environ['TRANSFORMERS_OFFLINE']='1'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def pairs(posts, vectors, threshold):
    import numpy as np
    x = np.asarray(vectors, dtype=float)
    if x.ndim!=2 or len(x)!=len(posts) or not np.isfinite(x).all() or not 0<=threshold<=1:
        raise ValueError('Check embedding dimensions, scores and threshold')
    x /= np.maximum(np.linalg.norm(x,axis=1,keepdims=True),1e-12)
    scores = x @ x.T
    out = []
    for i,j in zip(*np.where(np.triu(scores>=threshold,1))):
        a,b=posts[i],posts[j]
        out.append(dict(first=a['link'],second=b['link'],cosine=round(float(scores[i,j]),5),
                        languages=[a.get('language'),b.get('language')],
                        sameAuthorLabel=a['author']==b['author']))
    return sorted(out,key=lambda p:-p['cosine'])[:500]


def run(task,src,weights,threshold):
    if task=='location':
        from geoclip import GeoCLIP
        model=GeoCLIP()
        coords,values=model.predict(str(src),top_k=5)
        return [dict(latitude=float(a),longitude=float(b),rankWeight=float(c))
                for (a,b),c in zip(coords.tolist(),values.tolist())]
    if not weights or not weights.is_dir():
        raise ValueError('Provide a local model directory')
    if task=='narratives':
        from sentence_transformers import SentenceTransformer
        posts=json.loads(src.read_text())['posts']
        if not 1<=len(posts)<=200:
            raise ValueError('Use a 1–200 post inbox')
        model=SentenceTransformer(str(weights.resolve()),local_files_only=True,trust_remote_code=False,
                                  model_kwargs={'use_safetensors':True})
        return pairs(posts,model.encode([p['text'] for p in posts]),threshold)
    from transformers import pipeline
    method='audio-classification' if task=='voice' else 'image-classification'
    inference=pipeline(method,model=str(weights.resolve()),trust_remote_code=False,
                       model_kwargs={'local_files_only':True,'use_safetensors':True},device=-1)
    if task=='voice':
        import subprocess
        import numpy as np
        raw=subprocess.run(['ffmpeg','-v','error','-i',str(src.resolve()),'-t','30','-ac','1','-ar','16000','-f','f32le','-'],check=True,capture_output=True).stdout
        return inference({'sampling_rate':16000,'raw':np.frombuffer(raw,dtype='<f4').copy()},top_k=2)
    from PIL import Image
    if task=='image':
        with Image.open(src) as image:
            return inference(image.convert('RGB'),top_k=2)
    import cv2
    cap=cv2.VideoCapture(str(src))
    results=[]
    try:
        for second in range(60):
            cap.set(cv2.CAP_PROP_POS_MSEC,second*1000)
            ok,frame=cap.read()
            if not ok:
                break
            results.append(dict(requestedSecond=second,labels=inference(Image.fromarray(frame[:,:,::-1]),top_k=2)))
    finally:
        cap.release()
    if not results:
        raise ValueError('No frames decoded')
    return results


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('task',choices=['location','narratives','voice','image','video'])
    p.add_argument('src',type=Path)
    p.add_argument('--weights',type=Path)
    p.add_argument('--threshold',type=float,default=.82)
    a=p.parse_args()
    sha=digest(a.src)
    result=run(a.task,a.src,a.weights,a.threshold)
    if sha!=digest(a.src):
        raise ValueError('Input changed')
    print(json.dumps(dict(task=a.task,sourceSha256=sha,result=result,
                          notice='Unverified model outputs. Independently verify each lead.'),allow_nan=False))
