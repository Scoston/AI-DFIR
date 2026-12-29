"""Exercise HTTP transport and scoring with four loopback stubs. No model inference."""
from http.server import BaseHTTPRequestHandler,HTTPServer
from threading import Thread
from tempfile import TemporaryDirectory
from pathlib import Path
import json
import benchmark30 as b

class Stub(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        query=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert query['model']==self.server.model
        assert self.path=='/v1/chat/completions' and len(query['messages'])==1
        self.server.calls+=1
        if self.server.calls%100==0:
            self.send_error(503);return
        payload=json.dumps(dict(model=self.server.model,choices=[dict(message=dict(content='insufficient'))])).encode()
        self.send_response(200);self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)

def run():
    packets,jobs=b.plan()
    servers=[];cfg={}
    try:
        for f in b.FAMILIES:
            server=HTTPServer(('127.0.0.1',0),Stub)
            server.model=f+'-stub-v1';server.calls=0
            cfg[f]={'model':server.model,'port':server.server_port}
            Thread(target=server.serve_forever,daemon=True).start()
            servers.append(server)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/'responses'
            totals=b.collect(cfg,packets,jobs,path)
            score=b.paired_report(path,packets,jobs)
            assert all(s.calls==4800 for s in servers)
            assert sum(r['valid'] for r in totals)==19008
            assert all(x['perArm']==2400 and sum(a['valid'] for a in x['arms'].values())==4752 for x in score.values())
            print('HTTP rehearsal: 19200 scheduled, 19008 returned, 192 deliberate HTTP errors retained. No live inference.')
    finally:
        for s in servers:s.shutdown();s.server_close()
if __name__=='__main__':run()
