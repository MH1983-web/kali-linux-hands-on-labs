#!/usr/bin/env python3
"""Exercise actual installed tools against bundled local fixtures, never arbitrary hosts."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
import lab

NAMES=lab.TOOLS+['scapy']


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools',default=','.join(NAMES),help='Comma-separated subset; default requires every integration tool.')
    args=parser.parse_args(argv)
    names=args.tools.split(',')
    if not names or len(names)!=len(set(names)) or any(n not in NAMES for n in names):
        parser.error('Select unique tool names from: '+', '.join(NAMES))
    lab.initialize()
    output=lab.ROOT/'outputs'
    if output.is_symlink():
        parser.error('outputs must not be a symbolic link.')
    output.mkdir(exist_ok=True)
    run_dir=output/('run-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    run_dir.mkdir()
    generated=lab.ROOT/'generated'
    report={'created_at':datetime.now(timezone.utc).isoformat(),'selected_tools':names,'full_suite':set(names)==set(NAMES),'environment':lab.doctor(),'results':[],'limitations':['Tests only the documented fixture scenarios.','No GUI, wireless, Active Directory or real-world target coverage is implied.','A successful marker template proves a match, not vulnerability detection quality.']}
    env={**os.environ,'NO_PROXY':'127.0.0.1,localhost','no_proxy':'127.0.0.1,localhost','OMP_NUM_THREADS':'2','TERM':'dumb'}
    server=lab.make_server()
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    port=server.server_address[1]
    base=f'http://127.0.0.1:{port}'
    current=[]

    def execute(command,stdin='',timeout=90):
        current.append({'argv':command})
        result=subprocess.run(command,input=stdin,text=True,capture_output=True,timeout=timeout,cwd=lab.ROOT,env=env)
        current[-1].update(exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr)
        if result.returncode:
            raise RuntimeError(f'Exit {result.returncode}: '+result.stderr[-1500:]+result.stdout[-1500:])
        return result.stdout

    def curl():
        d=json.loads(execute(['curl','--silent','--show-error','--fail','--noproxy','*',base+'/health']))
        assert d['marker']==lab.MARKER

    def openssl():
        out=execute(['openssl','dgst','-sha256',str(generated/'evidence.txt')])
        assert hashlib.sha256((generated/'evidence.txt').read_bytes()).hexdigest() in out

    def jq():
        assert execute(['jq','-s','[.[] | select(.event=="login_failed")] | length',str(generated/'events.jsonl')]).strip()=='3'

    def nmap():
        file=run_dir/'nmap.xml'
        execute(['nmap','--unprivileged','-sT','-Pn','-n','-p',str(port),'--max-retries','0','-oX',str(file),'127.0.0.1'])
        root=ET.parse(file).getroot()
        assert root.find(f".//port[@portid='{port}']/state").get('state')=='open'

    def rustscan():
        out=execute(['rustscan','-n','-a','127.0.0.1','-p',str(port),'-b','1','-t','1000','--scripts','none'])
        assert f'127.0.0.1:{port}' in out and 'Open' in out

    def ffuf():
        file=run_dir/'ffuf.json'
        execute(['ffuf','-noninteractive','-s','-w',str(generated/'paths.txt'),'-u',base+'/FUZZ','-mc','200','-rate','10','-t','2','-of','json','-o',str(file)])
        data=json.loads(file.read_text())
        found={r['input']['FUZZ'] for r in data['results']}
        assert found=={'health','docs','status'},found

    def katana():
        out=execute(['katana','-u',base,'-d','2','-cs','^'+re.escape(base)+r'(/|$)','-silent','-rl','5','-c','1','-p','1','-duc'])
        urls=[s.strip() for s in out.splitlines() if s.strip()]
        assert urls and all(u==base or u.startswith(base+'/') for u in urls),urls
        assert any(urllib.parse.urlsplit(u).path=='/docs' for u in urls),urls

    def nuclei():
        file=run_dir/'nuclei.jsonl'
        execute(['nuclei','-u',base,'-t',str(generated/'lab-marker.yaml'),'-silent','-jsonl','-o',str(file),'-duc','-ni','-rl','5','-c','1'],timeout=150)
        items=[json.loads(s) for s in file.read_text().splitlines() if s.strip()]
        assert any(r['template-id']=='kali-training-marker' for r in items),items

    def sqlmap():
        out=execute(['sqlmap','-u',base+'/items?id=1','-p','id','--batch','--dbms=SQLite','--technique=B','--level=1','--risk=1','--threads=1','--timeout=5','--retries=0','--skip-waf','--string=alfa notebook','--output-dir='+str(run_dir/'sqlmap')],timeout=150)
        assert 'boolean-based blind' in out.lower() and ('is vulnerable' in out or 'identified the following injection point' in out),out[-3000:]

    def tshark():
        query=execute(['tshark','-n','-r',str(generated/'traffic.pcap'),'-Y','dns.flags.response == 0','-T','fields','-e','dns.qry.name'])
        answer=execute(['tshark','-n','-r',str(generated/'traffic.pcap'),'-Y','dns.flags.response == 1','-T','fields','-e','dns.a'])
        path=execute(['tshark','-n','-r',str(generated/'traffic.pcap'),'-Y','http.request','-T','fields','-e','http.request.uri'])
        assert query.strip()=='lab.example.test' and answer.strip()=='192.0.2.50' and path.strip()=='/docs'

    def tcpdump():
        out=execute(['tcpdump','-nn','-r',str(generated/'traffic.pcap'),'udp','port','53'])
        assert 'lab.example.test' in out and '192.0.2.50' in out

    def john():
        pot=run_dir/'john.pot'
        execute(['john','--format=raw-sha256','--wordlist='+str(generated/'toy-wordlist.txt'),'--pot='+str(pot),str(generated/'toy-sha256.txt')])
        assert lab.TOY_PASSWORD in pot.read_text()

    def yara():
        out=execute(['yara',str(generated/'marker.yar'),str(generated/'evidence.txt')])
        assert 'TrainingMarker' in out
        assert not execute(['yara',str(generated/'marker.yar'),str(generated/'clean.txt')]).strip()

    def exiftool():
        rows=json.loads(execute(['exiftool','-j',str(generated/'training.png')]))
        assert rows[0]['Description']=='Training-only image'

    def qsreplace():
        out=execute(['qsreplace','TRAINING'],stdin=(generated/'urls.txt').read_text())
        parsed=urllib.parse.urlsplit(out.strip())
        assert parsed.hostname=='127.0.0.1'
        assert urllib.parse.parse_qs(parsed.query)=={'lang':['TRAINING'],'q':['TRAINING']}

    def scapy():
        code='import json,sys;from scapy.all import rdpcap,DNS,DNSQR;ps=rdpcap(sys.argv[1]);print(json.dumps({"packets":len(ps),"query":ps[0][DNSQR].qname.decode()}))'
        d=json.loads(execute([sys.executable,'-c',code,str(generated/'traffic.pcap')]))
        assert d=={'packets':3,'query':'lab.example.test.'}

    checks={k:v for k,v in locals().copy().items() if k in NAMES and callable(v)}
    try:
        for name in names:
            current=[]
            start=time.monotonic()
            available=importlib.util.find_spec('scapy') is not None if name=='scapy' else shutil.which(name) is not None
            item={'tool':name,'status':'missing','seconds':0}
            if available:
                try:
                    checks[name]()
                    item['status']='passed'
                except Exception as error:
                    item.update(status='failed',error=str(error))
            item['seconds']=round(time.monotonic()-start,3)
            log=run_dir/(name+'.json')
            log.write_text(json.dumps(current,indent=2)+'\n')
            item['evidence_sha256']=hashlib.sha256(log.read_bytes()).hexdigest()
            report['results'].append(item)
            print(name+': '+item['status'],flush=True)
            if 'error' in item:
                print('Detail: '+item['error'],flush=True)
        if shutil.which('dpkg-query'):
            r=subprocess.run(['dpkg-query','-W','-f=${Package}\t${Version}\n'],capture_output=True,text=True,timeout=20)
            (run_dir/'package-versions.tsv').write_text(r.stdout)
        report['passed']=all(r['status']=='passed' for r in report['results'])
        (run_dir/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        print('Evidence: '+str((run_dir/'report.json').relative_to(lab.ROOT)),flush=True)
        if any(r['status']=='missing' for r in report['results']):
            return 2
        return 0 if report['passed'] else 1
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)


if __name__=='__main__':
    raise SystemExit(main())
