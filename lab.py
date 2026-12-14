#!/usr/bin/env python3
"""Original local-only training fixtures. Python standard library; no external targets."""
from __future__ import annotations
import argparse
import hashlib
import html
import http.server
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import sqlite3
import struct
import sys
import threading
import urllib.parse
import zlib

ROOT = Path(__file__).resolve().parent
MARKER = 'KALI_LAB_CANARY'
TOY_PASSWORD = 'LabOnly42!'
TOOLS = ['curl','openssl','jq','nmap','rustscan','ffuf','katana','nuclei','sqlmap','tshark','tcpdump','john','yara','exiftool','qsreplace']


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    value = sum(struct.unpack('!' + 'H' * (len(data)//2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def packet(proto: int, payload: bytes, source: str, target: str) -> bytes:
    src, dst = socket.inet_aton(source), socket.inet_aton(target)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(payload), 7, 0, 64, proto, 0, src, dst)
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return bytes.fromhex('0200000000020200000000010800') + header + payload


def synthetic_pcap() -> bytes:
    """Three Ethernet/IPv4 packets, not a recording of real network traffic."""
    name = b''.join(bytes([len(p)])+p.encode() for p in 'lab.example.test'.split('.'))+b'\0'
    question = name + struct.pack('!HH', 1, 1)
    dns_q = struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)+question
    dns_a = struct.pack('!HHHHHH', 0x1234, 0x8180, 1, 1, 0, 0)+question+bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton('192.0.2.50')
    frames = []
    for src,dst,sport,dport,data in [('192.0.2.10','192.0.2.53',40000,53,dns_q),('192.0.2.53','192.0.2.10',53,40000,dns_a)]:
        udp=struct.pack('!HHHH',sport,dport,8+len(data),0)+data
        pseudo=socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack('!BBH',0,17,len(udp))
        udp=udp[:6]+struct.pack('!H',checksum(pseudo+udp) or 65535)+udp[8:]
        frames.append(packet(17,udp,src,dst))
    data=b'GET /docs HTTP/1.1\r\nHost: lab.example.test\r\nConnection: close\r\n\r\n'
    tcp=struct.pack('!HHIIBBHHH',41000,8080,1,1,0x50,0x18,8192,0,0)+data
    pseudo=socket.inet_aton('192.0.2.10')+socket.inet_aton('192.0.2.50')+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
    frames.append(packet(6,tcp,'192.0.2.10','192.0.2.50'))
    output=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
    for i,frame in enumerate(frames):
        output += struct.pack('<IIII',1700000000+i,0,len(frame),len(frame))+frame
    return output


def synthetic_png() -> bytes:
    def chunk(kind,data):
        return struct.pack('!I',len(data))+kind+data+struct.pack('!I',zlib.crc32(kind+data)&0xffffffff)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('!IIBBBBB',1,1,8,2,0,0,0))+chunk(b'tEXt',b'Description\0Training-only image')+chunk(b'IDAT',zlib.compress(b'\0\x00\x80\xff'))+chunk(b'IEND',b'')


def fixture_bytes() -> dict[str,bytes]:
    logs=[{'time':f'2026-01-01T00:00:0{i}Z','user':'learner','source_ip':'192.0.2.10','event':('login_failed' if i<3 else 'login_success')} for i in range(4)]
    text={
        'evidence.txt':MARKER+'\nThis is a benign training fixture, not malware.\n',
        'clean.txt':'A second benign document without the training marker.\n',
        'paths.txt':'health\ndocs\nstatus\nmissing\n',
        'toy-wordlist.txt':'wrong\n'+TOY_PASSWORD+'\nalso-wrong\n',
        'toy-sha256.txt':hashlib.sha256(TOY_PASSWORD.encode()).hexdigest()+'\n',
        'events.jsonl':''.join(json.dumps(row)+'\n' for row in logs),
        'urls.txt':'http://127.0.0.1:8765/search?q=old&lang=en\n',
        'marker.yar':'rule TrainingMarker {\n strings: $marker = "'+MARKER+'"\n condition: $marker\n}\n',
        'lab-marker.yaml':'''id: kali-training-marker
info:
  name: Local training marker only
  author: MH1983-web
  severity: info
  description: Recognizes a benign marker in the bundled lab; not a vulnerability.
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
    matchers:
      - type: word
        part: body
        words:
          - "KALI_LAB_CANARY"
''',
        'answers-template.json':json.dumps({'dns_name':'','dns_answer':'','http_path':'','failed_logins':0,'marker_rule':'','vulnerable_endpoint':'','fixed_endpoint':''},indent=2)+'\n',
    }
    result={k:v.encode() for k,v in text.items()}
    result.update({'traffic.pcap':synthetic_pcap(),'training.png':synthetic_png()})
    return result


def initialize(base: Path=ROOT) -> dict:
    dest=base/'generated'
    if dest.is_symlink():
        raise ValueError('generated must not be a symbolic link.')
    dest.mkdir(exist_ok=True)
    manifest={}
    for name,data in fixture_bytes().items():
        path=dest/name
        if path.is_symlink():
            raise ValueError('Refusing to overwrite a symbolic-link fixture.')
        path.write_bytes(data)
        manifest[name]=hashlib.sha256(data).hexdigest()
    if (dest/'manifest.json').is_symlink():
        raise ValueError('Refusing to overwrite a symbolic-link manifest.')
    (dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest


def verify_fixtures(base: Path=ROOT) -> list[str]:
    errors=[]
    for name,expected in fixture_bytes().items():
        p=base/'generated'/name
        if not p.is_file() or p.is_symlink() or p.read_bytes()!=expected:
            errors.append(name)
    expected={k:hashlib.sha256(v).hexdigest() for k,v in fixture_bytes().items()}
    try:
        if json.loads((base/'generated/manifest.json').read_text())!=expected:
            errors.append('manifest.json')
    except (ValueError,OSError):
        errors.append('manifest.json')
    return errors


def lookup(value: str, secure: bool=False) -> list[str]:
    """An intentionally unsafe SELECT and a parameterized counterpart; disposable DB only."""
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE items(id INTEGER PRIMARY KEY,name TEXT)')
        db.executemany('INSERT INTO items VALUES(?,?)',[(1,'alfa notebook'),(2,'beta pencil')])
        db.execute('PRAGMA query_only=ON')
        if secure:
            rows=db.execute('SELECT name FROM items WHERE id=?',(value,)).fetchall()
        else:
            rows=db.execute('SELECT name FROM items WHERE id='+value).fetchall()
        return [r[0] for r in rows]


class LabHandler(http.server.BaseHTTPRequestHandler):
    server_version='KaliTraining/1.0'
    sys_version=''
    protocol_version='HTTP/1.1'

    def log_message(self, *_):
        return

    def reply(self,body,status=200,kind='text/html; charset=utf-8',hardened=False):
        if isinstance(body,str):
            body=body.encode()
        self.send_response(status)
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Connection','close')
        self.send_header('Cache-Control','no-store')
        if hardened:
            self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers()
        if self.command!='HEAD':
            self.wfile.write(body)
        self.close_connection=True

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.reply('This training server supports GET and HEAD only.',405)

    def do_GET(self):
        port=self.server.server_address[1]
        allowed={f'127.0.0.1:{port}',f'localhost:{port}'}
        host=self.headers.get('Host','')
        if self.client_address[0]!='127.0.0.1' or (host and host not in allowed):
            self.reply('Loopback lab only.',403)
            return
        if len(self.path)>4096:
            self.reply('Request target too long.',414)
            return
        url=urllib.parse.urlsplit(self.path)
        try:
            params=urllib.parse.parse_qs(url.query,keep_blank_values=True,max_num_fields=25)
        except ValueError:
            self.reply('Too many query fields.',400)
            return
        path=url.path
        if path=='/':
            self.reply('<!doctype html><title>Kali local lab</title><h1>Kali local lab</h1><p>'+MARKER+'</p><a href="/docs">Lab docs</a><a href="/health">Health</a><a href="/status">Status</a>')
        elif path=='/health':
            self.reply(json.dumps({'status':'ok','marker':MARKER}),kind='application/json')
        elif path=='/docs':
            self.reply('<h1>Local lab documentation</h1><a href="/status">Status</a><p>Fictional data only.</p>')
        elif path=='/status':
            self.reply('<h1>Training service running</h1>')
        elif path=='/hardened':
            self.reply('<h1>Header comparison</h1>',hardened=True)
        elif path in ('/reflect','/safe'):
            q=params.get('q',[''])[0]
            if path=='/safe':
                q=html.escape(q)
            self.reply('<h1>Reflection exercise</h1><div>'+q+'</div>',hardened=path=='/safe')
        elif path in ('/items','/items-safe'):
            value=params.get('id',['1'])[0]
            try:
                rows=lookup(value,secure=path=='/items-safe')
                self.reply('<h1>Item results</h1><p>'+(' | '.join(rows) or 'No items')+'</p>')
            except sqlite3.Error:
                self.reply('<h1>Invalid item query</h1>',400)
        else:
            self.reply('<h1>Not found</h1>',404)


class LabServer(http.server.ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True


def make_server(port=0):
    if port!=0 and not 1024<=port<=65535:
        raise ValueError('Use a port from 1024 through 65535 (0 selects an ephemeral test port).')
    return LabServer(('127.0.0.1',port),LabHandler)


def answer_check(path: Path) -> dict:
    expected={'dns_name':'lab.example.test','dns_answer':'192.0.2.50','http_path':'/docs','failed_logins':3,'marker_rule':'TrainingMarker','vulnerable_endpoint':'/items','fixed_endpoint':'/items-safe'}
    submitted=json.loads(path.read_text())
    if not isinstance(submitted,dict):
        raise ValueError('Answers must be a JSON object.')
    checks={key:type(submitted.get(key)) is type(value) and submitted.get(key)==value for key,value in expected.items()}
    return {'correct':sum(checks.values()),'total':len(checks),'checks':checks,'meaning':'Checks fixture facts only; not proof of tool use, competence or certification.'}


def doctor():
    result={'python':platform.python_version(),'platform':platform.system(),'os_release':{},'executables':{t:shutil.which(t) is not None for t in TOOLS}}
    path=Path('/etc/os-release')
    if path.exists():
        result['os_release']={k:v.strip('"') for line in path.read_text().splitlines() if '=' in line for k,v in [line.split('=',1)] if k in ('ID','VERSION','VERSION_ID','VERSION_CODENAME')}
    try:
        import scapy  # optional; never install a package into system Python here
        result['scapy']=getattr(scapy,'__version__','installed')
    except ImportError:
        result['scapy']=None
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('init',help='Regenerate only the bundled synthetic fixtures in generated/.')
    sub.add_parser('verify',help='Check bundled fixture bytes against the generator.')
    sub.add_parser('doctor',help='Read OS and installed-tool availability without changing the machine.')
    serve=sub.add_parser('serve',help='Run the local training HTTP server; stop with Ctrl+C.')
    serve.add_argument('--port',type=int,default=8765)
    answer=sub.add_parser('check',help='Check the supplied JSON answer sheet against fixture facts.')
    answer.add_argument('answers',type=Path)
    args=parser.parse_args(argv)
    try:
        if args.command=='init':
            print(json.dumps({'generated':len(initialize()),'directory':'generated'},indent=2))
        elif args.command=='verify':
            errors=verify_fixtures();print(json.dumps({'passed':not errors,'mismatched':errors},indent=2));return 1 if errors else 0
        elif args.command=='doctor':
            print(json.dumps(doctor(),indent=2))
        elif args.command=='check':
            result=answer_check(args.answers);print(json.dumps(result,indent=2));return 0 if result['correct']==result['total'] else 1
        elif args.command=='serve':
            server=make_server(args.port)
            print(f'Local-only training server: http://127.0.0.1:{server.server_address[1]} (Ctrl+C to stop)',flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
        return 0
    except (ValueError,OSError) as error:
        print(str(error),file=sys.stderr);return 2


if __name__=='__main__':
    raise SystemExit(main())
