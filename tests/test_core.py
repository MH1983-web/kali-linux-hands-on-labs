import hashlib, http.client, json, sqlite3, struct, sys, tempfile, threading, unittest, urllib.parse, zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import lab

class Fixtures(unittest.TestCase):
 def test_determinism_and_tampering(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);a=lab.initialize(p);self.assertEqual(a,lab.initialize(p));self.assertEqual(lab.verify_fixtures(p),[])
   (p/'generated/evidence.txt').write_text('changed');self.assertIn('evidence.txt',lab.verify_fixtures(p))
 def test_manifest_tampering(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);lab.initialize(p);(p/'generated/manifest.json').write_text('{}');self.assertIn('manifest.json',lab.verify_fixtures(p))
 def test_symlinks_are_not_overwritten(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);outside=p/'outside';outside.mkdir();base=p/'repo';base.mkdir();(base/'generated').symlink_to(outside,target_is_directory=True)
   with self.assertRaises(ValueError):lab.initialize(base)
   (base/'generated').unlink();(base/'generated').mkdir();victim=outside/'v';victim.write_text('keep');(base/'generated/evidence.txt').symlink_to(victim)
   with self.assertRaises(ValueError):lab.initialize(base)
   self.assertEqual(victim.read_text(),'keep')
 def test_manifest_symlink(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);(p/'generated').mkdir();victim=p/'v';victim.write_text('keep');(p/'generated/manifest.json').symlink_to(victim)
   with self.assertRaises(ValueError):lab.initialize(p)
   self.assertEqual(victim.read_text(),'keep')
 def test_pcap_structure_and_checksums(self):
  data=lab.synthetic_pcap();self.assertEqual(data[:4],bytes.fromhex('d4c3b2a1'));pos=24;frames=[]
  while pos<len(data):
   sec,usec,size,original=struct.unpack_from('<IIII',data,pos);pos+=16;self.assertEqual(size,original);f=data[pos:pos+size];pos+=size;frames.append(f)
   self.assertEqual(lab.checksum(f[14:34]),0);self.assertEqual(struct.unpack_from('!H',f,16)[0],len(f)-14)
  self.assertEqual(pos,len(data));self.assertEqual(len(frames),3);self.assertIn(b'GET /docs HTTP/1.1',frames[-1])
 def test_png_checksums_and_metadata(self):
  data=lab.synthetic_png();self.assertEqual(data[:8],b'\x89PNG\r\n\x1a\n');pos=8;types=[]
  while pos<len(data):
   n=struct.unpack_from('!I',data,pos)[0];kind=data[pos+4:pos+8];body=data[pos+8:pos+8+n];crc=struct.unpack_from('!I',data,pos+8+n)[0]
   self.assertEqual(crc,zlib.crc32(kind+body)&0xffffffff);types.append(kind);pos+=12+n
  self.assertEqual(types,[b'IHDR',b'tEXt',b'IDAT',b'IEND']);self.assertIn(b'Training-only image',data)
 def test_sql_flaw_and_fix(self):
  self.assertEqual(lab.lookup('1'),['alfa notebook']);self.assertEqual(lab.lookup('1 AND 1=1'),['alfa notebook']);self.assertEqual(lab.lookup('1 AND 1=2'),[])
  self.assertEqual(lab.lookup('1 OR 1=1'),['alfa notebook','beta pencil']);self.assertEqual(lab.lookup('1 OR 1=1',secure=True),[]);self.assertEqual(lab.lookup('1',secure=True),['alfa notebook'])
  with self.assertRaises(sqlite3.Error):lab.lookup('1; DROP TABLE items')
 def test_answer_types_and_incomplete_answers(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/'answers.json';p.write_text('{"failed_logins":true}');self.assertFalse(lab.answer_check(p)['checks']['failed_logins']);self.assertEqual(lab.main(['check',str(p)]),1)
   p.write_text('[]')
   with self.assertRaises(ValueError):lab.answer_check(p)
 def test_toy_password_fixture_is_consistent(self):
  f=lab.fixture_bytes();target=f['toy-sha256.txt'].decode().strip();matches=[s for s in f['toy-wordlist.txt'].decode().splitlines() if hashlib.sha256(s.encode()).hexdigest()==target];self.assertEqual(matches,[lab.TOY_PASSWORD])

class HTTP(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.server=lab.make_server();cls.port=cls.server.server_address[1];cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
 @classmethod
 def tearDownClass(cls):cls.server.shutdown();cls.server.server_close();cls.thread.join(timeout=5)
 def request(self,path='/',method='GET',host=None):
  c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=5)
  try:
   c.request(method,path,headers={'Host':host or '127.0.0.1:'+str(self.port)});r=c.getresponse();return r.status,dict(r.headers),r.read().decode()
  finally:c.close()
 def test_binding_and_ports(self):
  self.assertEqual(self.server.server_address[0],'127.0.0.1')
  for p in [-1,1,1023,65536]:
   with self.assertRaises(ValueError):lab.make_server(p)
 def test_health_discovery_and_404(self):
  s,h,b=self.request('/health');self.assertEqual(s,200);self.assertEqual(json.loads(b)['marker'],lab.MARKER)
  for p in ['/','/docs','/status']:self.assertEqual(self.request(p)[0],200)
  self.assertEqual(self.request('/missing')[0],404)
 def test_foreign_hosts(self):
  for host in ['attacker.invalid','127.0.0.1.attacker.invalid']:self.assertEqual(self.request('/health',host=host)[0],403)
 def test_post_cannot_write(self):self.assertEqual(self.request('/items?id=1','POST')[0],405);self.assertIn('alfa notebook',self.request('/items?id=1')[2])
 def test_header_comparison(self):
  self.assertNotIn('Content-Security-Policy',self.request('/')[1]);h=self.request('/hardened')[1];self.assertIn("default-src 'none'",h['Content-Security-Policy']);self.assertEqual(h['X-Content-Type-Options'],'nosniff')
 def test_reflection_fix(self):
  q=urllib.parse.quote('<b>TRAINING</b>',safe='');self.assertIn('<b>TRAINING</b>',self.request('/reflect?q='+q)[2]);self.assertIn('&lt;b&gt;TRAINING&lt;/b&gt;',self.request('/safe?q='+q)[2])
 def test_boolean_query_comparison(self):
  t=urllib.parse.quote('1 AND 1=1');f=urllib.parse.quote('1 AND 1=2');self.assertIn('alfa notebook',self.request('/items?id='+t)[2]);self.assertIn('No items',self.request('/items?id='+f)[2]);self.assertIn('No items',self.request('/items-safe?id='+t)[2])
 def test_head(self):s,h,b=self.request('/health','HEAD');self.assertEqual(s,200);self.assertEqual(b,'');self.assertGreater(int(h['Content-Length']),0)
 def test_query_budget(self):self.assertEqual(self.request('/?'+urllib.parse.urlencode({str(i):i for i in range(30)}))[0],400);self.assertEqual(self.request('/health')[0],200)

if __name__=='__main__':unittest.main()
