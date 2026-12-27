import hashlib, json, socket, ssl, tempfile, threading, time, unittest, sys
from pathlib import Path
from urllib.parse import urlparse, parse_qs
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"Windows"))
from server import Receiver, validate, local, pair_url, lan_addresses
from unittest.mock import patch

class Mouse:
    def __init__(self): self.events=[];self.releases=0
    def event(self,m): self.events.append(m)
    def release(self): self.releases+=1

def send(sock,m): sock.sendall(json.dumps(m).encode()+b"\n")
def read(f): return json.loads(f.readline())
def wait(pred):
    for _ in range(100):
        if pred(): return
        time.sleep(.02)
    raise AssertionError("timed out")

class ProtocolTests(unittest.TestCase):
    def test_scope(self):
        self.assertTrue(local("192.168.0.1"));self.assertFalse(local("8.8.8.8"))
        self.assertTrue(validate({"op":"move","dx":6,"dy":-2}))
        self.assertFalse(validate({"op":"key","code":65}))
        self.assertFalse(validate({"op":"move","dx":99999,"dy":0}))
        self.assertFalse(validate({"op":"move","dx":True,"dy":0}))
        self.assertFalse(validate({"op":"click","button":"middle"}))
    def test_direct_pair_qr(self):
        url=pair_url("a"*32, "b"*64, "c"*43,
                     ["192.168.1.5", "10.0.0.2", "192.168.1.5", "8.8.8.8", "127.0.0.1", "::1"], 48172)
        p=urlparse(url); data=parse_qs(p.query)
        self.assertEqual((p.scheme,p.netloc),("bloompad","pair"))
        self.assertEqual(data["hosts"],["10.0.0.2,192.168.1.5"])
        self.assertEqual(data["port"],["48172"])
        self.assertEqual(data["pin"],["b"*64])
        self.assertEqual(data["secret"],["c"*43])
        for addrs,port in [([],48172),(["8.8.8.8"],48172),(["192.168.1.5"],0)]:
            self.assertEqual(set(parse_qs(urlparse(pair_url("a"*32,"b"*64,"c"*43,addrs,port)).query)),{"id","pin","secret"})
        many=["192.168.1."+str(i) for i in range(1,20)]
        self.assertEqual(len(parse_qs(urlparse(pair_url("a"*32,"b"*64,"c"*43,many,48172)).query)["hosts"][0].split(",")),8)
    def test_lan_discovery_scope(self):
        with patch("server.socket.getaddrinfo", return_value=[(None,None,None,None,(ip,0)) for ip in ["192.168.1.5","192.168.1.5","127.0.0.1","8.8.8.8","172.19.0.3"]]):
            self.assertEqual(lan_addresses(),["172.19.0.3","192.168.1.5"])
        with patch("server.socket.getaddrinfo", side_effect=OSError):
            self.assertEqual(lan_addresses(),[])
    def test_pair_reconnect_revoke(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d);m=Mouse();r=Receiver(folder,m,port=0)
            r.bind();threading.Thread(target=r.start,daemon=True).start()
            def connect():
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
                c=ctx.wrap_socket(socket.create_connection(("127.0.0.1",r.port),timeout=3),server_hostname="localhost")
                self.assertEqual(hashlib.sha256(c.getpeercert(binary_form=True)).hexdigest(),r.fingerprint)
                return c,c.makefile("rb")
            try:
                with patch("server.lan_addresses", return_value=["192.168.0.42"]):
                    link=parse_qs(urlparse(r.new_pair()).query)
                secret=link["secret"][0]
                self.assertEqual(link["hosts"],["192.168.0.42"])
                self.assertEqual(link["port"],[str(r.port)])
                c,f=connect();send(c,{"op":"auth","token":"incorrect"});self.assertFalse(read(f)["ok"]);f.close();c.close()
                c,f=connect();send(c,{"op":"pair","secret":"wrong"});self.assertFalse(read(f)["ok"]);f.close();c.close()
                self.assertFalse(m.events)
                c,f=connect();send(c,{"op":"pair","secret":secret});resp=read(f);self.assertTrue(resp["ok"]);token=resp["token"]
                self.assertNotEqual(r.token_file.read_text(),token)
                send(c,{"op":"move","dx":7,"dy":-2});send(c,{"op":"click","button":"left"})
                send(c,{"op":"ping"});self.assertTrue(read(f)["ok"])
                self.assertEqual(len(m.events),2)
                q,g=connect();send(q,{"op":"auth","token":token});self.assertEqual(read(g)["error"],"busy");g.close();q.close()
                send(c,{"op":"down","button":"left"});send(c,{"op":"key","code":65})
                self.assertEqual(f.readline(),b"");f.close();c.close();wait(lambda:r.active is None)
                self.assertEqual(m.releases,1)
                c,f=connect();send(c,{"op":"pair","secret":secret});self.assertFalse(read(f)["ok"]);f.close();c.close()
                c,f=connect();send(c,{"op":"auth","token":token});self.assertTrue(read(f)["ok"]);send(c,{"op":"ping"});self.assertTrue(read(f)["ok"])
                r.revoke(); self.assertEqual(f.readline(),b"");f.close();c.close();wait(lambda:r.active is None)
                c,f=connect();send(c,{"op":"auth","token":token});self.assertFalse(read(f)["ok"]);f.close();c.close()
                original=r.fingerprint
                new=Receiver(folder,m,port=0);self.assertEqual(new.fingerprint,original)
                self.assertEqual(new.host_id,r.host_id);self.assertEqual(new.paired,"")
            finally:r.stop()

if __name__=="__main__": unittest.main()
