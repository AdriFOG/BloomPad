"""BloomPad: an explicitly paired, pointer-only LAN receiver."""
import argparse, ctypes, hashlib, hmac, ipaddress, json, os, secrets, socket, ssl, sys, threading, time, uuid
from pathlib import Path
from urllib.parse import urlencode
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PORT = 48172
SERVICE = "_bloompad._tcp.local."
ALLOWED = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
def local(address):
    try: return any(ipaddress.ip_address(address) in n for n in ALLOWED)
    except ValueError: return False

def lan_addresses():
    """Private IPv4 addresses only; never advertise public or loopback endpoints."""
    try:
        entries = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        entries = []
    return sorted({a[4][0] for a in entries if local(a[4][0]) and not a[4][0].startswith("127.")})[:8]

def pair_url(host_id, fingerprint, secret, addresses, port):
    query = {"id": host_id, "pin": fingerprint, "secret": secret}
    hosts = sorted({a for a in addresses if local(a) and not a.startswith("127.")})[:8]
    if hosts and type(port) is int and 1 <= port <= 65535:
        query["hosts"] = ",".join(hosts)
        query["port"] = str(port)
    return "bloompad://pair?" + urlencode(query)

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def atomic(path, data):
    stage=path.with_suffix(".tmp")
    with open(stage,"wb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(stage,path)

def identity(folder):
    folder.mkdir(parents=True, exist_ok=True)
    cert, key, ident = (folder / n for n in ("cert.pem","key.pem","host-id"))
    if not cert.exists() or not key.exists():
        p=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"BloomPad local PC")])
        now=datetime.now(timezone.utc)
        c=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(p.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
           .not_valid_after(now+timedelta(days=3650)).sign(p,hashes.SHA256()))
        atomic(key,p.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        atomic(cert,c.public_bytes(serialization.Encoding.PEM))
    if not ident.exists(): atomic(ident,uuid.uuid4().hex.encode())
    c=x509.load_pem_x509_certificate(cert.read_bytes())
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert,key)
    return context,c.fingerprint(hashes.SHA256()).hex(),ident.read_text()

class WindowsMouse:
    """Mouse only. Do not inject keyboard or elevate across the secure desktop."""
    def __init__(self): self.api=ctypes.windll.user32; self.held=set()
    def send(self, flags, dx=0, dy=0, wheel=0):
        # standard INPUT layout, native pointer alignment
        from ctypes import wintypes
        class MI(ctypes.Structure):
            _fields_=[("dx",wintypes.LONG),("dy",wintypes.LONG),("data",wintypes.DWORD),
                      ("flags",wintypes.DWORD),("time",wintypes.DWORD),("extra",ctypes.c_size_t)]
        class U(ctypes.Union): _fields_=[("mi",MI)]
        class INPUT(ctypes.Structure): _anonymous_=("u",); _fields_=[("type",wintypes.DWORD),("u",U)]
        ev=INPUT(0,U(mi=MI(dx,dy,wheel & 0xffffffff,flags,0,0)))
        return self.api.SendInput(1,ctypes.byref(ev),ctypes.sizeof(ev))==1
    def event(self,m):
        op=m["op"]
        if op=="move": self.send(1,m["dx"],m["dy"])
        elif op=="scroll": self.send(0x800, wheel=m["dy"]*120)
        elif op=="click":
            for flag in ((2,4) if m["button"]=="left" else (8,16)): self.send(flag)
        elif op=="down":
            if m["button"] not in self.held:
                if self.send(2 if m["button"]=="left" else 8): self.held.add(m["button"])
        elif op=="up":
            self.send(4 if m["button"]=="left" else 16); self.held.discard(m["button"])
    def release(self):
        for b in self.held.copy(): self.event({"op":"up","button":b})

def validate(m):
    if not isinstance(m,dict): return False
    op=m.get("op")
    def ints(k, lim): return type(m.get(k)) is int and abs(m[k])<=lim
    return ((op=="move" and set(m)=={"op","dx","dy"} and ints("dx",400) and ints("dy",400))
        or (op=="scroll" and set(m)=={"op","dy"} and ints("dy",4))
        or (op in {"click","down","up"} and set(m)=={"op","button"} and m.get("button") in {"left","right"})
        or m=={"op":"ping"})

class Receiver:
    def __init__(self,folder,mouse,port=PORT):
        self.folder=folder; self.mouse=mouse; self.port=port
        self.ctx,self.fingerprint,self.host_id=identity(folder)
        self.token_file=folder/"paired.sha256"
        self.paired=self.token_file.read_text().strip() if self.token_file.exists() else ""
        self.secret=""; self.expires=0; self.lock=threading.RLock()
        self.active=None; self.slots=threading.BoundedSemaphore(4)
        self.stopping=threading.Event(); self.sock=None; self.discovery_status="Buscando red privada…"
    def new_pair(self):
        addresses = lan_addresses()
        with self.lock:
            self.secret=secrets.token_urlsafe(32); self.expires=time.monotonic()+300
            return pair_url(self.host_id, self.fingerprint, self.secret, addresses, self.port)
    def revoke(self):
        with self.lock:
            self.paired=""; self.secret=""; self.expires=0
            self.token_file.unlink(missing_ok=True)
            if self.active:
                self.active.shutdown(socket.SHUT_RDWR)
    def reply(self,conn,m): conn.sendall(json.dumps(m,separators=(",",":")).encode()+b"\n")
    def read(self,f):
        line=f.readline(1025)
        if not line or len(line)>1024 or not line.endswith(b"\n"): raise ValueError("invalid frame")
        return json.loads(line)
    def serve(self,raw,address):
        conn=None; controller=False
        try:
            raw.settimeout(5); conn=self.ctx.wrap_socket(raw,server_side=True)
            f=conn.makefile("rb"); first=self.read(f)
            if not isinstance(first,dict): return
            with self.lock:
                if self.active is not None: self.reply(conn,{"ok":False,"error":"busy"}); return
                if first.get("op")=="pair" and isinstance(first.get("secret"),str):
                    if not self.secret or time.monotonic()>self.expires or not hmac.compare_digest(first["secret"],self.secret):
                        self.reply(conn,{"ok":False,"error":"unpaired"}); return
                    token=secrets.token_urlsafe(40); hashed=digest(token)
                    atomic(self.token_file,hashed.encode()); self.paired=hashed; self.secret=""; self.expires=0
                    self.reply(conn,{"ok":True,"token":token})
                elif first.get("op")=="auth" and isinstance(first.get("token"),str):
                    if not self.paired or not hmac.compare_digest(digest(first["token"]),self.paired):
                        self.reply(conn,{"ok":False,"error":"unpaired"}); return
                    self.reply(conn,{"ok":True})
                else: return
                controller=True; self.active=conn
            conn.settimeout(3)
            window=time.monotonic(); count=0
            while not self.stopping.is_set():
                m=self.read(f)
                if not validate(m): return
                now=time.monotonic()
                if now-window>=1: window=now; count=0
                count+=1
                if count>240: return
                if m["op"]=="ping": self.reply(conn,{"ok":True}); continue
                self.mouse.event(m)
        except (OSError,ValueError,TypeError,ssl.SSLError): pass
        finally:
            # Release held buttons only for the active controller.
            with self.lock:
                if controller and self.active is conn: self.mouse.release(); self.active=None
            try: (conn or raw).close()
            except OSError: pass
            self.slots.release()
    def bind(self):
        if self.sock is not None: return
        self.sock=socket.socket()
        if os.name=="nt" and hasattr(socket,"SO_EXCLUSIVEADDRUSE"):
            self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        self.sock.bind(("0.0.0.0",self.port)); self.port=self.sock.getsockname()[1]
        self.sock.listen(4); self.sock.settimeout(.5)
    def start(self):
        self.bind()
        while not self.stopping.is_set():
            try: c,a=self.sock.accept()
            except socket.timeout: continue
            except OSError: break
            if not local(a[0]) or not self.slots.acquire(False): c.close(); continue
            threading.Thread(target=self.serve,args=(c,a),daemon=True).start()
        self.sock.close()
    def stop(self):
        self.stopping.set()
        with self.lock:
            if self.active:
                try: self.active.shutdown(socket.SHUT_RDWR)
                except OSError: pass
        if self.sock: self.sock.close()

def advertise(r):
    # Startup may precede Wi-Fi; keep listener/UI alive and refresh when IPs change.
    from zeroconf import Zeroconf, ServiceInfo, IPVersion
    z=None; info=None; last=[]
    def cleanup():
        nonlocal z,info
        if z:
            try:
                if info: z.unregister_service(info)
            finally: z.close()
        z=None;info=None
    try:
        while not r.stopping.is_set():
            try:
                addrs=lan_addresses()
                if addrs!=last or (addrs and z is None):
                    cleanup();last=addrs
                    if addrs:
                        z=Zeroconf(ip_version=IPVersion.V4Only)
                        info=ServiceInfo(SERVICE, f"BloomPad-{r.host_id[:10]}.{SERVICE}",
                            addresses=[socket.inet_aton(x) for x in addrs],port=r.port,
                            properties={"id":r.host_id},server=f"bloompad-{r.host_id[:10]}.local.")
                        z.register_service(info)
                r.discovery_status="Bonjour listo" if z else "Esperando red Wi-Fi/LAN privada…"
            except Exception:
                cleanup();last=[];r.discovery_status="Bonjour no disponible; QR por IP local sigue habilitado"
            r.stopping.wait(4)
    finally: cleanup()

def startup(enable):
    import winreg
    run=r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,run,0,winreg.KEY_SET_VALUE) as k:
        if enable:
            import subprocess
            cmd=[sys.executable] if getattr(sys,"frozen",False) else [sys.executable,str(Path(__file__).resolve())]
            winreg.SetValueEx(k,"BloomPad",0,winreg.REG_SZ,subprocess.list2cmdline(cmd))
        else:
            try: winreg.DeleteValue(k,"BloomPad")
            except FileNotFoundError: pass

def gui(r):
    import tkinter as tk
    from PIL import ImageTk, Image
    import qrcode
    root=tk.Tk(); root.title("BloomPad 0.1.1"); root.geometry("410x520")
    root.configure(bg="#111827"); title=tk.Label(root,text="BloomPad",font=("Segoe UI",24,"bold"),bg="#111827",fg="#A5F3FC"); title.pack(pady=12)
    label=tk.Label(root,text="Iniciando…",bg="#111827",fg="white",font=("Segoe UI",10),wraplength=380); label.pack()
    addresses=tk.Label(root,text="",bg="#111827",fg="#A5F3FC",font=("Segoe UI",9),wraplength=380); addresses.pack()
    image=tk.Label(root,bg="#fff"); image.pack(pady=12)
    options=tk.Frame(root,bg="#111827");options.pack()
    def pair():
        uri=r.new_pair(); photo=ImageTk.PhotoImage(qrcode.make(uri).resize((300,300), Image.Resampling.NEAREST))
        image.configure(image=photo); image.image=photo
        label.configure(text="Escanea una sola vez (QR válido 5 min)")
    def revoke():
        try: r.revoke()
        except OSError: pass
        image.configure(image=""); label.configure(text="Vinculación eliminada")
    def status():
        ips=lan_addresses()
        addresses.configure(text="IP local: " + ", ".join(ips) if ips else "Sin IPv4 privada disponible")
        if r.active: label.configure(text="iPhone conectado")
        elif r.paired: label.configure(text="Esperando iPhone vinculado… · "+r.discovery_status)
        elif r.secret and time.monotonic()>r.expires: label.configure(text="QR vencido: pulsa Vincular iPhone")
        elif not r.secret: label.configure(text=r.discovery_status+" · Pulsa Vincular iPhone")
        root.after(1000,status)
    tk.Button(options,text="Vincular iPhone",command=pair).grid(row=0,column=0,padx=3,pady=3)
    tk.Button(options,text="Olvidar iPhone",command=revoke).grid(row=0,column=1,padx=3,pady=3)
    tk.Button(options,text="Iniciar con Windows",command=lambda: startup(True)).grid(row=1,column=0,padx=3,pady=3)
    tk.Button(options,text="Desactivar inicio",command=lambda: startup(False)).grid(row=1,column=1,padx=3,pady=3)
    def end(): r.stop(); root.destroy()
    root.protocol("WM_DELETE_WINDOW",end); root.after(1000,status); root.mainloop()

def main():
    if os.name!="nt": raise SystemExit("El receptor gráfico requiere Windows.")
    folder=Path(os.environ["LOCALAPPDATA"])/"BloomPad"
    r=Receiver(folder,WindowsMouse()); r.bind(); thread=threading.Thread(target=r.start,daemon=True);thread.start()
    threading.Thread(target=advertise,args=(r,),daemon=True).start()
    try: gui(r)
    finally: r.stop()

if __name__=="__main__": main()
