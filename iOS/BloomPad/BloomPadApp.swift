import SwiftUI
import UIKit
import Network
import Security
import CryptoKit
import AVFoundation

struct Identity: Codable {
    let id: String
    let pin: String
    let token: String
}

enum PairStore {
    static let service = "org.bloompad.local"
    static func load() -> Identity? {
        let query: [String: Any] = [kSecClass as String:kSecClassGenericPassword,
            kSecAttrService as String:service, kSecAttrAccount as String:"pc",
            kSecReturnData as String:true,kSecMatchLimit as String:kSecMatchLimitOne]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary,&result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(Identity.self,from:data)
    }
    static func save(_ identity: Identity) -> Bool {
        guard let data = try? JSONEncoder().encode(identity) else { return false }
        let base: [String: Any] = [kSecClass as String:kSecClassGenericPassword,
            kSecAttrService as String:service,kSecAttrAccount as String:"pc"]
        let values: [String: Any] = [kSecValueData as String:data]
        let status = SecItemUpdate(base as CFDictionary,values as CFDictionary)
        if status == errSecSuccess { return true }
        if status != errSecItemNotFound { return false }
        var add = base; add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(add as CFDictionary,nil) == errSecSuccess
    }
    static func clear() {
        SecItemDelete([kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:service,
                       kSecAttrAccount as String:"pc"] as CFDictionary)
    }
}

@MainActor final class PadLink: ObservableObject {
    @Published var status = "Buscando PC…"
    @Published var ready = false
    @Published var sensitivity = 1.5
    @Published var remembered = PairStore.load() != nil
    @Published var proposed: URL?
    private var stored = PairStore.load()
    private var pending: (id: String,pin: String,secret: String)?
    private var browser: NWBrowser?
    private var connection: NWConnection?
    private var endpoints = [NWBrowser.Result]()
    private var buffer = Data()
    private var pulse: Timer?
    private var generation = UUID()
    private let queue = DispatchQueue(label:"BloomPad.network")
    private var active = false
    private var authenticated = false
    private var retry: Task<Void,Never>?
    private var lastPong = Date.distantPast

    func start() {
        guard !active else { return }
        active = true
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = false
        let b = NWBrowser(for:.bonjour(type:"_bloompad._tcp",domain:"local."),using:parameters)
        browser = b
        b.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in
                guard let self, self.browser === b else { return }
                if case .failed = state { self.status = "Revisa el permiso de Red local" }
            }
        }
        b.browseResultsChangedHandler = { [weak self] results,_ in
            Task { @MainActor in
                guard let self, self.browser === b else { return }
                self.endpoints = Array(results); self.connectIfPossible()
            }
        }
        b.start(queue:queue)
        status = stored == nil ? "Escanea el QR de tu PC" : "Buscando tu PC…"
        connectIfPossible()
    }
    func stop() {
        active = false; retry?.cancel(); retry=nil
        browser?.cancel(); browser=nil; endpoints=[]
        disconnect(); status = "Desconectado"
    }
    func receivePairURL(_ url: URL) {
        guard url.scheme == "bloompad",url.host == "pair" else { return }
        proposed = url
    }
    func acceptPair() {
        guard let url=proposed,let c=URLComponents(url:url,resolvingAgainstBaseURL:false),
              let q=c.queryItems,q.count==3,
              let id=q.first(where:{$0.name=="id"})?.value,
              let pin=q.first(where:{$0.name=="pin"})?.value,
              let secret=q.first(where:{$0.name=="secret"})?.value,
              id.range(of:"^[a-f0-9]{32}$",options:.regularExpression) != nil,
              pin.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil,
              secret.range(of:"^[A-Za-z0-9_-]{40,64}$",options:.regularExpression) != nil
        else { proposed=nil; status="QR inválido"; return }
        proposed=nil; pending=(id,pin,secret)
        disconnect(); status="Vinculando…"; connectIfPossible()
    }
    func forget() {
        disconnect(); retry?.cancel(); retry=nil
        PairStore.clear(); stored=nil; pending=nil; remembered=false
        status="Escanea el QR de tu PC"
    }
    private func connectIfPossible() {
        guard active,connection == nil,let id=pending?.id ?? stored?.id,
              let pin=pending?.pin ?? stored?.pin else { return }
        let serviceName = "BloomPad-" + String(id.prefix(10))
        guard let endpoint=endpoints.first(where:{
            if case .service(let name,_,_,_) = $0.endpoint { return name == String(serviceName) }
            return false
        })?.endpoint else { status="Buscando tu PC…"; return }
        generation=UUID(); let gen=generation
        let tls=NWProtocolTLS.Options()
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions,.TLSv12)
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions,{ _, trust, done in
            let ref=sec_trust_copy_ref(trust).takeRetainedValue()
            guard let chain=SecTrustCopyCertificateChain(ref) as? [SecCertificate],let leaf=chain.first else { done(false); return }
            let actual=SHA256.hash(data:SecCertificateCopyData(leaf) as Data).map{String(format:"%02x",$0)}.joined()
            done(actual==pin)
        },queue)
        let p=NWParameters(tls:tls,tcp:NWProtocolTCP.Options())
        p.includePeerToPeer=false
        let conn=NWConnection(to:endpoint,using:p); connection=conn
        conn.stateUpdateHandler={ [weak self] state in
            Task { @MainActor in
                guard let self,self.generation==gen else { return }
                switch state {
                case .ready:
                    self.status="Autenticando…"
                    self.receive(gen)
                    if let pair=self.pending { self.sendRaw(["op":"pair","secret":pair.secret]) }
                    else if let saved=self.stored { self.sendRaw(["op":"auth","token":saved.token]) }
                case .failed, .cancelled: self.scheduleRetry(gen)
                case .waiting: self.status="Esperando conexión…"
                default: break
                }
            }
        }
        conn.start(queue:queue)
        // A failed/stalled handshake cannot leave the UI half connected indefinitely.
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds:8_000_000_000)
            guard let self,self.generation==gen,!self.authenticated else { return }
            self.scheduleRetry(gen)
        }
    }
    private func sendRaw(_ data: [String:Any]) {
        guard let conn=connection,let encoded=try? JSONSerialization.data(withJSONObject:data),encoded.count<1024 else { return }
        let gen=generation
        conn.send(content:encoded+Data([10]),completion:.contentProcessed{ [weak self] err in
            if err != nil { Task { @MainActor in self?.scheduleRetry(gen) } }
        })
    }
    private func receive(_ gen: UUID) {
        connection?.receive(minimumIncompleteLength:1,maximumLength:1024){ [weak self] data,_,complete,error in
            Task { @MainActor in
                guard let self,self.generation==gen else { return }
                if let data {
                    self.buffer.append(data)
                    if self.buffer.count>4096 { self.scheduleRetry(gen); return }
                    while let i=self.buffer.firstIndex(of:10) {
                        let line=Data(self.buffer[..<i]); self.buffer.removeSubrange(...i)
                        guard let m=(try? JSONSerialization.jsonObject(with:line)) as? [String:Any] else {
                            self.scheduleRetry(gen);return
                        }
                        self.handle(m)
                        if self.generation != gen { return }
                    }
                }
                if complete || error != nil { self.scheduleRetry(gen) } else { self.receive(gen) }
            }
        }
    }
    private func handle(_ m:[String:Any]) {
        guard m["ok"] as? Bool == true else {
            pending=nil
            disconnect()
            status="PC ocupada o vinculación revocada. Escanea de nuevo si es necesario."
            return
        }
        if authenticated { lastPong=Date();return }
        if let pair=pending {
            guard let token=m["token"] as? String,token.count>=40 else { disconnect();return }
            let identity=Identity(id:pair.id,pin:pair.pin,token:token)
            guard PairStore.save(identity) else { disconnect(); status="No se pudo guardar la vinculación";return }
            stored=identity; remembered=true; pending=nil
        }
        authenticated=true; ready=true; lastPong=Date();status="Conectado"
        pulse?.invalidate()
        pulse=Timer.scheduledTimer(withTimeInterval:1,repeats:true){ [weak self] _ in
            Task { @MainActor in
                guard let self,self.ready else { return }
                if Date().timeIntervalSince(self.lastPong)>5 { self.scheduleRetry(self.generation);return }
                self.sendRaw(["op":"ping"])
            }
        }
    }
    private func disconnect() {
        generation=UUID(); pulse?.invalidate();pulse=nil
        connection?.cancel();connection=nil;buffer=Data();ready=false;authenticated=false
    }
    private func scheduleRetry(_ gen:UUID) {
        guard generation==gen else { return }
        disconnect(); status="Reconectando…"; retry?.cancel()
        retry=Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds:1_500_000_000)
            guard !Task.isCancelled,let self,self.active else { return }
            self.connectIfPossible()
        }
    }
    func move(_ x:CGFloat,_ y:CGFloat) {
        guard ready else { return }
        let dx=max(-400,min(400,Int((Double(x)*sensitivity).rounded())))
        let dy=max(-400,min(400,Int((Double(y)*sensitivity).rounded())))
        if dx != 0 || dy != 0 { sendRaw(["op":"move","dx":dx,"dy":dy]) }
    }
    func scroll(_ y:Int) { guard ready,y != 0 else { return };sendRaw(["op":"scroll","dy":max(-4,min(4,y))]) }
    func button(_ b:String,_ action:String="click") {
        guard ready else { return };sendRaw(["op":action,"button":b])
        if action=="click" { UIImpactFeedbackGenerator(style:.light).impactOccurred() }
    }
}

struct TouchSurface:UIViewRepresentable {
    var link:PadLink
    func makeCoordinator()->Coordinator { Coordinator(link) }
    func makeUIView(context:Context)->UIView {
        let view=UIView(); view.backgroundColor = .clear; view.isMultipleTouchEnabled=true
        let c=context.coordinator
        let pan=UIPanGestureRecognizer(target:c,action:#selector(Coordinator.pan(_:))); pan.minimumNumberOfTouches=1;pan.maximumNumberOfTouches=1
        let scroll=UIPanGestureRecognizer(target:c,action:#selector(Coordinator.scroll(_:)));scroll.minimumNumberOfTouches=2;scroll.maximumNumberOfTouches=2
        let tap=UITapGestureRecognizer(target:c,action:#selector(Coordinator.tap(_:)))
        let right=UITapGestureRecognizer(target:c,action:#selector(Coordinator.right(_:)));right.numberOfTouchesRequired=2
        let drag=UILongPressGestureRecognizer(target:c,action:#selector(Coordinator.drag(_:)));drag.minimumPressDuration=0.35;drag.allowableMovement=12
        pan.require(toFail:drag)
        for g in [pan,scroll,tap,right,drag] { view.addGestureRecognizer(g) }
        return view
    }
    func updateUIView(_ uiView:UIView,context:Context) { uiView.isUserInteractionEnabled=link.ready }
    @MainActor final class Coordinator:NSObject {
        let link:PadLink;var last:CGPoint?;var scrollRemainder:CGFloat=0
        init(_ link:PadLink){ self.link=link }
        @objc func pan(_ g:UIPanGestureRecognizer){
            let d=g.translation(in:g.view);link.move(d.x,d.y);g.setTranslation(.zero,in:g.view)
        }
        @objc func scroll(_ g:UIPanGestureRecognizer){
            if g.state == .began { scrollRemainder=0 }
            scrollRemainder += g.translation(in:g.view).y;g.setTranslation(.zero,in:g.view)
            let n=Int(scrollRemainder/12);if n != 0 { let clamped=max(-4,min(4,n));link.scroll(clamped);scrollRemainder-=CGFloat(clamped*12) }
        }
        @objc func tap(_ g:UITapGestureRecognizer){ if g.state == .ended { link.button("left") } }
        @objc func right(_ g:UITapGestureRecognizer){ if g.state == .ended { link.button("right") } }
        @objc func drag(_ g:UILongPressGestureRecognizer){
            let p=g.location(in:g.view)
            if g.state == .began { last=p;link.button("left","down") }
            else if g.state == .changed,let old=last { link.move(p.x-old.x,p.y-old.y);last=p }
            else if g.state == .ended || g.state == .cancelled || g.state == .failed { last=nil;link.button("left","up") }
        }
    }
}

struct PairScanner:UIViewControllerRepresentable {
    var found:(URL)->Void
    var failure:(String)->Void
    func makeUIViewController(context:Context)->ScanController {
        let c=ScanController()
        c.found=found;c.failure=failure
        return c
    }
    func updateUIViewController(_ uiViewController:ScanController,context:Context){}
    final class ScanController:UIViewController,AVCaptureMetadataOutputObjectsDelegate {
        let session=AVCaptureSession()
        var found:((URL)->Void)?
        var failure:((String)->Void)?
        var preview:AVCaptureVideoPreviewLayer?
        var done=false
        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            AVCaptureDevice.requestAccess(for:.video){ [weak self] allowed in
                DispatchQueue.main.async {
                    guard let self else { return }
                    if allowed { self.configure() } else { self.failure?("Permite el acceso a la cámara para escanear el QR.") }
                }
            }
        }
        func configure() {
            guard !done,let device=AVCaptureDevice.default(for:.video),
                  let input=try? AVCaptureDeviceInput(device:device),session.canAddInput(input)
            else { failure?("Cámara no disponible");return }
            session.addInput(input)
            let output=AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { failure?("Escáner no disponible");return }
            session.addOutput(output);output.setMetadataObjectsDelegate(self,queue:.main)
            guard output.availableMetadataObjectTypes.contains(.qr) else { failure?("QR no disponible");return }
            output.metadataObjectTypes=[.qr]
            let layer=AVCaptureVideoPreviewLayer(session:session);layer.videoGravity = .resizeAspectFill
            layer.frame=view.bounds;view.layer.addSublayer(layer);preview=layer
            DispatchQueue.global(qos:.userInitiated).async { [session] in session.startRunning() }
        }
        override func viewDidLayoutSubviews(){super.viewDidLayoutSubviews();preview?.frame=view.bounds}
        func metadataOutput(_ output:AVCaptureMetadataOutput,didOutput objects:[AVMetadataObject],from connection:AVCaptureConnection) {
            guard !done,let object=objects.first as? AVMetadataMachineReadableCodeObject,
                  let value=object.stringValue,let url=URL(string:value),url.scheme=="bloompad",url.host=="pair"
            else {return}
            done=true;session.stopRunning();found?(url)
        }
        override func viewWillDisappear(_ animated:Bool){super.viewWillDisappear(animated);done=true;if session.isRunning {session.stopRunning()}}
    }
}

struct PadView:View {
    @StateObject private var link=PadLink()
    @State private var scanning=false
    @Environment(\.scenePhase) var phase
    var body:some View {
        VStack(spacing:18){
            HStack {
                VStack(alignment:.leading){ Text("BloomPad").font(.system(size:34,weight:.bold,design:.rounded))
                    Label(link.status,systemImage:link.ready ? "checkmark.circle.fill":"wifi").font(.subheadline).foregroundStyle(link.ready ? .green:.secondary) }
                Spacer(); if link.remembered { Button("Olvidar",role:.destructive){link.forget()} }
            }
            ZStack {
                RoundedRectangle(cornerRadius:30).fill(.ultraThinMaterial)
                if !link.ready { VStack(spacing:12){ Image(systemName:"qrcode.viewfinder").font(.system(size:40));Text("Vincula tu PC una vez").font(.headline);Text("Pulsa Escanear QR y apunta al código de BloomPad en Windows.").multilineTextAlignment(.center).font(.subheadline).foregroundStyle(.secondary) }.padding(26) }
                else { Image(systemName:"hand.draw").font(.system(size:36)).foregroundStyle(.secondary.opacity(0.35)) }
                TouchSurface(link:link).accessibilityLabel("Área táctil del mouse")
            }
            if !link.ready { Button {scanning=true} label:{Label("Escanear QR",systemImage:"qrcode.viewfinder")} .buttonStyle(.borderedProminent) }
            HStack {
                Button {link.button("left")} label:{Label("Izquierdo",systemImage:"cursorarrow.click").frame(maxWidth:.infinity,minHeight:46)}
                Button {link.button("right")} label:{Label("Derecho",systemImage:"cursorarrow.click.2").frame(maxWidth:.infinity,minHeight:46)}
            }.buttonStyle(.borderedProminent).tint(.indigo).disabled(!link.ready)
            HStack { Image(systemName:"tortoise");Slider(value:$link.sensitivity,in:0.5...3);Image(systemName:"hare") }.foregroundStyle(.secondary)
            Text("Un dedo · cursor    •    Dos dedos · scroll    •    Mantén pulsado · arrastra").font(.caption).multilineTextAlignment(.center).foregroundStyle(.secondary)
        }
        .padding(20).onAppear{link.start()}.onChange(of:phase){value in if value == .active {link.start()} else {link.stop()} }
        .onOpenURL{link.receivePairURL($0)}
        .sheet(isPresented:$scanning){
            VStack { HStack{Text("Vincular PC").font(.headline);Spacer();Button("Cerrar"){scanning=false}}.padding();PairScanner(found:{url in scanning=false;DispatchQueue.main.asyncAfter(deadline:.now()+0.35){link.receivePairURL(url)}},failure:{message in scanning=false;link.status=message}) }
        }
        .alert("Vincular esta PC",isPresented:Binding(get:{link.proposed != nil},set:{if !$0 {link.proposed=nil}})){
            Button("Vincular"){link.acceptPair()}
            Button("Cancelar",role:.cancel){link.proposed=nil}
        } message:{Text("Solo acepta el QR mostrado por tu propia PC.")}
    }
}

@main struct BloomPadApp: App {
    var body:some Scene { WindowGroup { PadView() } }
}
