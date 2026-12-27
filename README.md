# BloomPad 0.1.1 — prototipo

Receptor Windows + touchpad nativo para iPhone. Un solo emparejamiento; detección Bonjour y conexión directa cifrada por IP privada como respaldo. Esto es **código de trabajo**, no una IPA ni un EXE verificados en los dispositivos.

## Windows
1. Instala Python 3 para Windows (https://www.python.org/downloads/windows/) si no lo tienes.
2. Ejecuta `Windows/Instalar-y-abrir.cmd`. Crea un entorno virtual e instala cryptography, zeroconf y qrcode. No solicita privilegios de administrador.
3. En Windows Defender Firewall permite la aplicación solo en redes privadas donde confías en los demás dispositivos. Mantén cerradas las redes públicas; no redirijas el puerto al internet.
4. Si quieres que se abra al iniciar sesión, pulsa **Iniciar con Windows**. Se registra en el inicio del usuario actual (sin servicio administrativo); para revocarlo pulsa Desactivar inicio.
5. Pulsa **Vincular iPhone** para mostrar el QR efímero. El PC tiene que estar desbloqueado y con el receptor abierto.
6. **Olvidar iPhone** invalida su vínculo y desconecta la sesión. Cerrar la ventana detiene el receptor.

## iPhone
Proyecto SwiftUI para iOS 16+. En una Mac con Xcode y XcodeGen: ejecutar `xcodegen generate` en iOS/, abrir BloomPad.xcodeproj, elegir tu equipo de firma y compilar. Los archivos iOS no se probaron ni compilaron en el entorno Linux.
En el iPhone permite Red local; escanea el QR de Windows desde la cámara dentro de BloomPad y confirma. El QR 0.1.1 contiene también las IPv4 privadas de Windows y su puerto; actualiza ambos lados. Al volver a abrir el touchpad buscará automáticamente la PC conocida. Si la IP cambia y Bonjour no está disponible, pulsa Cambiar IP e introduce la que muestra el receptor: el certificado y el token originales siguen siendo obligatorios. Los móviles pueden recibir un permiso de cámara solo para el QR. No requiere un servidor externo, nube, ni otra cuenta. La conexión directa no concede permisos de red: Red local sigue siendo necesario. En BloomBox, se puede probar IP directa aunque su app anfitriona no tenga declarado el servicio Bonjour específico.

Controles: un dedo mueve, toque clic, dos dedos desplazan, toque de dos dedos clic derecho, pulsación larga y movimiento arrastra. Botones explícitos de clic y sensibilidad. La aplicación desconecta al pasar a segundo plano y se reconecta al volver.

## Seguridad del prototipo
- TLS con pin SHA-256 de certificado entregado por el QR local; validación de certificado antes de enviar el secreto.
- Secreto de primera vinculación aleatorio, de un solo uso y con caducidad de 5 minutos. El token posterior se guarda en Keychain del iPhone y solo como hash en Windows; la identidad persistente del PC se guarda en su perfil local.
- Un solo controlador activo. Rechazo de órdenes que no sean del puntero, límite de mensajes y tamaño, y liberación de botones al terminar la sesión. No teclado, shell, transferencia de archivos ni capturas de pantalla. No escalamiento de privilegios.
- Tráfico por redes IPv4 privadas; el receptor no se anuncia fuera de la red local. Protege la carpeta LocalAppData/BloomPad y no publiques capturas del QR. No confía en el nombre/IP de Bonjour para autorización.
- No diseñado para controlar UAC, inicio de sesión seguro, programas elevados o dispositivos ajenos. No se conecta por Internet. El tráfico local requiere Wi-Fi/Ethernet en la misma red, sin aislamiento entre clientes.

## Validación
`python -m unittest discover -s Tests -v`: usa TLS real sobre loopback y ratón simulado. Comprueba secreto incorrecto, vinculación de un uso, pin, token almacenado como hash, conexión simultánea rechazada, movimiento/clic, rechazo de teclado y límites, liberación de arrastre, reconexión, revocación y persistencia de identidad. También valida el QR con IPv4 privada, puerto y rechazo de direcciones públicas/loopback. No prueba ni ejecuta SendInput en Windows, Bonjour entre dispositivos ni SDK de iOS.

Siguiente paso: compilar EXE e IPA 0.1.1 y probar en Windows + iPhone, con y sin Bonjour (siempre con permiso Red local), incluyendo dentro de BloomBox. Probar reinicio de PC, cambio de IP, clic/scroll/arrastre, QR caducado y firewall privado.
