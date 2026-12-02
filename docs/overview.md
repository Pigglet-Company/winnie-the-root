# Winnie: visión general del proyecto

Esta guía es para alguien con pocos conocimientos técnicos que necesita entender el proyecto,
arrancarlo, saber qué debería ver y qué falta todavía. Los detalles técnicos están en
[README.md](../README.md), [RUN.md](RUN.md) y las guías de cada módulo.

> **Estado descrito:** `main` en `7d11de5` (W01–W04 y capturas como evidencia integradas), más las PR
> apiladas de W05 (cortes 1–3: contabilidad exacta por fuente, identidad por ocurrencia, estado de cada
> subida y pérdida del señuelo web declarada).
> Además, las PR apiladas del piloto IT: H01 (cortes 1–3) y H02 (cortes 1–5: identidad y revocación,
> gestión con MFA, perfil firmado, plugins aislados y contención exterior del sensor), H03 (cortes a–d),
> H04 (cortes a–d: contrato de plugin firmado y banner como segundo protocolo; bundle firmado con SBOM,
> licencias, procedencia, raíz offline y veto; actualización por anillos con vuelta automática, reversión
> sólo a versiones permitidas, fin de soporte y retirada; instalación sin red, imagen OCI, esquema de la
> consola, acta de restauración y guía de soporte offline) y H05 (instrumentación del piloto: preacuerdo,
> triage contrabalanceado con adjudicación ciega, mediciones con su incertidumbre, ejercicio PSIRT y acta de
> piloto; el piloto real y sus firmas son del cliente) y el cierre de H05 (expediente de entrega on-prem:
> alcance, derechos por activo, diferencias con el build pilotado y cuatro expedientes enlazados; la entrega
> sigue candidata hasta las aprobaciones del cliente y los responsables) y H06 (priorización asistida
> evaluada en local: snapshot del dataset sin fuga, comparación con la regla, sombra y vuelta a la regla; los
> datos reales, su autorización y la decisión de activar son del cliente) y H07-G (modalidad híbrida
> evaluada: expediente de modalidad, contrato de salida por tenant y monitor de salida; gestionado no se
> evalúa y la habilitación es del cliente) y H07-OT (perfil industrial separado y cerrado por defecto: sin
> expediente de emplazamiento firmado por el responsable OT ningún plugin industrial abre su puerto; el
> laboratorio real y la decisión son del cliente).
> Actualizado el 02-12-2026.
> Si este bloque no coincide con el último trabajo cerrado, la guía está desactualizada.

## 1. Qué es Winnie, en una frase

Winnie es un **honeypot**: una colección de servicios falsos (un servidor SSH, una intranet web,
FTP, MySQL, Redis…) que parecen reales y atraen a los atacantes. No protegen nada de valor.
Su trabajo es **registrar todo lo que intenta el atacante** y mostrarlo en un panel de control
para que una persona lo pueda analizar.

Piénsalo como una casa de muestra con cámaras: nadie vive allí y todo lo que se toca queda grabado.

## 2. Las tres piezas

```
  Atacante (o tú, haciendo pruebas)
        │
        ▼
 ┌──────────────────────┐   ┌──────────────────────┐
 │ A · Señuelos de red  │   │ B · Intranet web     │
 │ SSH, Telnet, FTP,    │   │ falsa (login, panel, │
 │ MySQL, Redis         │   │ buscador, subidas…)  │
 └──────────┬───────────┘   └──────────┬───────────┘
            │  cada interacción = una línea en un fichero de registro
            ▼                          ▼
 ┌─────────────────────────────────────────────────┐
 │ C · Pipeline: Vector lee y clasifica los         │
 │     registros → OpenSearch los guarda →          │
 │     Dashboards los muestra en gráficos           │
 └─────────────────────────────────────────────────┘
                       │
                       ▼
          Tú, en el navegador: http://localhost:5601
```

| Pieza | Carpeta | Qué hace | Tecnología |
|---|---|---|---|
| **A** | `modules/ssh-honeypot/` | Finge ser un servidor Linux con SSH/Telnet y otros servicios de red | Cowrie, OpenCanary |
| **B** | `modules/web-honeypot/` | Finge ser la intranet de una empresa con fallos de seguridad *simulados* | Python, FastAPI |
| **C** | `modules/pipeline/` | Recoge, clasifica (p. ej. «SQL injection») y visualiza los eventos | Vector, OpenSearch, Dashboards |

Cada pieza funciona y se prueba por separado. La raíz del repositorio las une.

### Mapa de carpetas

| Ruta | Para qué sirve |
|---|---|
| `scripts/` | Comprobar (`preflight.sh`), arrancar (`up.sh`), parar (`down.sh`) y preparar (`init.sh`) todo el sistema; `lib/contract.sh` reúne perfiles y puertos |
| `modules/<pieza>/` | Código, configuración Docker (`compose.yml`), pruebas y README de cada pieza |
| `docs/` | Documentación: esta guía, [RUN.md](RUN.md), [arquitectura](architecture.md), [calidad](quality.md), guías por módulo |
| `docs/design.md` | **Contrato de diseño**: manda sobre el alcance, el orden y lo que significa «terminado» |
| `docs/requisites.md`, `docs/investigation.md` | El diseño V2 detallado y la investigación que lo justifica |
| `tests/` | Pruebas de la raíz (comprueban los datos de ejemplo compartidos) |
| `.github/workflows/quality.yml` | La batería automática (CI) que GitHub ejecuta en cada cambio |
| `AGENTS.md` | Reglas para los agentes de IA que trabajan en el repo |

## 3. Cómo lanzarlo

**Necesitas:** Linux (o Docker Desktop en Mac/Windows), Docker con Compose v2, `python3`, `curl`
y unos 4 GB de RAM libres. En Linux, antes de arrancar ejecuta una vez
`sudo sysctl -w vm.max_map_count=262144` (OpenSearch lo exige).

> **Aviso de seguridad:** es un laboratorio. No lo publiques en Internet. Los señuelos registran
> contraseñas, comandos y ficheros del intruso a propósito: son pruebas del delito. Trátalos como datos
> sensibles y no pruebes esas contraseñas en ningún sitio.

Antes de arrancar puedes ejecutar `./scripts/preflight.sh synthetic` (o `full`): revisa programas,
memoria de OpenSearch y puertos **sin cambiar nada** y dice qué falta. `up.sh` lo ejecuta por ti y
se detiene si algo falla. Todo escucha solo en `localhost` (127.0.0.1) salvo que lo cambies en el
`.env` de un módulo (plantillas: `modules/*/.env.example`). Runbook detallado: [RUN.md](RUN.md).

### Opción 1 · Primera prueba: solo el panel con datos inventados

No arranca ningún señuelo, así que no hay nada expuesto.

```bash
./scripts/up.sh synthetic
./modules/pipeline/tests/e2e_check.sh        # comprobación automática de extremo a extremo
```

**Qué deberías ver:** Docker descarga imágenes y arranca los contenedores `pl-*`. Después abre
<http://localhost:5601/app/dashboards#/view/hp-dashboard>, elige «últimos 30 días» y deberías
ver gráficos con ataques ficticios por tipo y servicio. Cada arranque crea un lote nuevo en
`modules/pipeline/runs/synthetic/<ejecución>/` y lo guarda en volúmenes propios, separados de los
del perfil `full`. `e2e_check.sh` debe terminar sin errores: cuenta, fuente a fuente, las líneas
leídas, inválidas, ignoradas e indexadas de esa ejecución y exige que coincidan exactamente con su
manifiesto.

Si el panel queda vacío, mira `docker logs pl-vector`. En `main` sin la PR de W03 el clasificador
no compila y `pl-vector` no arranca.

### Opción 2 · Sistema completo

```bash
./scripts/down.sh synthetic   # primero para lo anterior
sudo modules/ssh-honeypot/scripts/egress-firewall.sh   # solo Linux; necesita permisos de administrador
./scripts/up.sh full
```

El sistema completo recibe ataques de verdad, así que antes de arrancar los señuelos `up.sh` comprueba
que no pueden **abrir conexiones hacia fuera**: ni a Internet, ni al ordenador que los aloja, ni entre
ellos. Si pueden, se para y te dice qué hacer. La segunda línea instala esas reglas, que solo cortan
lo que sale: los señuelos siguen respondiendo a quien se conecta. Si vienes de una versión anterior,
`init.sh` te pedirá antes `./scripts/migrate_honeylogs.sh`, que copia los registros antiguos sin
borrarlos ([detalle](lab-containment.md)).

| Quieres probar… | Haz esto | Qué debería pasar |
|---|---|---|
| SSH falso | `ssh -p 2222 root@127.0.0.1` (contraseña `root`) | Entras en una «máquina» falsa; tus comandos quedan registrados |
| Telnet falso | `telnet 127.0.0.1 2223` (admin / admin) | Igual que SSH |
| FTP / MySQL / Redis | puertos 2121 / 3307 / 6380 | El servicio responde y anota la conexión |
| Intranet web | <http://localhost:8080> | Ves una intranet corporativa; prueba `/login`, `/search?q=laura`, `/comment` |
| Panel | <http://localhost:5601> | Tus pruebas aparecen como eventos clasificados al cabo de unos segundos |

Para parar: `./scripts/down.sh` (conserva los datos) o `./scripts/down.sh full --purge`
(**borra** volúmenes, red y registros del proyecto). Si algo no se puede parar, `down.sh` lo dice
y termina con error.

### Probar sin Docker (lo que cualquier persona puede repetir)

```bash
python3 -m unittest discover -s tests          # pruebas de la raíz: 36 deben pasar
cd modules/web-honeypot && pip install -r requirements-dev.txt && python -m pytest -q
```

La suite web debe terminar en `69 passed, 1 xfailed` con las PR de W02. El `xfailed` es una
prueba que documenta a propósito una carencia conocida (ver §5).

## 4. Qué funciona hoy y cómo verlo

| Funcionalidad | Cómo verla | Estado |
|---|---|---|
| Comprobación previa: programas, `vm.max_map_count`, configuración efectiva y puertos ocupados, sin tocar nada | `./scripts/preflight.sh full` | Verificada sin Docker por pruebas (W01); con Docker real, en CI |
| Parada que informa de errores y limpieza que solo borra recursos etiquetados del proyecto | `./scripts/down.sh synthetic` | Verificada sin Docker por pruebas (W01); con Docker real, en CI |
| Señuelos SSH/Telnet/FTP/MySQL/Redis | Opción 2 y tabla de arriba | Arrancan y responden por SSH y FTP en CI con Docker (W04). Antes de W04, el FTP/MySQL/Redis falso (OpenCanary) no llegaba a arrancar. Telnet, MySQL y Redis no se prueban uno a uno |
| Intranet web falsa con 18 rutas (login, panel admin, buscador, `/ping`, subidas, ficheros «olvidados» como `/.env` o `/.git/config`) | <http://localhost:8080> o la suite web | Verificada por pruebas automáticas |
| Registro de cada petición web como una línea JSON con identificador único | `docker exec hp-web tail /logs/web/web.jsonl` | Verificado por pruebas (W02) |
| La IP del atacante se toma de la conexión real; cabeceras como `X-Forwarded-For` solo se aceptan si se activa `TRUST_PROXY` | Suite web | Verificado (W02) |
| `/comment` muestra el comentario **escapado** (inofensivo) por defecto; `COMMENT_REFLECT_RAW=true` activa el fallo XSS de laboratorio | Envía `<script>alert(1)</script>` en <http://localhost:8080/comment> | Verificado (W02) |
| Datos de ejemplo y panel con 19 objetos (gráficos, tablas, búsqueda guardada) | Opción 1 | El panel se regenera idéntico; con W03 los 6001 eventos de ejemplo se clasifican igual que en la última versión validada |
| Clasificación de ataques (SQLi, XSS, fuerza bruta…) con mapeo MITRE ATT&CK | Panel, campos `attack_type` y `rule.id` | Verificada con Vector 0.43.1, en local y en CI con Docker (W03): 44 casos, incluidos solapes y controles inocuos, y 6001 eventos de muestra iguales a la versión de referencia |
| Cada evento dice qué regla y qué versión lo clasificó; el hecho (un login, un comando Redis, una descarga) se guarda aparte de su interpretación ATT&CK | Campos `rule.version`, `rule.id`, `rule.matches` | Verificado (W03); se puede volver a la versión anterior con un comando ([guía](../modules/pipeline/README.md#reglas-versiones-y-vuelta-atrás)) |
| Cada línea de cada fuente tiene un destino contado: indexada, ignorada a propósito o inválida (cola de errores); si el almacén rechaza eventos, la pérdida por fuente se declara «desconocida» en vez de suponerla | `python3 modules/pipeline/tools/accounting.py table --metrics <métricas de pl-vector>` y `e2e_check.sh` | Verificado con Vector 0.43.1 en local y en CI sobre las 6815 líneas de muestra (W05 corte 1, en PR). El recuento contra OpenSearch real solo lo ejecuta `e2e_check.sh` en un arranque manual |
| Lo que el señuelo web no llega a escribir (cola llena, error de disco) queda contado en `web.loss.jsonl`, y tras una caída se declara de magnitud desconocida; cada subida dice si se guardó, solo se vio, se rechazó o expiró, y por qué | `accounting.py check --producer-losses <ruta>/web.loss.jsonl`; campo `file.disposition` en Dashboards | Verificado con los tests del módulo web y de `accounting.py` (W05 corte 3, en PR). No probado en un despliegue real bajo presión |
| Las comprobaciones internas de salud de los señuelos ya no aparecen como «escaneos» | Panel: menos `recon_scan` en un sistema parado | Verificado por pruebas (W03) |
| Mapa y países del atacante con la base gratuita DB-IP City Lite (hay que citar a DB-IP al mostrar los datos) | `modules/pipeline/scripts/download_geoip.sh` y reiniciar `pl-vector` | Verificado en local y en CI con Docker (W03); sin la base, el resto funciona igual |
| Un comando Redis aparece como «comando Redis», sin técnica MITRE: el señuelo solo lo imita y no prueba que se ejecutara nada | Panel: tipo `redis_command` | Verificado por pruebas (W03) |
| Cada señuelo guarda sus registros en su propio almacén; los demás no pueden leerlo, cambiarlo ni borrarlo, y Vector solo puede leer | `./scripts/volume_usage.sh` muestra cada almacén y su cuota | Verificado en CI con Docker y los usuarios reales de cada señuelo (W04) |
| Las contraseñas, comandos, sesiones y ficheros del intruso se guardan como pruebas: cada fichero queda con su huella (hash), se detecta si alguien lo cambia, se borra a los 90 días salvo que un caso lo bloquee y cada borrado queda anotado | `./scripts/evidence.py manifest` y `./scripts/evidence.py retention` | Verificado en CI con Docker, incluida una alteración provocada (W04) |
| Los señuelos no pueden abrir conexiones hacia Internet, hacia el ordenador que los aloja, hacia los metadatos de la nube ni entre ellos; si las reglas se instalan a medias, la salida queda cerrada | `./scripts/check_egress.sh` | Verificado en CI con Docker, incluido un fallo provocado a medias (W04). Es la prueba del laboratorio, no la de un sensor real (H02) |
| Piloto IT: un sensor sólo puede hablar con su buzón; la gestión se hace desde una API aparte con el login de la empresa y doble factor; cada cambio de configuración va firmado y se ve si el sensor lo aplicó; un servicio colgado no tumba a los demás; y hay un procedimiento para cortar un sensor desde fuera | [docs/it-containment.md](it-containment.md) y [acceptance/H02](../acceptance/H02/README.md) | Verificado por pruebas automáticas, con las reglas de red cargadas de verdad en una red de prueba (H02, en PR). Falta la prueba en la infraestructura real del piloto, que hace una persona |
| Piloto IT: un caso se abre con un corte fijo y enseña, con los mismos identificadores, la línea temporal (hora del sensor, hora de llegada y hora corregida con su margen), las conexiones y lo que se sabe de cada una al corte, los silencios del sensor con su aviso y su reanudación, y un grafo donde cada relación dice si se vio, se dedujo o la propone el analista. El analista deja su decisión justificada con pruebas del propio caso | [acceptance/H03](../acceptance/H03/README.md) y `it/case.py` | Verificado por pruebas automáticas con el caso de ejemplo DEMO-1 (H03a–d en PR). El original sólo lo abre quien tiene permiso y declara para qué, y queda anotado; el caso se exporta como paquete firmado por el custodio que caduca. Un tercero lo verifica sin el sistema con `it/verify.py` (0 sin reservas, 2 con salvedades, 1 fallo). Los datos caducan por plazo en todas las copias que controla el proveedor, el caso conserva la referencia de lo borrado y una restauración vuelve a aplicar los borrados antes de servir; falta la prueba con personas en la revisión |
| Piloto IT: se puede añadir un servicio falso nuevo (el primero es un «banner» que sólo saluda) sin tocar el núcleo del sensor, si viene firmado con la clave de distribución. Uno incompatible, alterado o que pide más de lo permitido no llega a abrir su puerto y aparece como «rechazado» con el motivo; parar el banner no afecta al HTTP | [acceptance/H04](../acceptance/H04/README.md) y `it/plugin.py` | Verificado por pruebas automáticas (H04a, en PR). Falta la prueba en dos máquinas limpias con un segundo operador, que hace una persona |
| Piloto IT: cada versión sale como un bundle firmado con la lista de todo lo que contiene (SBOM), de dónde sale (commit) y la decisión de licencia de cada componente. No sale si falta una decisión o una dependencia tiene una vulnerabilidad conocida, y una versión vetada o firmada con una clave revocada se rechaza | `it/release.py verify` y [acceptance/H04](../acceptance/H04/README.md) | Verificado por pruebas automáticas (H04b, en PR). Las decisiones de licencia están pendientes de sus responsables: hoy sólo puede salir como candidata |
| Piloto IT: una versión nueva se instala primero en un sensor canario y avanza por grupos si sigue sano; si no arranca, el sensor vuelve solo a la anterior sin perder lo que tenía pendiente de enviar. Sólo se puede volver a versiones permitidas (no vetadas, con soporte y compatibles con los datos), y al retirar un sensor se borran sus claves privadas | `it/update.py` y [acceptance/H04](../acceptance/H04/README.md) | Verificado por pruebas automáticas (H04c, en PR). Falta hacerlo en las dos máquinas limpias con un segundo operador, que hace una persona |
| Piloto IT: un cliente que no permite ninguna conexión al proveedor puede instalar y actualizar desde el bundle firmado, sin red, también como imagen de contenedor; una prueba automática cuenta lo que intenta salir durante instalación, error, investigación, exportación y actualización (cero). Restaurar una copia deja un acta y sólo se hace en una consola que entiende sus datos | [docs/it-offline-support.md](it-offline-support.md) y [acceptance/H04](../acceptance/H04/README.md) | Verificado por pruebas automáticas (H04d, en PR). Falta medirlo desde fuera con la WAN bloqueada en las dos máquinas limpias y restaurar con las claves propias del cliente, que hacen personas |
| Piloto IT: el piloto con un cliente se mide con herramientas del propio bundle. Se comprueba que el acuerdo previo está completo, se reparten los escenarios de triage entre logs y consola de forma equilibrada y sin que quien adjudica los resultados sepa cuál usó cada uno, y cada medida sale con su margen de error o como «pendiente» con cuántas observaciones más hacen falta. Los datos sintéticos o de fuera de las ventanas acordadas no cuentan, y los resultados sólo valen para ese cliente, perfil y topología. También se comprueba el ejercicio PSIRT (el ensayo del equipo de respuesta a vulnerabilidades) contra los plazos legales de 24 h y 72 h, y se redacta el acta: no permite promover la versión si falta algún dato | `python3 it/pilot.py …` ([acceptance/H05](../acceptance/H05/README.md)) | Verificado por pruebas (H05). El piloto real, el ensayo con el equipo real y las firmas son del cliente: pendientes |
| Entrega on-prem: antes de entregar la versión comercial se comprueba que el alcance está completo (sistemas y versiones soportados, objetivos de servicio, soporte, equipo de respuesta a vulnerabilidades, parches, avisos y fin de soporte), que cada pieza entregada tiene sus derechos cerrados y aprobados, qué cambió respecto de la versión probada en el piloto y qué pruebas hay que repetir. La entrega sólo queda aceptada cuando la versión entregada es la aceptada y están completos los expedientes de código, despliegue, piloto y aprobaciones; si no, sigue como candidata y dice qué falta y de quién depende. No promete aprendizaje automático, servicio gestionado ni OT | `python3 it/delivery.py …` ([acceptance/H05-cierre](../acceptance/H05-cierre/README.md), [guía](it-delivery.md)) | Verificado por pruebas (cierre H05). La entrega concreta, las pruebas en el cliente y las firmas: pendientes |
| Priorización asistida (opcional): con autorización del dueño de los datos, se construye una foto firmada de las sesiones de un tenant sin que se cuele información del futuro, y se comprueba si un modelo sencillo ordena la cola de revisión mejor que la regla visible en un periodo posterior y en un sensor que no vio. Si no mejora con confianza, falta muestra o falta permiso, la regla sigue; si mejora, pasa a «sombra» y sólo una persona lo activa. Vuelve solo a la regla si vence el permiso, cambian los datos o rinde peor. No predice ataques y no se entrega con el bundle | `python3 ml/dataset.py …`, `python3 ml/model.py …` ([acceptance/H06](../acceptance/H06/README.md), [guía](it-ml.md)) | Verificado por pruebas con datos generados (H06). Datos reales, autorización, K, coste y activación: pendientes |
| Modalidad híbrida (opcional): el on-prem dedicado sigue siendo la modalidad; la híbrida sólo se habilita con un expediente completo (necesidad, responsable, contrato de salida con campos, finalidad y destinos exactos, residencia, soporte, incidentes, borrado, revisión independiente y decisión). Lo que sale se limita al contrato y a su tenant, no sale nada si se revoca o cambia, y un monitor de salida externo comprueba lo que de verdad sale. Gestionado no se evalúa | `python3 modalities/hybrid.py …` ([acceptance/H07-G](../acceptance/H07-G/README.md), [guía](it-hybrid.md)) | Verificado por pruebas con datos generados (H07-G). Necesidad, contrato, medida real, revisión y decisión: pendientes |
| Perfil industrial (opcional): los plugins pensados para OT van separados de los IT y cerrados por defecto. Sin un expediente de emplazamiento (propietario, laboratorio, disponibilidad y seguridad funcional, ventana de cambio, límites de red, parada independiente, autorización del laboratorio) firmado por el responsable OT con su propia clave, ni el administrador consigue que abran su puerto; al cerrarse la ventana de cambio se paran. Un plugin industrial que declare proxy o control hacia el proceso se rechaza. La planta queda fuera | `python3 it/ot.py check …`, `sensor run --ot-key … --ot-dossier …` ([acceptance/H07-OT](../acceptance/H07-OT/README.md), [guía](it-ot.md)) | Verificado por pruebas automáticas en local (H07-OT). Laboratorio real, revisión OT y de seguridad funcional y decisión: pendientes |

## 5. Problemas conocidos del estado actual

| Problema | Qué notarás | Se arregla en |
|---|---|---|
| El instalador del VPS (`deploy/setup.sh`) no se ha ensayado en una máquina real | Puede fallar o dejar SSH/firewall a medias; úsalo solo en una máquina desechable | Ensayo autorizado en máquina desechable (pendiente) |
| No existe una lista de proxies autorizados (solo `TRUST_PROXY` sí/no) | Prueba `xfailed` en la suite web | Pendiente de decisión (diseño V2) |
| Las pruebas guardadas aún no tienen control de lectura: quien administra Docker en el servidor puede leerlas todas, y su huella no está firmada | Nadie queda registrado al leer una prueba | Pendiente: la custodia firmada llega con H03 ([detalle](lab-containment.md#capturas-como-evidencia)) |
| Las cuotas de espacio se anotan y se comprueban, pero el sistema no las impide | Un almacén puede pasarse de su cuota; `volume_usage.sh` lo avisa | Decidido así de momento; impedirlo exige preparar el disco del servidor como administrador |

## 6. Hacia dónde va

El contrato completo está en [design.md](design.md). Resumen:

| Etapa | Unidades | Qué aportará respecto a hoy |
|---|---|---|
| **Arranque fiable** | W01 ✔ | Un checkout limpio arranca con un comando, escucha solo en `localhost` por defecto, valida requisitos antes de empezar y `down.sh` informa de errores reales |
| **Web y reglas** | W02 ✔, W03 ✔ | Pruebas web en verde; clasificador que compila con casos positivos y negativos |
| **Contención** | W04 ✔ | Cada servicio escribe solo en su sitio, con cuotas; un señuelo comprometido no contamina a los demás |
| **Contabilidad** | W05 (cortes 1–3 en PR) | Recuentos exactos de eventos por fuente: se sabe si se perdió algo |
| **Entrega académica (TFM)** | W06 | Una segunda persona produce una interacción ficticia, la sigue hasta el panel y explica la clasificación y cualquier hueco |
| **Piloto en red IT** | H01 (cortes 1–3 en PR), H02 (cortes 1–5 en PR), H03 (cortes a–d en PR), H04 (cortes a–d en PR), H05 (instrumentación en PR; piloto con el cliente pendiente) | Sensores con identidad propia, consola para el SOC, exportaciones verificables offline, instalación y actualización firmadas, piloto con un cliente |
| **Producto comercial** | Cierre H05 (expediente de entrega en PR; entrega y aceptación con el cliente pendientes) | Versión on-prem soportada que un cliente puede instalar, operar, actualizar y retirar |
| **Opcionales** | H06 (herramientas de evaluación en PR; datos reales y activación pendientes del cliente), H07-G (híbrido evaluado en PR; gestionado no; habilitación pendiente del cliente), H07-OT (puerta en PR; laboratorio y decisión pendientes del cliente) | Analítica con ML y modalidades gestionada/híbrida/OT, cada una con su propia puerta de aprobación |

## 7. Consejos para trabajar en el proyecto

- **Qué es «verdad»:** el código y lo que se ha **ejecutado**. Si un documento dice que algo
  funciona pero no hay prueba ejecutada, trátalo como «no verificado».
- **Orden de autoridad:** `docs/design.md` → `docs/requisites.md` (V2) → resto de documentación.
- **Cada cambio va en su propia rama y PR**; nadie sube directamente a `main`. CI
  (`.github/workflows/quality.yml`) tiene que estar en verde antes de integrar.
- **Cada pieza se prueba sola:** `modules/web-honeypot` (pytest), `modules/pipeline`
  (`tests/run_vector_tests.sh`, `tests/e2e_check.sh`), `modules/ssh-honeypot` (`tests/smoke_ssh.sh`,
  necesita `sshpass` y `jq`).
- **Configuración:** cada módulo lee un `.env` propio (nunca se sube a Git). Variables de la web:
  [guía del módulo web](modules/web-honeypot/guide.md).
- **Sin Docker** puedes ejecutar las pruebas de la raíz, la suite web, `ruff` y las pruebas de
  Vector con el binario 0.43.1. Lo que depende de contenedores (puertos, panel, ingestión)
  necesita Docker.
- **Nunca** pongas contraseñas, tokens o claves (p. ej. MaxMind) en ficheros del repositorio.
- **`modules/ssh-honeypot/deploy/setup.sh` modifica SSH y el cortafuegos del servidor:** no lo ejecutes en una
  máquina real sin autorización y un ensayo previo.

## 8. Glosario

| Término | Qué significa aquí |
|---|---|
| **Honeypot / señuelo** | Servicio falso que parece real para atraer atacantes y registrar lo que hacen. No contiene nada de valor. |
| **Cowrie** | Programa que imita un servidor SSH/Telnet: deja «entrar» al atacante en un Linux falso y graba sus comandos (pieza A). |
| **OpenCanary** | Programa que imita servicios como FTP, MySQL o Redis y avisa cuando alguien se conecta (pieza A). |
| **FastAPI** | Herramienta de Python con la que está hecha la intranet web falsa (pieza B). |
| **Vector** | Programa «cartero» de la pieza C. Lee los ficheros de registro de los señuelos, los ordena en un formato común, los **clasifica** (p. ej. «esto es una inyección SQL») y los entrega a OpenSearch. Sus reglas están escritas en un lenguaje propio llamado **VRL**. |
| **Regla versionada** | Cada clasificación indica qué regla la decidió y en qué versión (`rule.id`, `rule.version`). Si una regla nueva clasifica peor, se vuelve a la versión anterior y se compara con su *baseline*: el recuento esperado sobre los datos de ejemplo. |
| **GeoIP / MMDB** | Una base de datos que traduce una dirección IP a país, ciudad y coordenadas aproximadas; el fichero `.mmdb` es su formato. Winnie usa por defecto la gratuita DB-IP City Lite. Es aproximada: no identifica a una persona. |
| **OpenSearch** | Base de datos especializada en guardar y buscar muchos eventos rápidamente (pieza C). Escucha en el puerto 9200, solo dentro de Docker. |
| **OpenSearch Dashboards** | La web con gráficos y tablas para explorar los eventos guardados (<http://localhost:5601>). |
| **Pipeline** | La cadena completa de procesamiento: señuelo → registro → Vector → OpenSearch → Dashboards. |
| **Evento** | Una interacción registrada (una petición web, un intento de login, un comando) guardada como una línea **JSON**, un formato de texto estructurado. |
| **Clasificación / `attack_type`** | Etiqueta que Vector pone a cada evento según el tipo de ataque que parece. |
| **MITRE ATT&CK** | Catálogo público y estándar de técnicas de ataque. Cada clasificación se asocia a una de sus técnicas. |
| **SQLi, XSS, fuerza bruta…** | Tipos de ataque. SQLi: colar órdenes de base de datos en un formulario. XSS: colar código que se ejecute en el navegador de otro. Fuerza bruta: probar muchas contraseñas. |
| **Escapar** | Convertir caracteres especiales (`<`, `>`) en texto inofensivo para que el navegador los muestre en vez de ejecutarlos. |
| **Docker / contenedor** | Docker ejecuta cada programa en una «caja» aislada (contenedor) con todo lo que necesita. |
| **Docker Compose / `compose.yml`** | Fichero que describe qué contenedores arrancar juntos, con qué puertos y qué permisos. |
| **Puerto** | Número que identifica un servicio en una máquina (8080 = web falsa, 5601 = panel). |
| **localhost / 127.0.0.1 (loopback)** | «Esta misma máquina». Un servicio que escucha solo ahí no es visible desde otros equipos. |
| **`.env`** | Fichero local de configuración de cada módulo (contraseñas, puertos). Nunca se sube a Git. `.env.example` es su plantilla sin secretos. |
| **Proxy / `TRUST_PROXY`** | Un proxy es un intermediario que reenvía peticiones. Si se activa `TRUST_PROXY`, la web cree la IP que el proxy indica en una cabecera; si no, usa la IP de la conexión real. |
| **Preflight** | Comprobación previa al arranque (puertos libres, programas instalados…) para fallar pronto y con un mensaje claro. |
| **Git, rama, commit, PR** | Git guarda el historial del código. Una rama es una línea de trabajo aparte; un commit, un cambio guardado; una PR (pull request), la propuesta de integrar una rama en `main` tras revisión. |
| **CI** | Batería de comprobaciones automáticas que GitHub ejecuta en cada PR. «En rojo» = algo falla. |
| **Prueba / fixture / `xfailed`** | Una prueba comprueba un comportamiento automáticamente. Un fixture es la preparación común de las pruebas. `xfailed` = prueba que se sabe que falla y documenta una carencia conocida. |
| **Unidades W/H** | Bloques de trabajo del plan (`docs/design.md`): W01–W06 llevan a la entrega académica, H01–H07 al producto. |
| **TFM** | Trabajo Fin de Máster: la entrega académica del proyecto (unidad W06). |
| **SOC** | Centro de operaciones de seguridad: el equipo que analiza las alertas. |
| **On-prem** | Instalado en las máquinas del propio cliente, no en la nube. |

## Mantener esta guía

Actualiza esta guía al cerrar cada unidad W/H que cambie cómo se lanza el sistema, qué funciona
(§4), los problemas conocidos (§5) o el avance (§6), y cambia la fecha del bloque de estado.
