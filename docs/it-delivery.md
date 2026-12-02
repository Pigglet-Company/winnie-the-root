# Guía de entrega, mantenimiento y fin de soporte de la versión on-prem (cierre H05)

Para el cliente que recibe la versión comercial on-prem y para quien la entrega (diseño «Entrega,
mantenimiento y derechos» y «Operación de release»). Lo que una máquina comprueba lo hace
`it/delivery.py`; las aprobaciones son de personas, y sin ellas la entrega sigue **candidata**.

## 1. Qué llega al cliente y cómo lo comprueba

| Activo | Llega | Cómo verifica el cliente su digest | Cobertura |
|---|---|---|---|
| Sensor y consola | Bundle `winnie-it-<v>.tar.gz` y su declaración firmada | `python3 it/release.py verify --root raiz.pub.pem --trust trust.json winnie-it-<v>.release.json`: compara la huella del bundle con la firmada y la raíz con la huella recibida por canal separado ([soporte offline](it-offline-support.md) §1) | Matriz SO/ABI del alcance, SLO del acta, canal de soporte, parches y avisos hasta el fin de soporte |
| Reglas y perfiles | Dentro del bundle | Igual: los cubre la firma del bundle | Igual |
| Informes y evidencia | Los genera el cliente | `python3 -I it/verify.py paquete.zip --export-key … --receipt-key …`, sin red | El validador y las claves públicas siguen sirviendo tras el fin de soporte (§4) |
| Datasets y pesos de modelos | **No** en esta entrega | — | No se prometen: ML por cliente es H06 |

Gestionado, híbrido y OT tampoco se prometen (H07): esta entrega es sólo on-prem dedicado.

## 2. Expediente de entrega

`python3 it/delivery.py dossier expediente.json` sale con 0 sólo si la entrega queda **aceptada**; con 1 la
deja candidata y lista lo pendiente con su dueño. Plantilla: [it/delivery.example.json](../it/delivery.example.json).

1. **Alcance** (`scope`): matriz de SO, arquitectura, Python y ABI de plugins por componente; SLO (sólo los
   fijados en el acta de piloto); canal y horario de soporte; titular, suplente (persona distinta) y
   entrada CVD del PSIRT; política de parches; canal de avisos; fecha de fin de soporte; esta guía. `delivery.py scope`.
2. **Derechos por activo** (`assets`): de cada activo que llega, licencia, avisos, destinatario, derechos,
   propósito, vigencia, retirada y quién lo aprobó; los que no llegan constan como no entregados. Las
   decisiones de licencia van en `licenses` (el contenido de `it/licenses.json` del bundle entregado): cada
   componente que no conste como resuelto deja la entrega pendiente de quien lo decide.
3. **Build**: si el bundle candidato no es el pilotado, `delivery.py diff pilotado.tar.gz candidato.tar.gz`
   lista los ficheros cambiados y las suites a repetir (las que importan el módulo cambiado; todas y la
   instalación sin red si cambian dependencias, licencias, plugins, Containerfile, constructor o imagen
   base; las guías piden revisión). Su salida va en `build` tal cual: sólo cuenta si compara el digest
   pilotado (`piloted`, con la versión del acta) con el entregado. Las suites se apuntan en `repeated`
   cuando se han repetido y las guías en `reviewed` cuando se han revisado.
4. **Cuatro expedientes enlazados**: repo/build (commit, digest, procedencia, SBOM, licencias, suites,
   firma), despliegue (instalación offline, ACL, revocación, pérdida del host, restore con claves del
   cliente, rollback, ZIP validado por tercero), piloto (acta de la versión pilotada que promueve sin
   pendientes, con el coste por sensor medido, el soporte acordado, un ejercicio PSIRT superado de esa
   versión y los SLO del alcance, firmada por todos los que pedía, y el caso reproducible en `pilot.case`)
   y humano (revisión de seguridad, aplicabilidad de obligaciones y plazos, responsables, condiciones de
   soporte, derechos, autorización de distribución del titular y aceptación del cliente, cada una con quién,
   fecha y canal).
5. El **digest entregado** debe ser el **aceptado**.

## 3. Actualizar, sacar copia y migrar antes del fin de soporte

- **Avisos y parches** llegan como bundle firmado por el canal de entrega; se aplican con `update.py install`
  (anillos, salud y vuelta automática) y se revierten con `update.py rollback` sólo a versiones permitidas.
- El fin de soporte lo publica la raíz en el documento de confianza (`release.py eol`); desde el día siguiente `verify`
  y `update.py` rechazan esa versión (`eol`). Antes de esa fecha, el cliente:
  1. instala la versión sucesora siguiendo la misma vía, o
  2. saca una copia cifrada con su clave (`retention.py backup … --client-pub`) más el registro de borrados
     (`retention.py journal`), y las exportaciones `evidence/1` de los casos que deba conservar;
  3. migra restaurando esa copia en la sucesora (`retention.py restore … --record acta.json`), que deja el
     acta de restauración.
- Retirar un sensor: `update.py retire` borra código, cola y claves privadas y conserva las claves públicas
  históricas; su certificado se revoca en el colector.

## 4. Verificar evidencia histórica después del fin de soporte

El fin de soporte no invalida lo ya entregado. `verify.py` no consulta el documento de confianza de las releases ni su fin de soporte:
verifica un paquete `evidence/1` con las claves públicas del custodio y de recibos de su momento, sin red. El
cliente conserva esas claves públicas (`trust/` de la instalación y las que reciba con cada entrega) y el
propio `verify.py` de la última versión soportada. Un informe corregido es un informe nuevo enlazado, nunca
una sobrescritura.

Que un paquete verifique prueba que no se alteró desde que se firmó; **no** prueba que esté completo (lo
que no se capturó no aparece), que el reloj de quien lo capturó fuera correcto ni quién era la persona
detrás de una cuenta o un equipo.
