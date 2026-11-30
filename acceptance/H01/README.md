# H01 · Primera interacción IT con recibo durable

Registro de la unidad H01 (ENTREGAS H01; [design.md §9](../../docs/design.md), «Frontera de
persistencia», «Salud y control», «Contrato v1.0»). Trazabilidad: OBS-EVT-001, OBS-OFF-001,
TIME-001 y PRIV-MIN-001. El candidato vive en `it/` y no entra en el bundle académico.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (H01a) | Contrato v1.0 con fixture E2, listener HTTP mínimo (401 Basic, límites antes de leer, TLS fuera de loopback) y agente con cola SQLite WAL en volumen cifrado | PR #24, CI verde |
| 2 (H01b) | Colector mTLS: alta con token de un uso y huella, certificado de 7 días, revocación inmediata, transacción PostgreSQL por registro, recibo Ed25519, duplicado frente a conflicto | PR #25, CI verde |
| 3 (H01c) | Vista mínima (evento, recibo, cola, latido, reloj), bucle de entrega del agente, contadores por arranque, aceptación de extremo a extremo y límites medidos | Este corte |

## Aceptación de extremo a extremo

`tests/test_it_acceptance.py` corre en CI (job `source`) con TLS y PostgreSQL reales: listener →
agente → colector mTLS → custodia → vista.

| Criterio de ENTREGAS | Cómo se comprueba | Resultado |
|---|---|---|
| GET sin credencial y Basic ficticio: 401; sólo el segundo es presentación | Dos peticiones HTTPS al listener | Ambas 401; el sondeo deja `protocol.request`, la Basic además `auth.result`; sólo la Basic abre alerta de la regla `it.credential_presented`, citando presentación y petición |
| Canario en stdout, errores, cola, originales, índices, exports y backups | El canario va en la URL, el `User-Agent` y la contraseña Basic; se busca en el log capturado, `queue.db*`, `originals` (bytes y sobre), la salida de la vista y un `pg_dump` | Ausente en todas. Índices y exports del piloto aún no existen: repetir cuando se incorporen |
| ACK perdido tras commit | El lote se confirma sin que el agente vea la respuesta y se reenvía | `duplicate` con los mismos `receipt_id` |
| Bytes repetidos y dos ocurrencias legítimas | Otra presentación con el mismo original | Segundo evento con su propio `event_id` y bytes idénticos |
| Conflicto | Mismo `event_id` con otro original | `conflict`; se conserva el primero y la vista marca la fuente como impugnada |
| Corte, cola llena, reinicio, reloj desplazado, reanudación | Colector parado 120 s, cola de 20 000 B llena, agente nuevo sobre la misma cola, reloj del sensor +300 s | Incidencia `queue_full`; nuevo arranque; las faltas de secuencia del arranque 1 cuadran con su contador `lost` (pérdida acotada); hueco de 120 s visto por el colector; el evento del arranque 2 conserva su hora con desfase aparente de 300 s |

## Límites medidos

Valores iniciales de ensayo de V2, medidos con `acceptance/H01/measure.py` (3 000 eventos). No son SLO.

| Medida | Valor |
|---|---|
| Fecha de observación | 2026-11-30T14:56:23Z |
| Máquina | x86_64, 12 CPU, 3 GiB RAM; Python 3.14.8; PostgreSQL 18.6 con `fsync=on`; colector y sensor en la misma máquina |
| Escritura en la cola del agente (WAL, `synchronous=FULL`) | 7 394 eventos/s |
| Bytes por ítem en cola (`auth.result`) | 616 B; caben unos 435 000 ítems en 256 MiB |
| Ingesta mTLS → PostgreSQL, lotes de 100, una transacción por registro | 1 668 eventos/s; lote p50 60,7 ms, p95 70,3 ms |
| Latido | 10 s; aviso a 3 periodos (30 s), calculado con el reloj de recepción del colector |

## Comprobaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Antes: `tests/test_it_view.py` | Rojo: no había vista |
| Antes: contadores tras reinicio | Rojo: el arranque nuevo heredaba los contadores del anterior (diseño: «por sensor, boot e intervalo») |
| Antes: entrega | Rojo: el listener no enviaba nunca la cola al colector |
| Después: `python -m unittest discover -s tests -p 'test_it_*.py'` | 61 pruebas OK |
| `ruff check modules tests it` | Sin hallazgos |

## Revisión (code-review, ejes estándares y especificación)

Corregido en este corte, cada punto con su prueba:

| Hallazgo | Corrección |
|---|---|
| El handshake TLS corría en el hilo de aceptación: un cliente que no lo completa bloqueaba a todos (listener y colector) | Handshake diferido al hilo de la conexión |
| Otro sensor que reenviaba un `event_id` ajeno con los mismos bytes recibía `duplicate` y el recibo del primero | `conflict` con motivo `identity_reused` |
| `retry` documentado pero nunca devuelto: un fallo de PostgreSQL tiraba el lote entero | Fallo al guardar un ítem → `retry` sólo para ese ítem |
| La incidencia `queue_full` no contaba como producida; los repetidos se sumaban a admitidos | Contadores cuadran: producidos = admitidos + repetidos + perdidos + en cola + apartados |
| Lo apartado (rechazo, conflicto) no contaba contra el límite de la cola | Cuenta; la reserva de la incidencia también se comprueba |
| Sin regla ni alerta para el SOC | `view.alerts`: regla `it.credential_presented` con evidencias y recibo |
| Conflicto sin impugnar la fuente | La vista marca la fuente impugnada |
| `gaps` frente al glosario | `faltas` |

## Límites conocidos

- El volumen cifrado se comprueba (`on_encrypted_volume`), pero la prueba con dm-crypt real pide una VM de sensor.
- El monitor de red no existe en este candidato; la vista lo muestra como `sin_fuente` y no lo infiere.
- Los servidores usan un hilo por conexión sin tope; acotarlo corresponde a H02 (hecho en H02e: 64 por servidor).
- La clave de la CA vive en el host del colector.
- `lost_unknown` (el contador no se pudo escribir) vive en memoria: si el agente cae antes del siguiente latido, se pierde con él.
- El registro de adquisición guarda `config_ref` (`it-minimo-v1`) sin digest de la instantánea de configuración (P1): pendiente de la configuración firmada de H02.
- Conexiones sin petición (E3, «B sin cierre observado») y los eventos del vigilante del colector (E5/E7) son el caso E1–E7 de H03; aquí el silencio se calcula al leer, no se guarda.
- Si se pierde la `protocol.request` de una presentación por cola llena, su `auth.result` queda sin padre; la pérdida sí se cuenta.
- Sin aviso de reloj: el agente declara `state: unknown`; la vista muestra el desfase aparente, que incluye el retraso de la cola.

## Siguiente acción verificable

H02: contención y control por identidad sobre este camino (ACL, interfaces, autorización por objeto).
