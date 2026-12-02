# Contrato IT v1.0

Contrato del piloto IT (perfil `piloto/it-minimo`, diseño §9). Separado del contrato del
laboratorio: el adaptador legado y este catálogo son contratos distintos y no se mezclan en el
bundle académico.

- `fixtures/E2.json`: evento normalizado E2 del diseño, tal cual.
- `fixtures/raw/E2.json`: bytes de su original (UTF-8, sin salto final); su SHA-256 es `raw_sha256`.
- Reglas del escritor y del lector: `it/contract.py` (`problems()` devuelve los motivos de rechazo).

## Ítem que envía el agente

Lo que el evento normalizado tiene antes de llegar al colector:

| Campo | Lo pone | Regla |
|---|---|---|
| `event_id`, `boot_id`, `sequence` | agente, una vez | UUID aleatorio; boot nuevo por arranque; secuencia ≥ 1 creciente dentro del boot |
| `tenant_id`, `sensor_id` | agente (declarado) | el colector lo coteja con el certificado; si no cuadra, rechaza el ítem |
| `session_id`, `parent_event_id` | listener | sesión obligatoria en interacción, `null` en salud global |
| `kind`, `observed_at`, `clock` | listener / agente | catálogo MVP; RFC 3339 UTC; reloj `unknown` si no se sabe |
| `provenance` | agente | productor, versión, build, config |
| `raw`, `raw_sha256` | agente | bytes exactos en base64 y su SHA-256 |

`received_at`, `receipt_id`, `collector` y la política (`purpose`, `policy`, `expires_at`) los
calcula el colector.

## Resultado por ítem

`accepted` (con recibo) · `duplicate` (mismo id, bytes y sensor: primer recibo) · `conflict` (mismo id con
otros bytes, o secuencia reutilizada: se conserva lo primero) · `rejected` (identidad, tamaño o
contrato) · `retry` (fallo transitorio al guardar ese ítem; sin recibo). El agente sólo libera un ítem con recibo.

## Límites iniciales (V2, «Salud y control»)

64 KiB por ítem · 100 ítems y 1 MiB por lote · cola de 256 MiB · latido cada 10 s · aviso a tres
periodos. Son valores de ensayo heredados, no SLO.
