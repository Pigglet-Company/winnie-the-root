# Modalidad híbrida (H07-G)

Evaluación de la modalidad **híbrida**: el on-prem dedicado más un **contrato de salida** que dice qué sale hacia
el proveedor, para qué, por qué flujos y hacia qué destinos. La modalidad **gestionada** no se evalúa en esta
entrega y queda deshabilitada. Sin un expediente de modalidad completo sigue el **on-prem dedicado**, que no
envía nada al proveedor (diseño, «Operación sin telemetría al proveedor»). Estas herramientas viven en
`modalities/` y **no** entran en el bundle de release.

```bash
python3 modalities/hybrid.py enablement expediente.json             # qué falta (1 si falta algo)
python3 modalities/hybrid.py monitor contrato.json observado.jsonl  # salidas fuera del contrato (1 si hay)
```

Salidas: 0 bien; 1 falta algo o hay salidas fuera de contrato; 2 entrada rechazada con un motivo corto
(`unreadable`, `bad_input`) que no repite el contenido.

## Expediente de modalidad

`modality: "hibrido"` y, con texto o fecha según el campo: necesidad validada (quién, cuándo, para qué), alcance,
responsable (nombre y rol), contrato de salida, residencia, soporte, incidentes, exportación, borrado, cómo se
medirá la salida desde fuera (`egress_monitor`), acuerdos aplicables (DPA y anexos), revisión independiente y
decisión de una persona. La revisión y la decisión deben ser posteriores a la necesidad (`…:before_need`) y
nombrar la versión del contrato de salida que revisaron y decidieron (`…:contract_version`): un contrato nuevo
necesita revisión y decisión nuevas. Si falta algo se nombra y la modalidad sigue siendo el on-prem dedicado.
`modality: "gestionado"` siempre se rechaza aquí (`modality:managed_not_evaluated`).

## Contrato de salida

```json
{"version": 3, "tenant_id": "t1", "purpose": "soporte del sensor y salud de la flota",
 "expires": "2027-12-31", "revoked": false,
 "flows": {"salud": {"fields": ["sensor_id", "state", "restarts"],
                     "destinations": ["soporte.proveedor.example:443"]},
           "features": {"fields": ["kind_counts"], "destinations": ["soporte.proveedor.example:443"]}}}
```

Cada flujo nombra campos y destinos exactos (sin comodines). Salud y features cuentan como flujos porque
también identifican.

## Bandeja de salida (lado cliente)

`Outbox(record_of)` lee el expediente de modalidad de cada tenant: sin la modalidad híbrida en vigor no admite
trabajos (`modality_disabled`). Encola trabajos ligados al tenant y a la versión del contrato de salida, y sólo
guarda los campos permitidos. `deliver(job, tenant_context, send)` vuelve a leer el expediente antes de enviar:

- un trabajo ejecutado en el contexto de otro tenant no envía nada (`tenant_context`);
- si el contrato de salida cambió de versión o de flujos (`contract_changed`), se revocó o venció
  (`contract_invalid`), o el expediente dejó de estar completo (`modality_disabled`), no sale nada;
- un error al enviar deja el trabajo pendiente y su motivo es `send_failed`, sin el texto del error, que podría
  llevar datos; el reintento sólo va a los destinos que aún no lo recibieron.

La bandeja es la única tarea diferida de esta modalidad y no hay cachés: el límite de tenant se comprueba al
crear y al ejecutar cada trabajo.

## Lado proveedor

`Vault` guarda lo recibido por tenant, cifrado con una clave propia que se entrega al tenant. Un backup sólo se
restaura en su tenant y con su clave. La retirada del cliente borra datos y clave y queda en un registro de
retiradas que comparten las instancias del proveedor: rechaza nuevas entradas y restaurar sus backups, también
en otra instancia. Revocar el contrato de salida corta lo que sale; lo ya recibido se borra según el borrado
acordado o con la retirada del cliente.

## Monitor de salida

Un receptor **fuera** del cliente anota cada conexión (`destination`, `payload`). `monitor` las compara con el
contrato de salida y nombra destino, flujo, tenant, versión del contrato, claves fuera del sobre
(`envelope`), campos no permitidos o con valores anidados (`nested`), y lo que no es un envío del contrato
(`not_json`). En la prueba hay dos receptores TCP reales en otro hilo: el destino de t1 y el de t2, que no debe
ver nada de t1; en el cliente sería la pasarela o un proxy de captura fuera del host.
