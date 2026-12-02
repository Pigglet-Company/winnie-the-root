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

Salidas: 0 bien; 1 falta algo o hay salidas fuera de contrato; 2 entrada rechazada con su motivo.

## Expediente de modalidad

`modality: "hibrido"` y, con texto o fecha según el campo: necesidad validada (quién, cuándo, para qué), alcance,
responsable (nombre y rol), contrato de salida, residencia, soporte, incidentes, exportación, borrado, acuerdos
aplicables (DPA y anexos), revisión independiente y decisión de una persona. La revisión y la decisión deben
ser posteriores a la necesidad. Si falta algo se nombra y la modalidad sigue siendo el on-prem dedicado.
`modality: "gestionado"` siempre se rechaza aquí.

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

`Outbox(contract_of)` encola trabajos ligados al tenant y a la versión del contrato, y sólo guarda los campos
permitidos. `deliver(job, tenant_context, send)` vuelve a leer el contrato antes de enviar:

- un trabajo ejecutado en el contexto de otro tenant no envía nada (`tenant_context`);
- si el contrato se revocó o venció (`contract_revoked`) o cambió de versión (`contract_changed`) no sale nada;
- un error al enviar deja el trabajo pendiente y su motivo es `send_failed`, sin el texto del error, que podría
  llevar datos.

## Lado proveedor

`Vault` guarda lo recibido por tenant, cifrado con una clave propia que se entrega al tenant. Un backup sólo se
restaura en su tenant y con su clave. La retirada del cliente borra datos y clave y rechaza nuevas entradas y
restauraciones.

## Monitor de salida

Un receptor **fuera** del cliente anota cada conexión (`destination`, `payload`). `monitor` las compara con el
contrato y nombra destino, flujo, tenant o campo no permitidos, y lo que no es un envío del contrato
(`not_json`). En la prueba se usa un receptor TCP real en otro hilo; en el cliente sería la pasarela o un
proxy de captura fuera del host.
