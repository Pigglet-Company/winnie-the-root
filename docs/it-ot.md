# Perfil industrial (H07-OT)

El **perfil industrial** son los plugins del catálogo de plugins pensados para OT. Van separados de los IT y
están **cerrados por defecto** (diseño OT-ISO-001, SEC-CONT-001). Un paquete firmado lo declara con
`"profile": "industrial"` en su entrada del catálogo. El núcleo no trae ninguno.

```bash
python3 it/ot.py check expediente.json                                   # qué falta (1 si falta algo)
python3 it/ot.py sign --key responsable-ot.pem expediente.json > expediente.signed.json
python3 it/sensor.py run … --ot-key responsable-ot.pub.pem --ot-dossier expediente.signed.json
```

## Puerta del sensor

Antes de lanzar un plugin industrial, el supervisor pasa la puerta OT. Si la puerta rechaza, el plugin no se
lanza ni abre su puerto, aunque un perfil de sensor firmado por la gestión lo active, y en el latido aparece como
`rechazado` con su motivo:

| Motivo | Cuándo |
|---|---|
| `ot_sin_expediente` | Sin `--ot-key`/`--ot-dossier` (instalación IT) |
| `bad_signature` | El expediente no lo firma la clave del responsable OT (la de la gestión no vale) |
| `expediente_incompleto:<campo>` | Falta un campo del expediente de emplazamiento |
| `not_for_this_sensor` | El expediente es de otro sensor |
| `planta_sin_decision` | `environment: "planta"`: el trabajo en planta necesita una decisión posterior del cliente |
| `fuera_de_ventana` | Fuera de la ventana de cambio. En cada ciclo del sensor (`enforce`), los plugins ya abiertos se paran sin esperar a un perfil nuevo |

Además:

- `profile.validate` rechaza (`industrial_mixed`) un perfil de sensor que active a la vez plugins industriales
  e IT.
- `plugin.load` rechaza (`ot_control_not_allowed`) un paquete industrial cuyo catálogo tenga un campo de proxy o
  de destino hacia el proceso (`upstream`, `proxy`, `forward`, `target`). Un perfil de catálogo distinto de
  `industrial` es `bad_declaration`.

## Expediente de emplazamiento

```json
{"site_id": "planta-norte", "sensor_id": "S1", "environment": "laboratorio",
 "owner": "…", "ot_owner": "…", "twin": "gemelo de la línea 2 en el laboratorio de integración",
 "availability_assessment": "…", "functional_safety_assessment": "…",
 "change_window": {"from": "2027-03-10T08:00:00Z", "to": "2027-03-10T18:00:00Z"},
 "network_limits": ["sólo VLAN de laboratorio 210", "sin ruta hacia la red de control"],
 "independent_stop": "corte de la toma del switch por el responsable OT",
 "decision": {"by": "…", "at": "2027-03-09", "next_step": "prueba en laboratorio"}}
```

Lo firma el responsable OT con su propia clave Ed25519. La clave de distribución firma el paquete y la de la
gestión firma el perfil de sensor: ninguna de las dos abre el perfil industrial.

Esta puerta no bloquea una release IT dedicada: sin plugins industriales no hace nada.
