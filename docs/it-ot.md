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
| `ot_dossier_missing` | Sin `--ot-key`/`--ot-dossier` (instalación IT) |
| `management_key_not_ot` | `--ot-key` es la clave de gestión del sensor (la que firma los perfiles de sensor) |
| `bad_signature` | El expediente de emplazamiento no lo firma la clave del responsable OT |
| `dossier_incomplete:<campo>` | Falta un campo del expediente de emplazamiento, o `environment` no es `laboratorio` ni `planta` |
| `not_for_this_sensor` | El expediente de emplazamiento es de otro sensor |
| `plant_needs_decision` | `environment: "planta"`: el trabajo en planta necesita una decisión posterior del cliente |
| `outside_change_window` | Fuera de la ventana de cambio |

En cada ciclo del sensor (`--poll-s`, 30 s por defecto) la puerta se vuelve a pasar por los plugins industriales
en marcha: al cerrarse la ventana de cambio se paran como mucho un ciclo después, sin esperar a un perfil nuevo.
Un plugin cerrado no arranca solo cuando se abre la ventana de cambio: lo arranca el siguiente perfil de sensor aplicado.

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
 "authorization": {"by": "…", "at": "2027-03-09", "scope": "prueba del banner industrial en el laboratorio"}}
```

`authorization` es la autorización específica para trabajar en ese laboratorio. La decisión sobre el siguiente
paso llega después, tras revisar el resultado, y no forma parte del expediente de emplazamiento.

Lo firma el responsable OT con su propia clave Ed25519. La clave de distribución firma el paquete y la de la
gestión firma el perfil de sensor: ninguna de las dos abre el perfil industrial, y la puerta rechaza la de gestión
si se pasa como `--ot-key`. La clave del responsable OT se instala en el host del sensor, como la de distribución;
la consola de gestión no puede cambiarla. Quien administra ese host puede instalar otra: es la misma frontera de
confianza que la del resto del sensor, y la revisión del laboratorio comprueba qué clave hay.

Esta puerta no bloquea una release IT dedicada: sin plugins industriales no hace nada.
