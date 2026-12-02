# Priorización asistida (H06): guía

Herramientas sin red en `ml/` que deciden si un modelo local ordena mejor la cola de revisión del SOC que la
regla visible. **Están fuera del bundle on-prem**: ni los datasets ni los pesos se entregan (el expediente de
entrega los sigue declarando «no entregado») hasta que un activo supere su propia puerta. Mientras tanto,
y siempre que falte algo, la cola la ordena la regla.

```bash
pip install -r ml/requirements.txt                       # pyarrow (Parquet); cryptography viene de it/
python3 ml/dataset.py build spec.json eventos.jsonl adjudicaciones.jsonl --key dataset.pem --out snapshot/
python3 ml/dataset.py verify snapshot/ --pub dataset.pub.pem
python3 ml/model.py evaluate snapshot/ alias.json --pub dataset.pub.pem --key evaluador.pem --out veredicto.json
python3 ml/model.py shadow alias.json veredicto.json --pub evaluador.pub.pem
python3 ml/model.py watch alias.json turno.json          # uno por turno comparado
python3 ml/model.py approve alias.json MODEL_ID --by "Responsable del SOC" --date 2027-02-05 --channel acta
```

Salidas: 0 bien; 1 no habilitado (`build`) o veredicto distinto de apto (`evaluate`); 2 rechazado con su motivo
(también ante una entrada malformada).

## 1. Habilitación

`build` no hace nada sin una autorización vigente del dueño de los datos: licencia o contrato, quién la
aprobó y cuándo, usos permitidos, vencimiento, tenant, fechas de corte y una finalidad incluida en esos usos.
Las finalidades se separan: `servicio` no construye datasets; `investigacion` construye pero no entrena un
modelo del tenant; sólo `entrenamiento_cliente` entrena y evalúa; `entrenamiento_global` (exige cliente
retenido) y la redistribución de dataset o pesos no se ofrecen. El **pre-registro** (K por turno, coste
aceptable en minutos por caso confirmado, semilla, quién lo acordó y cuándo) se fija antes de ver el test y
queda en el manifiesto firmado. Si falta algo imprime qué falta y la regla sigue activa.

## 2. Snapshot del dataset

Por tenant: `dataset.parquet`, `dictionary.json` (cada columna y si es feature), `card.md` (ficha con fuentes,
finalidad, particiones, conteos y **procedimiento de retirada**) y `manifest.json` firmado con Ed25519
(sha256 del Parquet, consulta, usos, vencimiento). `verify` rechaza firma ajena, Parquet alterado o permiso
vencido; un snapshot vencido deja de usarse.

Reglas de construcción (anexo de leakage del diseño):

- **Instante de decisión** = primer evento recibido + 30 s. El prefijo usa sólo lo *recibido* hasta entonces;
  un evento tardío no lo cambia. Un tipo de evento desconocido, un hueco de captura declarado (`gaps`) o una
  fuente impugnada (`contested`) en el sensor durante el prefijo hacen que el modelo se abstenga en esa sesión.
- **Turno de revisión** de 8 h; la sesión entra en el siguiente a su instante. La etiqueta vale si dos
  revisores ciegos al score coinciden o hay adjudicación **dentro del turno**; si no, es desconocida. Una
  revisión que vio el score no cuenta. Cada fila guarda fuente, fecha, motivo y versión de la guía de la
  etiqueta, y la ficha resume el acuerdo entre revisores.
- Particiones por tiempo (train, validación, test bloqueado) con un embargo de 2 turnos + 30 s en cada
  frontera; los sensores retenidos nunca entrenan y forman su propia partición.
- Una **campaña** (anotada en la adjudicación o en los eventos) compartida entre particiones aborta la
  construcción. Una feature identificadora (IP,
  tenant, caso, escenario, credencial) o disponible después del instante de decisión también.
- Lo sintético no se evalúa nunca (una sesión con algún evento sintético cuenta como sintética); una sesión
  sin clase de procedencia declarada se descarta y se cuenta; eventos de otro tenant también.

## 3. Evaluación

Regresión logística L2 en Python puro, λ elegido con validación. `evaluate` registra la evaluación en el
alias **antes** de mirar el test: un segundo intento sobre el mismo snapshot se rechaza aunque cambie la
configuración. Se compara en test y en el sensor retenido contra el orden cronológico y la regla (credencial presentada y rechazada primero). Es
**apto** sólo si, en las dos particiones, el límite inferior del 95 % (bootstrap por turnos) de la mejora de
positivos@K es mayor que cero frente a los dos baselines, no empeora el recall crítico y el coste por caso
confirmado no supera el pre-registrado. El intervalo remuestrea bloques de turnos, uniendo los que comparten
campaña. Con menos de 10 turnos o sin positivos
se **aplaza** y publica lo que hay; si no cumple, es **no apto**. El informe incluye desconocidas, fuente de
las etiquetas, abstenciones, cobertura, recall, recall crítico, falsos negativos y su coste (si se
pre-registró `cost_per_false_negative_min`), minutos de revisión y, con `--show-probabilities`, la
calibración.

El dictamen va **firmado** por quien evalúa y lleva el modelo como JSON declarativo (sin pickle), el entorno
(intérprete, CPU, versiones, hash de `ml/requirements.txt`, imagen por digest si la hay vía
`WINNIE_IMAGE_DIGEST`, commit) y vectores de prueba que `load_model` exige reproducir; junto a él se escribe
la ficha del modelo `veredicto.md`. Afirma sólo el alcance evaluado: la
transferencia entre clientes no se evalúa y el modelo **no predice ataques** (ML-PRED-001).

## 4. Sombra, activación y vuelta a la regla

`shadow` comprueba la firma del dictamen, cierra la evaluación registrada y deja en sombra sólo un modelo
apto; la cola sigue con la regla. `watch` recibe la comparación de cada turno (positivos del modelo y de la
regla, si se revisó, esquema, drift y coste). `approve` activa el modelo para el tenant sólo tras dos turnos
revisados en sombra sin quedar por debajo de la regla (valor inicial de este repositorio), y con quién, fecha
y canal. Se vuelve a la regla si vence el permiso del dataset (la fecha viene del manifiesto firmado), cambia
el esquema, hay drift o coste por encima del umbral, o el modelo queda por debajo de la regla en dos turnos
revisados, seguidos o no; se apuntan las acciones pendientes (revocar descargas del modelo).

## 5. Pesos y deep learning

Distribuir pesos fuera del tenant exige el uso `redistribucion_pesos`, formato aprobado, revisión de
memorización y derechos específicos en contrato. No se ofrece deep learning: exigiría las ablaciones,
la evidencia secuencial, los derechos y el presupuesto del anexo.
