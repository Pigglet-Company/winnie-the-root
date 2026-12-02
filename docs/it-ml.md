# Priorización asistida (H06): guía

Herramientas sin red en `ml/` que deciden si un modelo local ordena mejor la cola de revisión del SOC que la
regla visible. **Están fuera del bundle on-prem**: ni los datasets ni los pesos se entregan (el expediente de
entrega los sigue declarando «no entregado») hasta que un activo supere su propia puerta. Mientras tanto,
y siempre que falte algo, la cola la ordena la regla.

```bash
pip install -r ml/requirements.txt                       # pyarrow (Parquet); cryptography viene de it/
python3 ml/dataset.py build spec.json eventos.jsonl adjudicaciones.jsonl --key dataset.pem --out snapshot/
python3 ml/dataset.py verify snapshot/ --pub dataset.pub.pem
python3 ml/model.py evaluate snapshot/ --pub dataset.pub.pem --config evaluacion.json --out veredicto.json
python3 ml/model.py shadow alias.json veredicto.json
python3 ml/model.py watch alias.json ventana.json        # una por turno revisado
python3 ml/model.py approve alias.json MODEL_ID --by "Responsable del SOC" --date 2027-02-05 --channel acta
```

Salidas: 0 bien; 1 no habilitado (`build`) o veredicto distinto de apto (`evaluate`); 2 rechazado con su motivo.

## 1. Habilitación

`build` no hace nada sin una autorización vigente del dueño de los datos: licencia o contrato, quién la
aprobó y cuándo, usos permitidos, vencimiento, finalidad (uno de `servicio`, `investigacion`,
`entrenamiento_cliente`, `entrenamiento_global`, `redistribucion_dataset`, `redistribucion_pesos`) incluida
en esos usos, K acordado **antes** de ver el test, tenant y fechas de corte. Si falta algo imprime qué falta y
la regla sigue activa.

## 2. Snapshot del dataset

Por tenant: `dataset.parquet`, `dictionary.json` (cada columna y si es feature), `card.md` (ficha con fuentes,
finalidad, particiones, conteos y **procedimiento de retirada**) y `manifest.json` firmado con Ed25519
(sha256 del Parquet, consulta, usos, vencimiento). `verify` rechaza firma ajena, Parquet alterado o permiso
vencido; un snapshot vencido deja de usarse.

Reglas de construcción (anexo de leakage del diseño):

- **Instante de decisión** = primer evento recibido + 30 s. El prefijo usa sólo lo *recibido* hasta entonces;
  un evento tardío no lo cambia. Un tipo de evento desconocido o una fuente impugnada hacen que el modelo se
  abstenga en esa sesión.
- **Turno de revisión** de 8 h; la sesión entra en el siguiente a su instante. La etiqueta vale si dos
  revisores coinciden o hay adjudicación **dentro del turno**; si no, es desconocida.
- Particiones por tiempo (train, validación, test bloqueado) con un embargo de 2 turnos + 30 s en cada
  frontera; los sensores retenidos nunca entrenan y forman su propia partición.
- Una **campaña** compartida entre particiones aborta la construcción. Una feature identificadora (IP,
  tenant, caso, escenario, credencial) o disponible después del instante de decisión también.
- Lo sintético no se evalúa nunca; eventos de otro tenant se cuentan y se descartan.

## 3. Evaluación

Regresión logística L2 en Python puro, λ elegido con validación. Se compara una sola vez en test y en el
sensor retenido contra el orden cronológico y la regla (credencial presentada y rechazada primero). Es
**apto** sólo si, en las dos particiones, el límite inferior del 95 % (bootstrap por turnos) de la mejora de
positivos@K es mayor que cero frente a los dos baselines, no empeora el recall crítico y el coste por caso
confirmado no supera el límite acordado (`cost_limit_min_per_case`). Con menos de 10 turnos o sin positivos
se **aplaza** y publica lo que hay. El informe incluye desconocidas, abstenciones, cobertura, minutos de
revisión y, si se muestran probabilidades (`show_probabilities`), la calibración.

El veredicto lleva el modelo como JSON declarativo (sin pickle), entorno, commit y vectores de prueba que
`load_model` exige reproducir, y una ficha `veredicto.md`. Afirma sólo el alcance evaluado: la
transferencia entre clientes no se evalúa y el modelo **no predice ataques** (ML-PRED-001).

## 4. Sombra, activación y vuelta a la regla

`shadow` registra el veredicto (cada test congelado se usa una sola vez) y deja en sombra sólo un modelo
apto; la cola sigue con la regla. `approve` lo activa para el tenant sólo con dos ventanas revisadas en
sombra sin quedar por debajo de la regla, y con quién, fecha y canal. `watch` vuelve a la regla por permiso
vencido, cambio de esquema, drift, coste o dos ventanas revisadas seguidas por debajo de la regla, y apunta
las acciones pendientes (revocar descargas del modelo).

## 5. Pesos y deep learning

Distribuir pesos fuera del tenant exige el uso `redistribucion_pesos`, formato aprobado, revisión de
memorización y derechos específicos en contrato. No se ofrece deep learning: exigiría las ablaciones,
la evidencia secuencial, los derechos y el presupuesto del anexo.
