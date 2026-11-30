# samples/

Primeras líneas de los logs sintéticos que genera `tools/generate_sample_data.py`
(formato NATIVO de Cowrie / OpenCanary y esquema común web). Sirven de referencia
del formato que consume el pipeline. El lote completo congelado (6815 líneas) está en
`./sample-logs/` y se reproduce byte a byte con
`python3 tools/generate_sample_data.py --as-of 2026-11-24T14:09:49Z`.

El módulo C no produce ficheros de log, sino documentos en OpenSearch. Para
extraer ejemplos reales ya normalizados y clasificados (tras arrancar):

    python3 tools/export_events.py --format ndjson --out samples/normalized_events.ndjson
