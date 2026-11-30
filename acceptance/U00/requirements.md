# Matriz de requisitos (U00)

El token disponible no puede escribir en GitHub Issues; según design.md §6 la matriz se conserva junto a la evidencia. Matriz de requisitos de U00 ([design.md §4](https://github.com/Pigglet-Company/winnie-the-root/blob/main/docs/design.md)). Las filas proceden de I → «Traspaso para el agente de diseño». Cada unidad actualiza su fila en la PR que la cierra. El diagnóstico por módulo está en [README.md](README.md).

Leyenda: **lab** = ensayo de laboratorio en el repositorio/CI; **cliente** = aceptación en infraestructura del cliente (siempre separada).

| ID | Perfil | Unidad | PR/commit | Evidencia reproducible | Resultado | Responsable | Riesgo pendiente / condición de apertura |
|---|---|---|---|---|---|---|---|
| SEC-CONT-001 | lab · it-minimo | W04 → H02 | #13 | CI isolation: `check_egress.sh` | lab V | Técnico | Prueba adversarial con root en sensor real (H02) |
| SEC-MGMT-001 | it-minimo | H02 | — | — | P | Técnico | Suite authz por objeto/tenant |
| TEN-ISO-001 | it-minimo | H01–H03 | — | — | P | Técnico | Tests negativos API/búsqueda/export |
| OBS-EVT-001 | todos | W05 → H01 | — | — | P | Técnico | ID derivado de la línea colapsa ocurrencias (W05) |
| OBS-OFF-001 | it-minimo | W05 → H01 | — | — | P | Técnico | Cola acotada y política de desbordamiento |
| FOR-PROV-001 | it-minimo | H03 | — | — | P | Custodio | Verificador offline evidence/1 |
| FOR-LIMIT-001 | comercial | H03 → Cierre H05 | — | — | P | Legal | Revisión de claims |
| TIME-001 | todos | W05 → H01 | — | — | P | Técnico | Zona desconocida debe quedar `unknown` |
| GRAPH-TRACE-001 | it-minimo | H03 | — | — | P | Técnico | Arista → eventos fuente |
| GRAPH-GAP-001 | lab · it-minimo | W06 → H03 | — | — | P | Técnico | Hueco visible, no continuidad falsa |
| PRIV-MIN-001 | todos | W04 → H02 | #13, #14 | CI: `evidence.py` manifest/retention | lab parcial | Responsable del tratamiento | Inventario campo→finalidad→retención; aprobación de plazos |
| PRIV-ID-001 | it-minimo | H03 | — | — | P | Producto | Vocabulario «origen observado» en UI |
| OPS-UPD-001 | comercial | H04 | — | — | P | Técnico | Upgrade + rollback con datos intactos |
| OPS-SBOM-001 | comercial | H04 | — | — | P | Técnico | Gate SBOM/licencias/CVE |
| OPS-CRA-001 | comercial | Cierre H05 | — | — | P | PSIRT/legal | Tabletop 24/72 h; aplicabilidad la valida el responsable |
| LIC-001 | comercial | H04 | — | — | P | Legal | BOM por release |
| UI-SESSION-001 | lab · it-minimo | W06 → H03 | — | — | P | Técnico | Alerta → sesión → original → artefacto |
| ML-LEAK-001 | ml | H06 | — | — | Aplazado | Datos | Apertura: H05 con etiquetas adjudicadas y derechos |
| ML-BASE-001 | ml | H06 | — | — | Aplazado | Datos | Ídem |
| ML-PRED-001 | — | Fuera de alcance | — | — | Fuera | Producto | Requiere ground truth prospectivo externo |
| OT-ISO-001 | ot | H07-OT | — | — | Aplazado | Responsable OT | Apertura: decisión de producto y laboratorio OT |
| PLUG-001 | comercial | H04 → H05 | — | — | P | Producto | Objetivo se fija tras el piloto |

Selección U00: primera PR elegible **W05** (W02 y W03 integradas). Prueba inicialmente fallida: `generate_sample_data.py` con la misma semilla produce bytes distintos en dos ejecuciones (verificado sobre `7d11de5`).
