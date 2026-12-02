# Acta de aceptación W06 · segundo operador

Rellénala quien **no** haya desarrollado Winnie, tras ejecutar `tests/tfm_acceptance.sh`
([runbook](../../docs/RUN.md#aceptación-por-un-segundo-operador)). Adjunta el registro que escribe el guion,
sin editarlo.

| Campo | Valor |
|---|---|
| Operador (nombre y rol) | |
| Fecha y hora (UTC) | |
| Revisión (`git rev-parse HEAD`) | |
| Máquina (SO, CPU, RAM; física o VM) | |
| Docker y Compose (del registro) | |
| Marca de la ejecución (`w06-…`, del registro) | |
| Registro adjunto (fichero) | |

## Resultado por paso (copiado del registro)

| Paso | Resultado | Observaciones del operador |
|---|---|---|
| Arranque full con contención | | |
| Sockets en 127.0.0.1, sin acceso de fuera, salida cerrada | | |
| Un evento nuevo por SSH, Telnet, FTP, MySQL, Redis y HTTP | | |
| Sesión SSH de la línea fuente al export | | |
| Latido: tres señuelos activos | | |
| Cese del pipeline: silencio, causa pipeline | | |
| Cese de un señuelo: silencio, hueco y reanudación | | |
| Cero eventos frente a silencio | | |
| Parada y rearranque sin pérdida ni duplicado | | |
| Limpieza | | |

## Recuentos por servicio (del registro)

| SSH | Telnet | FTP | MySQL | Redis | HTTP |
|---|---|---|---|---|---|
| | | | | | |

## Declaración

- [ ] He ejecutado el guion yo, en una máquina desechable, siguiendo solo el runbook.
- [ ] El autor no ha intervenido durante la ejecución.
- [ ] Los pasos con `FALLO` (si los hay) están descritos arriba tal cual.

Firma: ______________________ Fecha: ____________
