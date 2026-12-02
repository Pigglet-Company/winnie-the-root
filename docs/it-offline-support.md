# Guía de soporte offline del piloto IT (H04d)

Para un cliente que exige **cero salida al proveedor** (diseño §12, «Operación sin telemetría al proveedor»).
Raíces, identidad, reloj, métricas, firmas, backups y modelos se quedan en el cliente. Winnie no llama a casa:
no tiene telemetría, comprobación de licencia ni de actualizaciones, crash reporter, CDN ni fuentes remotas.

## 1. Lo que el cliente recibe y por dónde

| Pieza | Canal | Comprobación en el cliente |
|---|---|---|
| Huella de la clave raíz offline | Separado del bundle (papel, llamada, acta firmada) | La compara con `raiz.pub.pem` antes del primer `verify` |
| Bundle `winnie-it-<versión>.tar.gz` + declaración firmada | Soporte físico o transferencia controlada | `release.py verify` frente a la raíz y el documento de confianza |
| Documento de confianza (`delegate`, `revoke`, `veto`, `eol`) | Igual que el bundle, en cada entrega | Lo firma la raíz; `verify` y `update.py` lo aplican |
| Wheels y `requirements.lock` | Dentro del bundle firmado | `pip --require-hashes` exige la huella de cada wheel |
| Imagen base OCI (opcional, `oci/base.tar`) | Dentro del bundle firmado | La cubre la firma; el Containerfile la fija por digest. La imagen se construye en el cliente y se despliega por su identificador |

Una actualización saliente del proveedor nunca abre acceso entrante al cliente.

## 2. Instalar sin red

```sh
python3 it/release.py verify --root raiz.pub.pem --trust trust.json --state serie.txt winnie-it-<v>.release.json
tar -xzf winnie-it-<v>.tar.gz && cd winnie-it-<v>
python3 -m venv /opt/winnie/venv          # el Python de provenance.json (builder.python)
/opt/winnie/venv/bin/pip install --no-index --find-links wheels --require-hashes -r requirements.lock
```

Con contenedores, desde el bundle extraído:

```sh
docker load -i oci/base.tar
docker build --pull=false --network none --build-arg BASE=python:3.12.8-slim-bookworm -f it/Containerfile -t winnie-it .
docker image inspect --format '{{.Id}}' winnie-it      # identificador (sha256) que se registra y se despliega
docker run --network none --read-only sha256:<identificador> sensor.py run …
```

Las actualizaciones siguen el mismo camino y se aplican con `update.py install` (anillos, salud, vuelta
automática y reversión: [it/README.md](../it/README.md)).

## 3. Cómo se da soporte

1. **Reproducción sintética (siempre disponible).** El cliente describe el síntoma; el proveedor lo
   reproduce en su laboratorio con el fixture y la versión instalada (`update.py status`). Si el cliente prohíbe
   toda salida, éste es el **único** canal.
2. **Exportación manual sanitizada (sólo si el cliente la aprueba).** El cliente prepara en su lado el
   material y decide qué sale. Se admite: versión y `update.py status`, motivos de rechazo (`rechazada: …`),
   contadores por productor y versión, `restore`/acta sin claves. **Nunca** salen originales, credenciales
   probadas, claves privadas, backups ni paquetes de caso, salvo un caso entregado con su procedimiento
   (destinatario, propósito y caducidad registrados). Cada exportación la aprueba quien el cliente designe y
   queda registrada.
3. **Corrección.** Una corrección vuelve como bundle firmado por el canal del §1, nunca como parche suelto.

Ni el proveedor ni el software exigen verificación online: el verificador del paquete de caso y `release.py
verify` funcionan sin red.

## 4. Pruebas de que no hay salida

| Prueba | Dónde | Qué demuestra |
|---|---|---|
| `tests/check_it_offline_install.sh --oci` | CI en cada PR | Instalación desde el bundle en un espacio de red sin salida, con un contador nftables que exige **0 paquetes** hacia fuera (y 0 consultas DNS) por fase: instalación, error, investigación, export y actualización, con las suites sobre el código del bundle. La imagen se construye sin la base en el almacén local (la carga del bundle), sin registro ni red, y arranca sin red. |
| Medición externa con la WAN bloqueada | VM del cliente o del laboratorio, a mano | Lo mismo con contadores **externos** al host (pasarela o hipervisor). **Pendiente**: humano, con autorización de red. |

La prueba de CI cuenta en el propio host: un host comprometido podría ocultar su tráfico, y por eso la
medición externa sigue siendo necesaria antes de los datos del cliente.

## 5. Restaurar

`retention.py restore … --record acta.json` deja el **acta de restauración**: quién, cuándo, cuánto tardó, qué
copia (huella y esquema), cuántos borrados se reaplicaron y cuántos recibos verifican con las claves dadas. El
acta enumera lo que no puede probar una máquina (claves propias del cliente, pérdida del host de la consola y
firma del cliente) como pendiente humano.
