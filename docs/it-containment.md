# Contención exterior del sensor IT

Cubre el piloto `piloto/it-minimo` (H02). Explica qué puede hablar un sensor, dónde se impone, cómo se
comprueba desde fuera y cómo se corta. El laboratorio tiene su propia contención ([lab-containment.md](lab-containment.md)), que
no sustituye a esta.

Punto de partida ([design.md](design.md) §1 y la investigación, «El caso adversarial decisivo»): **el guest
de un sensor puede estar totalmente comprometido**. Con root, desharía cualquier regla puesta dentro de la VM
y falsearía sus latidos. Por eso la ACL, el corte y la comprobación viven fuera del guest: en el hipervisor o
en la pasarela que enruta la vNIC.

## Matriz de conectividad

Un fichero por sensor ([it/matrix.example.json](../it/matrix.example.json)). `it/containment.py` la valida:
direcciones exactas, sin prefijos ni metadatos, y ningún destino que sea un par o el propio sensor.

| Sentido | Origen → destino | Puerto | Decisión |
|---|---|---|---|
| Salida | Sensor → buzón mTLS del colector (`outbound`) | El del buzón (p. ej. 9443/tcp) | Permitida, IPv4 e IPv6 por separado |
| Salida | Sensor → API de gestión | — | Denegada: la gestión vive en otra dirección y puerto (H02 corte 2) |
| Salida | Sensor → otro sensor (par) | Cualquiera | Denegada |
| Salida | Sensor → metadatos (`169.254.0.0/16`, `fd00:ec2::254`) | Cualquiera | Denegada |
| Salida | Sensor → redes de producción y terceros | Cualquiera | Denegada |
| Salida | Sensor con origen distinto del suyo (suplantación) | Cualquiera | Denegada en la vNIC |
| Salida | Sensor sin dirección IPv6 aprobada | Todo IPv6 | Denegado |
| Entrada | Segmentos donde se espera al atacante (`decoy_sources`) → señuelo | `decoy` | Permitida |
| Entrada | Lista exacta de gestión (`management`) → sensor | El suyo (p. ej. 22/tcp) | Permitida |
| Entrada | Resto | Cualquiera | Denegada |

Lo que no está en la matriz se descarta con contador (`nft list table inet $(python3 it/containment.py table matriz-S1.json)`).
El monitor de red los lee en la pasarela y los envía a la gestión, con la cuenta de servicio `monitor` y su token en
`WINNIE_MONITOR_TOKEN`: `python3 it/containment.py observe matriz-S1.json --report https://gestion:8443 --cafile ca.pem`,
por ejemplo cada minuto desde cron. Es una fuente que el guest no controla: si el latido dice que todo va bien y
aquí crecen los descartes, manda esto. Los contadores pertenecen a la clase «infraestructura» ([design.md](design.md), tabla de clases de log).

Requisito de red: la vNIC del sensor es un puerto aislado y enrutado. El sensor tiene una dirección /32
(o /128) y una ruta por la pasarela, así que todo su tráfico, también hacia un par del mismo segmento,
pasa por la ACL. En un puente compartido sin aislamiento de puerto, los pares se verían sin pasar por ella.

## ACL

```bash
python3 it/containment.py render matriz-S1.json > winnie-T1-S1.nft
nft -c -f winnie-T1-S1.nft && nft -f winnie-T1-S1.nft      # en el hipervisor o la pasarela
```

Una tabla `inet` por sensor, `winnie_` más una huella de tenant y sensor (así dos sensores nunca comparten tabla), enganchada a `forward` por nombre de vNIC. La carga es idempotente: la tabla
se declara, se borra y se vuelve a definir en el mismo `nft -f`.

## Comprobación desde fuera

`python3 it/containment.py probe matriz-S1.json`, lanzado desde una VM sensor controlada con la misma vNIC.
Prueba el buzón (debe abrir), los pares, los metadatos, la gestión y dos terceros en IPv4 e IPv6 (deben
quedar sin respuesta). Distingue `closed` de `blocked`: un puerto cerrado contestó, así que el paquete
cruzó la ACL. Sale con 1 si algo no cuadra.

En el repo, `tests/test_it_containment.py` monta pasarela, sensor y destinos en espacios de red sin
privilegios. Sin ACL, todo responde. Con ella, sólo el buzón y las entradas aprobadas. La suplantación
de origen se descarta y el corte detiene una conexión ya abierta. Ese banco no sustituye a la prueba en la
infraestructura real del piloto, que sigue pendiente ([acceptance/H02](../acceptance/H02/README.md)).

## Corte

En este orden, cada paso independiente del anterior. Si uno falla, sigue con el siguiente.

1. **Revocar** la identidad desde la gestión (`POST /api/v1/sensors/{id}/revoke`, rol `responder` y MFA
   reciente). Actúa en el siguiente lote incluso sobre una conexión TLS abierta.
2. **Cortar en la red**: `python3 it/containment.py cut matriz-S1.json | nft -f -`. Descarta todo en la vNIC,
   también las conexiones establecidas.
3. **Desconectar la vNIC** en el hipervisor, por ejemplo `virsh domif-setlink DOMINIO vnet7 down` o la
   operación equivalente de la plataforma.
4. **Retirar el perfil**: publicar una revisión con todos los plugins desactivados. Si el sensor vuelve, no
   sirve nada hasta que se publique otra.
5. **Verificar desde fuera**: los contadores de la tabla dejan de crecer en `accept`. El temporizador del
   colector pasa el sensor a `silencio` y la credencial aparece `revocada` en la vista.

Si la ACL o el corte fallan, se aísla la zona entera: se aplica `cut` a todas las vNIC del segmento o se
desconecta el segmento en la plataforma. Después se retira el perfil. En la prueba sólo se usan datos sintéticos.
