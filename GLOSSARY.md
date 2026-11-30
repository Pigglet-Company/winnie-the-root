# Winnie

Honeynet de investigación y producto: señuelos que registran lo que hace un atacante y una canalización que lo convierte en eventos contables y trazables.

## Datos observados

**Ocurrencia**:
Un hecho registrado una sola vez por un productor en un punto concreto de su registro. Dos registros iguales en sitios distintos son dos ocurrencias; volver a leer el mismo sitio es la misma ocurrencia.
_Avoid_: línea, evento duplicado

**Identidad de la ocurrencia**:
El identificador estable de una ocurrencia, que sobrevive a relecturas, reinicios y rotaciones.
_Avoid_: hash de la línea, ID de documento

**Hash de contenido**:
La huella de los bytes de un registro. Sirve para verificar el original, no para identificar la ocurrencia.
_Avoid_: event_id

**Productor**:
El señuelo que escribe el registro nativo (Cowrie, OpenCanary, web).
_Avoid_: honeypot (como sinónimo de registro)

**Fuente**:
El registro de un productor tal como lo lee la canalización. La contabilidad se hace por fuente.
_Avoid_: input, log

**Observación**:
El instante en que el productor dice que ocurrió el hecho, con su zona si la declara.
_Avoid_: timestamp a secas

**Recepción**:
El instante en que la canalización recibe el registro. Sustituye a la observación cuando la zona de esta es desconocida.
_Avoid_: hora de ingesta

**Desconocido**:
El valor explícito de un dato que el productor no aporta (zona, servicio, sesión). Nunca se sustituye por un valor supuesto.
_Avoid_: valor por defecto

**Subida**:
Un fichero que un atacante intenta entregar a un señuelo. Se registra aunque no llegue a guardarse.
_Avoid_: upload (como sinónimo de fichero guardado)

**Estado de la subida**:
Lo que pasó con una subida: preservada (guardada), observada (vista con su hash, no guardada), rechazada (no admitida por tamaño) o expirada (no llegó entera). Si no se guardó, lleva motivo, y un motivo de política (cuota) nunca se confunde con uno de fallo (error de disco).
_Avoid_: éxito/fallo de la subida

**Pérdida declarada**:
Las ocurrencias que un productor no llegó a escribir y que él mismo cuenta por tipo. Cuenta como diferencia en la contabilidad de su fuente.
_Avoid_: descarte silencioso

**Magnitud desconocida**:
Lo que se declara cuando hubo pérdida pero no se puede contar (el productor murió sin cerrar). No se estima ni se omite.
_Avoid_: pérdida cero

## Ejecución y procedencia

**Perfil**:
La configuración de despliegue que decide qué módulos, datos e índices se usan: synthetic, full, piloto, comercial.
_Avoid_: modo, entorno

**Ejecución**:
Una pasada identificada de un perfil sobre un lote de datos, con su manifiesto.
_Avoid_: run (en prosa), lote

**Manifiesto**:
La declaración de una ejecución: qué ficheros la forman y cuántos registros de cada productor deben acabar indexados, ignorados o inválidos.

**Clase de procedencia**:
De dónde viene un dato: sintético, importado histórico o en vivo.
_Avoid_: origen, tipo de dato

**Adaptador**:
La versión de la traducción de un registro nativo al evento común. Cada evento dice qué adaptador lo produjo.
_Avoid_: parser, versión del pipeline

**Campo autorizado**:
Un campo que la política deja salir del sistema en el export para el informe. Las contraseñas probadas nunca lo son: son evidencia.
_Avoid_: campo público, columna exportable

## Visibilidad

**Latido**:
Un registro que el propio señuelo deja a intervalos fijos para demostrar que escucha y que lo que registra llega. No es un evento de ataque.
_Avoid_: heartbeat, ping, evento de salud

**Silencio**:
Una fuente de la que no llega ningún latido desde hace tres periodos o más. No se sabe qué ha pasado en ese tiempo.
_Avoid_: caída, cero ataques

**Cero eventos**:
Una fuente que sigue enviando latidos pero ningún evento: el señuelo escucha y nadie lo ha tocado.
_Avoid_: silencio, inactividad

**Hueco de visibilidad**:
Un tramo cerrado de silencio: desde el último latido antes del corte hasta la reanudación.
_Avoid_: laguna, gap

**Reanudación**:
El primer latido que llega después de un silencio. Cierra el hueco de visibilidad.
_Avoid_: recuperación, vuelta
