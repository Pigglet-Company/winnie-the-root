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
Un tramo de silencio: desde la última recepción de latido hasta la reanudación, o abierto si aún no la hay. Lo ocurrido dentro no se conoce.
_Avoid_: laguna, gap

**Aviso de visibilidad**:
El registro que deja el colector, como productor propio, cuando vence el plazo de latido de una fuente. Empieza más tarde que el hueco que señala.
_Avoid_: alerta (es de las reglas), caída

**Reanudación**:
La primera recepción de cualquier registro de la fuente tras un aviso de visibilidad. Cierra el hueco; no explica su causa.
_Avoid_: recuperación, vuelta

## Piloto IT

**Sensor**:
La máquina desplegada en la red de un cliente que aloja el señuelo y su agente. Tiene identidad propia, distinta de la del colector.
_Avoid_: honeypot (como máquina), nodo

**Arranque**:
Cada puesta en marcha del agente de un sensor. Un arranque nuevo empieza su propia secuencia, también tras restaurar una copia.
_Avoid_: reinicio (como identificador), sesión del agente

**Secuencia**:
El número de orden que el agente da a cada ocurrencia dentro de un arranque. Un salto en la secuencia es una falta, no un error de numeración.
_Avoid_: contador, offset

**Original**:
Los bytes exactos del registro mínimo que emite el productor tras minimizar. Nunca se recodifican al reintentar ni al exportar.
_Avoid_: raw (como petición completa), payload

**Sesión técnica**:
Una conexión de transporte con el señuelo. Reutilizarla mantiene la sesión; otra conexión es otra sesión, aunque venga de la misma IP.
_Avoid_: sesión de usuario, login

**Presentación de credencial**:
Una petición que trae credencial. Un sondeo sin credencial recibe el mismo rechazo, pero no es una presentación.
_Avoid_: intento de login (para un sondeo)

**Recibo**:
La constancia que da el colector de haber guardado un original. Sólo se emite después de guardarlo.
_Avoid_: ACK (como sinónimo de entrega)

**Duplicado**:
Un original que llega otra vez con la misma identidad y los mismos bytes. Recibe el recibo de la primera vez.
_Avoid_: repetido, conflicto

**Conflicto**:
Una identidad que llega con bytes distintos de los ya guardados, o una secuencia reutilizada. Se conserva lo primero recibido y se impugna la fuente.
_Avoid_: duplicado, colisión de hash

**Recepción tardía**:
Un original que llega después de otro posterior de su mismo arranque. La cola lo explica; el orden se sigue dando por secuencia, no por llegada.
_Avoid_: evento desordenado, retraso

## Control de flota

**Credencial del sensor**:
El certificado de corta vida con el que un sensor se identifica ante el buzón: activa, revocada o caducada.
_Avoid_: credencial a secas (una credencial presentada es la del atacante), certificado del cliente

**Perfil de sensor**:
Lo que debe correr en un sensor concreto: qué plugins y con qué campos. Lo firma la gestión y lo aplica el sensor; tiene revisión deseada, aplicada y de error.
_Avoid_: perfil a secas (es el de despliegue), configuración, política

**Catálogo de plugins**:
El vocabulario cerrado de plugins y campos tipados que un perfil de sensor puede nombrar.
_Avoid_: manifiesto (es el de una ejecución), esquema

**Paquete de plugin**:
Un plugin que se distribuye aparte del núcleo, con su declaración y la firma de la clave de distribución. Entra en el catálogo de plugins sólo si se verifica.
_Avoid_: extensión, módulo, add-on

**Declaración del plugin**:
Lo que un paquete de plugin afirma de sí mismo y la firma respalda: versión, ABI compatible, transporte de su puerto, qué registros de interacción puede enviar, límites y su entrada del catálogo.
_Avoid_: manifiesto (es el de una ejecución), metadatos

**ABI del plugin**:
El acuerdo entre el supervisor y el proceso de un plugin: cómo recibe su puerto, cómo da el pulso y cómo envía registros. Un paquete declara qué versiones acepta.
_Avoid_: API, protocolo (es lo que el plugin atiende)

**Clave de distribución**:
La que firma los paquetes de plugin del producto. La raíz la delega como clave de plugins, y la puede revocar. Ni la gestión ni el sensor la tienen privada: sólo verifican con la pública.
_Avoid_: clave de firma a secas, clave de perfiles, clave de release

**Plugin rechazado**:
Un paquete que no pasa la verificación (firma, ficheros, ABI, plataforma, permisos o límites), al cargarse o antes de volver a arrancar. Nunca se lanza ni abre su puerto, y queda en la salud del sensor con su motivo.
_Avoid_: plugin caído (es uno que se ejecutó y terminó), desactivado

**Declarado por el sensor**:
Lo que sólo sabemos porque el guest lo dice, como el perfil aplicado o la salud de sus plugins. Un sensor comprometido puede mentir en ello.
_Avoid_: estado real, confirmado

**Matriz de conectividad**:
La lista exacta de lo que puede salir de la tarjeta de red de un sensor y de quién puede llegarle. Se aplica fuera del guest.
_Avoid_: firewall del sensor, reglas

**Monitor de red**:
La fuente de salud exterior al guest: lo que la pasarela cuenta que el sensor envió, recibió e intentó sin permiso.
_Avoid_: telemetría de red, latido de red

**Corte**:
Dejar a un sensor sin red alguna, conexiones abiertas incluidas, desde fuera del guest.
_Avoid_: aislamiento (lo es también la matriz), apagado, corte del caso

## Distribución

**Bundle de release**:
Lo que se entrega al cliente de una versión: el software, su SBOM, su procedencia y las decisiones de licencia, con un digest y la firma de una clave de release delegada.
_Avoid_: paquete (es el de plugin o la exportación de un caso), imagen, artefacto (a secas)

**Canal**:
Para qué sirve un bundle: «candidata» se prueba en el piloto y puede llevar decisiones pendientes declaradas; «release» se entrega soportada y no sale con nada pendiente.
_Avoid_: rama, entorno, versión estable

**Clave raíz**:
La clave del proveedor que vive offline y sólo firma el documento de confianza. Nunca firma un bundle.
_Avoid_: clave maestra, clave de distribución

**Clave de release delegada**:
La que firma los bundles mientras la raíz la delega; caduca y la raíz puede revocarla sin cambiar la raíz.
_Avoid_: clave de distribución (es la de los plugins), clave de firma a secas

**Documento de confianza**:
Lo que la raíz firma: qué claves delega, para qué (releases o plugins) y hasta cuándo, cuáles revoca y qué versiones veta. Cada revisión tiene un número de serie mayor y una fecha de caducidad; una anterior a la ya vista o caducada no se acepta.
_Avoid_: lista de revocación (es sólo una parte), keyring

**Versión vetada**:
Una versión que la raíz prohíbe instalar o a la que prohíbe volver, aunque su bundle esté bien firmado.
_Avoid_: versión retirada (es el fin de soporte), versión revocada (se revocan claves, no versiones)

**Decisión de licencia**:
Lo que una persona responsable resuelve sobre un componente y una versión concretos: su licencia, cómo se distribuye y qué obliga. Hasta entonces está pendiente y consta quién decide.
_Avoid_: licencia global, licencia del producto (es la decisión del componente propio)

**Boletín de vulnerabilidades**:
La lista offline de versiones afectadas con la que se comprueba un build. Sin boletín una release no sale.
_Avoid_: escaneo de CVE, feed

**Despliegue por anillos**:
Llevar una versión a los sensores por grupos en orden: primero el anillo canario de cada zona y, sólo cuando ése está entero en la versión, sano y con el rodaje cumplido, el siguiente. Un sensor enfermo o sin informe lo detiene.
_Avoid_: rollout a secas, despliegue gradual, oleada

**Rodaje**:
El tiempo que un anillo debe pasar sano en la versión nueva antes de que empiece el siguiente.
_Avoid_: soak, periodo de prueba

**Comprobación de salud**:
Lo que decide, justo después de poner una versión en servicio, si quedó sana: su código arranca y sabe leer la cola que hay en disco, más lo que añada el operador.
_Avoid_: latido (es la señal periódica), smoke test

**Update fallido**:
Una versión que no pasa la comprobación de salud: la instalación vuelve sola a la que había, sin tocar la cola, y lo deja registrado.
_Avoid_: rollback (lo pide el operador), instalación rota

**Reversión**:
Volver, a petición del operador, a una versión del conjunto permitido.
_Avoid_: downgrade, rollback a secas

**Conjunto permitido**:
Las versiones a las que se puede volver: ya instaladas en ese sensor, no vetadas ni fuera de soporte según el documento de confianza vigente, y capaces de leer la cola que hay en disco.
_Avoid_: versiones anteriores (no todas lo son)

**Esquema de cola**:
La versión del formato en que el agente guarda la cola en disco. Cada versión del software declara cuál escribe y qué rango sabe leer; un cambio va en tres versiones (expandir para leer ambos, escribir el nuevo, contraer) para que la anterior a cada paso siga siendo destino de reversión.
_Avoid_: migración (es el cambio, no el formato), versión de base de datos

**Esquema de la consola**:
La versión del formato de los datos que guarda la consola de un tenant. Sigue la misma regla de tres pasos que el esquema de cola, y una copia sólo se restaura en una consola que sabe leer el suyo.
_Avoid_: versión de la base, migración

**Instalación sin red**:
Instalar o actualizar sólo desde lo que trae el bundle firmado, sin ninguna conexión, ni al proveedor ni a un repositorio de paquetes. Es lo que exige un cliente que no admite salida al proveedor.
_Avoid_: instalación offline (a secas), air-gapped

**Fin de soporte**:
El último día en que la raíz admite una versión: pasado, no se instala ni se vuelve a ella. Consta en el documento de confianza.
_Avoid_: EOL, versión retirada, versión vetada (se prohíbe ya, no en una fecha)

**Retirada del sensor**:
Dar de baja una instalación: se borran el software, la cola y las claves privadas, se conservan su historial y los documentos de confianza que aceptó, y el colector revoca su certificado. Lo no entregado sólo se descarta si se pide.
_Avoid_: desinstalación, baja, versión retirada

## Caso

**Caso**:
La investigación de un sensor dentro de un tenant, leída hasta su corte del caso. Su contenido son los originales; todo lo demás los cita.
_Avoid_: incidente (es del colector), expediente

**Corte del caso**:
El instante de recepción hasta el que un caso lee originales. Lo recibido después no entra, y otro corte es otro caso.
_Avoid_: corte (a secas: es de red), snapshot

**Arista**:
Una relación entre dos nodos del caso que cita sus fuentes y la regla que la produce. Su semántica es observada (la vio el sensor), derivada (la calcula una regla) o inferida (la propone el analista).
_Avoid_: enlace, vínculo

**Inferencia del analista**:
Una arista inferida con justificación y alternativa, sin calibrar. Oculta por defecto; nunca fusiona sesiones.
_Avoid_: correlación, atribución

**Sin cierre observado**:
Una sesión técnica con continuación pero sin cierre recibido al corte del caso.
_Avoid_: abierta, activa

**Sin continuación observada**:
Una sesión técnica de la que sólo consta su apertura al corte del caso. No significa que nada ocurriera.
_Avoid_: abandonada, sondeo

**Decisión del analista**:
Actividad prevista, investigar o visibilidad insuficiente, con justificación y evidencias del propio caso.
_Avoid_: veredicto, cierre del caso

## Custodia

**Original autorizado**:
La lectura de los bytes exactos de un original de un caso, con su recibo, por quien tiene ese permiso y declara una finalidad. Si la lectura no puede quedar en la cadena de custodia, no se hace.
_Avoid_: raw (a secas), descarga

**Cadena de custodia**:
El registro de cada lectura de un original autorizado, exportación y entrega: quién, con qué rol, para qué, sobre qué objeto, cuándo, la decisión y, si existe, el manifiesto.
_Avoid_: log de acceso, auditoría (a secas)

**Custodio**:
Quien sella y entrega exportaciones. Firma con una clave propia, distinta de la de recibos del colector.
_Avoid_: administrador, exportador

**Exportación**:
Un paquete evidence/1 de un caso hasta su corte, sellado por el custodio para un destinatario y una finalidad, que caduca. Se verifica fuera de línea sin el sistema.
_Avoid_: expediente, informe, backup

**Watermark**:
Hasta dónde llega una exportación: el corte del caso, la última recepción incluida y el número de originales.
_Avoid_: marca de agua (visible), versión

**Salvedad**:
Una limitación declarada en el manifiesto de una exportación (reloj corregido, hueco de visibilidad) que no la invalida. El resultado es «íntegro con salvedades».
_Avoid_: error, aviso (es de visibilidad)

**Entrega**:
La salida de una exportación ya sellada hacia su destinatario. Se anota en la cadena de custodia; una exportación caducada no se entrega.
_Avoid_: descarga, envío

**Raíz de confianza**:
Las claves públicas del custodio y de recibos del colector que el tercero recibe por otro canal y con las que verifica una exportación. Las copias que viajan dentro del paquete no cuentan.
_Avoid_: certificado, clave del ZIP

**Caducidad**:
El fin del plazo de conservación de una clase de dato. Al llegar, el dato se borra de toda copia bajo control y queda su lápida.
_Avoid_: purga, archivado

**Lápida**:
Lo mínimo que queda de un dato caducado para que sus referencias sigan resolviendo: identificador, hora de recepción y huellas, nunca el contenido.
_Avoid_: tombstone, registro borrado

**Registro de borrados**:
La lista encadenada y firmada de lápidas y revocaciones de un tenant. Se guarda aparte de los backups y se vuelve a aplicar al restaurar, antes de servir.
_Avoid_: journal (a secas), log de borrado

**Acta de restauración**:
La constancia de una restauración: quién la hizo, cuándo y cuánto tardó, de qué copia, cuántos borrados se reaplicaron, cuántos recibos verifican y qué queda por comprobar en persona. La firma el cliente.
_Avoid_: informe de restore, log de restauración

**Copia bajo control**:
Cada lugar donde el proveedor guarda datos del tenant (almacén, backup, descarga de una exportación) y en el que puede confirmar la caducidad.
_Avoid_: réplica

**Copia entregada**:
Una exportación ya entregada: sale del control del proveedor y su conservación es asunto del receptor, que asume sus obligaciones (finalidad, plazo, borrado y registro de a quién la pasa).
_Avoid_: copia externa (a secas)

**Paquete parcial**:
Una exportación que declara los originales del caso que ya no contiene, con su motivo; cada ausencia declarada es una salvedad de cobertura, no un fallo.
_Avoid_: paquete incompleto, paquete truncado

## Piloto y promoción

**Preacuerdo del piloto**:
Lo que cliente y producto fijan antes de medir: caso de uso, segmento donde se espera actividad excepcional, escáneres previstos, población, operadores, ventanas, datos permitidos, método de comparación, responsables y forma de parar.
_Avoid_: plan de pruebas, contrato del piloto

**Caso de uso IT**:
La situación del cliente que el piloto quiere resolver, por ejemplo una credencial denegada en el señuelo de la intranet. No es un caso: no tiene corte ni originales.
_Avoid_: caso (a secas), caso IT

**Escenario de triage**:
Una situación comparable que los operadores investigan en el piloto para medir el triage. Se elige por pares para que la mitad se resuelva con cada brazo.
_Avoid_: caso (a secas), ejercicio

**Brazo**:
La forma de investigar un escenario de triage: con los logs o con la consola. Cada escenario pasa por los dos brazos, con operadores distintos.
_Avoid_: grupo, variante

**Adjudicación ciega**:
La revisión del resultado de cada tarea de triage por alguien que no sabe con qué brazo ni qué operador la hizo.
_Avoid_: corrección, evaluación

**Ejercicio PSIRT**:
El ensayo del titular y el suplente del PSIRT, desde la recepción de la vulnerabilidad hasta el informe final, contra los plazos del CRA. Cada envío lleva su acuse.
_Avoid_: simulacro (a secas), tabletop

**Supuesto notificable**:
Lo que activa los avisos del CRA: una vulnerabilidad explotada activamente o un incidente grave. Si un supuesto aplica lo decide su responsable, a la fecha de la release.
_Avoid_: incidente (es del colector), escenario

**Acta de piloto**:
La constancia de la decisión sobre la versión pilotada: lo observado, los objetivos acordados, lo pendiente y la decisión (promover, corregir y repetir, o suspender). Sin todos los datos, la promoción queda pendiente. La firman el cliente y los responsables.
_Avoid_: informe del piloto, benchmark


## Entrega comercial

**Alcance de la entrega**:
Lo que el proveedor se compromete a sostener en una versión entregada: en qué sistemas y con qué versiones funciona cada componente, sus objetivos de servicio, el canal de soporte, quién responde a las vulnerabilidades y quién le suple, cómo llegan parches y avisos, y su fin de soporte.
_Avoid_: contrato (es el documento comercial), SLA a secas

**Activo entregado**:
Cada cosa que llega al cliente con sus propios derechos y ciclo de vida: sensor, consola, reglas y perfiles, informes y evidencia, datasets o pesos de modelos. Uno que no se entrega consta como tal y no se promete.
_Avoid_: componente (es una pieza del bundle con su decisión de licencia), artefacto

**Cierre de derechos**:
Lo que consta de un activo entregado antes de entregarlo: licencia, avisos, destinatario, derechos, propósito, vigencia y retirada, aprobado por una persona. Sin aprobación queda pendiente y tiene un dueño.
_Avoid_: decisión de licencia (es la de un componente), licencia global

**Expediente de entrega**:
La prueba de que una entrega concreta está lista, en cuatro partes enlazadas: el código y su build, el despliegue en el cliente, el acta de piloto y las aprobaciones de personas. Dice qué activo llega, cómo se comprueba que es el aceptado y qué cobertura recibe.
_Avoid_: expediente a secas (se confunde con un caso), informe de entrega

**Entrega aceptada**:
Una entrega cuyo expediente está completo y cuya versión entregada es la que el cliente aceptó. Mientras falte algo la versión sigue candidata, y cada pendiente tiene su dueño.
_Avoid_: release (es un canal), entrega firmada, go-live


## Priorización asistida

**Instante de decisión**:
El momento en que se ordena una sesión técnica para revisión: poco después de que el colector reciba su primer evento. Sólo cuenta lo recibido hasta entonces, aunque algo observado antes llegue más tarde.
_Avoid_: timestamp, hora de la sesión

**Turno de revisión**:
La cola que el SOC revisa en un turno, con un presupuesto fijo de K revisiones acordado antes de evaluar. Una sesión entra en la cola del turno siguiente a su instante de decisión.
_Avoid_: ventana (es del piloto), lote

**Positivos@K**:
Cuántas de las K primeras sesiones de un turno resultaron, tras la adjudicación, merecer investigación. Es la medida con la que se comparan la regla y el modelo.
_Avoid_: precisión, accuracy

**Etiqueta desconocida**:
La de una sesión que nadie adjudicó dentro de su turno de revisión, o cuyos revisores discreparon sin adjudicación. Ni positiva ni negativa.
_Avoid_: negativa por defecto, sin alerta

**Campaña**:
Sesiones casi duplicadas (el mismo bot, payload o familia) que se tratan como una sola unidad: nunca se reparten entre el entrenamiento y la evaluación.
_Avoid_: caso (es la investigación), cluster

**Abstención**:
Cuando el modelo no puntúa una sesión porque le falta algo para hacerlo con fundamento (un hueco, una fuente impugnada o un esquema desconocido). La sesión sigue en la cola según la regla.
_Avoid_: error, puntuación cero

**Snapshot del dataset**:
La foto inmutable y firmada de las sesiones de un tenant con las que se entrena y evalúa, con su finalidad, usos permitidos, vencimiento y particiones. Al vencer el permiso deja de usarse.
_Avoid_: exportación (es un paquete evidence/1), copia (es de la consola)

**Modelo apto**:
El modelo cuya mejora sobre la regla y el orden cronológico se sostiene con confianza en un periodo futuro y en un sensor que nunca vio, sin empeorar los casos críticos ni el coste. Sólo un modelo apto entra en sombra.
_Avoid_: candidato (candidata es un canal), modelo promovido

**Sombra**:
El modelo puntúa las sesiones reales pero la cola sigue ordenada por la regla; sirve para comparar ambos turno a turno antes de que una persona lo active.
_Avoid_: canario (es de las actualizaciones), beta

**Alias activo**:
Lo que ordena de verdad la cola de un tenant: la regla o un modelo concreto. Sólo una persona lo pasa de la regla a un modelo.
_Avoid_: modelo en producción, despliegue

**Vuelta a la regla**:
Desactivar el modelo de un tenant y ordenar otra vez con la regla, porque venció el permiso, cambió el esquema, hubo drift o coste excesivo, o quedó por debajo de la regla en dos turnos revisados.
_Avoid_: rollback (es de las actualizaciones), apagado


## Modalidades

**Modalidad**:
Dónde corre el producto y qué sale de casa del cliente. El **on-prem dedicado** es la de partida y no envía nada al proveedor; el **híbrido** añade sólo lo que permite un contrato de salida; el **gestionado** lo opera el proveedor con sus propios límites por tenant. Una modalidad distinta del on-prem dedicado está deshabilitada mientras su expediente no esté completo.
_Avoid_: despliegue, SaaS a secas, cloud

**Expediente de modalidad**:
Lo que debe constar antes de habilitar una modalidad: la necesidad validada, su alcance y responsable, el contrato de salida, residencia, soporte, incidentes, exportación, borrado, cómo se medirá la salida desde fuera, los acuerdos aplicables, y una revisión independiente y la decisión de una persona sobre esa versión del contrato de salida.
_Avoid_: expediente a secas, expediente de entrega (es el de una versión)

**Contrato de salida**:
La lista exacta de lo que puede salir hacia el proveedor en la modalidad híbrida: con qué finalidad, qué campos de cada flujo y hacia qué destinos, hasta cuándo. Lo que no nombra no sale, tampoco ante un error.
_Avoid_: contrato a secas (es el documento comercial), telemetría

**Flujo de salida**:
Cada clase de envío que nombra un contrato de salida, como la salud de los sensores o las features. También pueden identificar al cliente, así que cada uno lleva sus propios campos.
_Avoid_: canal (es de las releases), stream

**Monitor de salida**:
Quien mira desde fuera del cliente lo que de verdad sale, y lo compara con el contrato de salida.
_Avoid_: monitor de red (es la salud del sensor vista por la pasarela), auditoría

**Retirada del cliente**:
Borrar del lado del proveedor todo lo recibido de un cliente, con su clave, de modo que no se pueda restaurar ni recibir nada más.
_Avoid_: retirada del sensor, baja, borrado por retención


## Industrial

**Perfil industrial**:
Los plugins del catálogo de plugins pensados para entornos OT, separados de los IT: un perfil de sensor que activa alguno no activa plugins IT, y ninguno se abre sin un expediente de emplazamiento válido, aunque lo pida la gestión. Nunca hacen de proxy ni controlan el proceso real.
_Avoid_: perfil a secas (es el de despliegue), modo OT, plugin OT a secas

**Expediente de emplazamiento**:
Lo que debe constar para abrir el perfil industrial en un sitio concreto: propietario, gemelo o laboratorio, evaluación de disponibilidad y de seguridad funcional, ventana de cambio, límites de red, mecanismo de parada independiente, responsable OT y la autorización específica para el laboratorio. Lo firma el responsable OT para un sensor. El trabajo en planta necesita una decisión posterior del cliente.
_Avoid_: expediente a secas, expediente de modalidad (es el de gestionado o híbrido), expediente de entrega (es el de una versión)

**Responsable OT**:
La persona del cliente que responde del entorno industrial y firma su expediente de emplazamiento con una clave propia, distinta de la de la gestión.
_Avoid_: administrador, responsable de planta a secas

**Ventana de cambio**:
El intervalo acordado con el responsable OT en el que el perfil industrial puede estar abierto; al cerrarse, se para.
_Avoid_: ventana a secas (es del piloto), ventana de mantenimiento
