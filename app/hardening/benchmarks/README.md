# Catálogos de hardening

Las reglas usan el formato determinista: `id`, `entity`, `scope`,
`quantifier`, `checks` y `output_template`. Cada condición usa `operator` y
`value`; los grupos anidados usan `logic` y `checks`. Los filtros utilizan
`where` y las precondiciones `precondition`.
En reglas con `aggregation: count`, `where` filtra los registros antes de
contarlos; sin filtro se cuentan todos los registros disponibles.

La lógica de cada grupo debe ser `AND` u `OR`, incluso cuando no existan
registros. Los límites de firmware son inclusivos y comparan versiones
normalizadas: `7.4` y `7.4.0` son equivalentes; el operador `version_gte`
usa la misma normalización. Los límites inválidos o
invertidos se rechazan; una versión de dispositivo inválida hace que una
regla con límites sea no aplicable. Si se declaran límites tanto en la regla
como en `compatibility`, ambos deben cumplirse.
En `version_gte`, un valor esperado inválido se rechaza al validar la regla;
una versión observada inválida no supera la condición.
Para campos con puntos, una clave literal tiene prioridad sobre una ruta
anidada. Los aliases y defaults de firmware siguen aplicándose cuando no se
encuentra un valor utilizable.
En auditorías conectadas, el evaluador recibe los campos originales de la API
para conservar la procedencia de los defaults y priorizar el campo solicitado
frente a sus aliases. La selección WAN utiliza una vista normalizada sin
reemplazar esos datos originales; otros consumidores del recolector siguen
recibiendo datos normalizados por defecto.

Las plantillas `passed`, `partial`, `failed` y `not_applicable` contienen
`finding` y `evidence`. Un control parcialmente conforme tiene estado
`PARTIAL` cuando su puntuación alcanza el porcentaje configurado en la
variable de entorno `PARTIAL_COMPLIANCE_THRESHOLD` (35 por defecto); por
debajo se clasifica como `FAILED`. Se admiten valores decimales mayores que
0 y hasta 100; con 100 no habrá controles parciales. La configuración se
lee al iniciar el backend y afecta únicamente las evaluaciones nuevas, sin
reclasificar reportes históricos. En colecciones se calcula sobre los elementos conformes; en
registros únicos, sobre las condiciones principales, respetando los grupos
lógicos. Con `quantifier: any` el resultado sigue siendo binario. La puntuación
global es el promedio de los controles aplicables.
El estado se decide antes del redondeo: si el redondeo cruza el umbral,
se conserva la precisión para evitar presentar una
calificación incompatible con el estado.

En `finding` y `evidence` se pueden usar `{scope}`, `{passed_count}`,
`{evaluated_count}`, `{failed_count}`, `{compliance_score}`, `{reason}`,
`{failed_items_summary}` y `{failed_items_reasons}`. Este último presenta el
identificador y los motivos de cada elemento no conforme, excluyendo fallos
de ramas lógicas que sí cumplen y protegiendo los valores sensibles. Los
motivos pueden incluir datos incompletos o referencias no resolubles, no solo
incumplimientos confirmados.
Por compatibilidad, un resultado `FAILED` con puntuación superior a cero usa
un texto predeterminado; para utilizar la plantilla `failed` también en ese
caso, configure `"use_for_nonzero_score": true` dentro de `output_template`
y redacte el mensaje sin asumir que la puntuación es cero. Las causas de no
aplicabilidad distintas de una colección vacía conservan su motivo real.

La evidencia reconstruida muestra la configuración observada: para registros
únicos utiliza `config ... end` y para colecciones, los bloques `edit ... next`
de los elementos incumplidos. Los valores sensibles permanecen protegidos.
La remediación se entrega por separado y no forma parte de esa evidencia.
El resultado textual se entrega en `details.finding_translation`, sin repetirlo
en `current_value`. Si una regla no aplica por compatibilidad, la versión de
firmware del backup se incluye en `details.evidence_summary`.

En las exportaciones PDF y Word, una evidencia estructurada con 10 o más
objetos evaluados se resume con los conteos de conformes, no conformes y
sin resultado, además de una lista única de campos evaluados, sin enumerar
los objetos. La evidencia completa se conserva en el sistema. Los reportes
históricos sin evidencia estructurada mantienen su texto original en la
exportación.

El inicializador sincroniza los catálogos de sistema con la base de datos.
Las reglas personalizadas existentes con `expected`, `forbidden`, `any_of`,
`all_of` u operadores anteriores deben migrarse antes de evaluarlas: el
motor rechaza ese formato para evitar resultados incorrectos.
La importación y exportación usan el formato plano: ya no aceptan la regla
anidada en `condition` ni `target_endpoint`. En el detalle, `id` es el código
de la regla y `database_id` es su identificador interno. Los snapshots
históricos mantienen sus datos anteriores y pueden no incluir las nuevas
plantillas o la evidencia reconstruida.

En cada servicio de auditoría, el parser de backups y el evaluador comparten
un catálogo de entidades cargado y validado una vez. Un catálogo ausente o
inválido produce un error explícito. El parser sigue seleccionando únicamente
los bloques CLI requeridos; el evaluador prepara los registros, sus defaults
y sus dependencias antes de ejecutar cada regla.
La selección de dependencias de reglas es común para auditorías conectadas
y backups. La lectura del árbol CLI está separada de la extracción de
entidades y mantiene la misma fachada de parser.

El parser registra el tiempo de parseo y las líneas omitidas. Con logging
`DEBUG`, el evaluador registra tiempos agregados de preparación, evaluación y
presentación, sin registrar valores de configuración ni evidencias.

## Operadores relacionales

Estos operadores son independientes del fabricante. Las entidades, campos y
criterios de comparación se definen en `value` de cada condición:

- `unique_by`: compara la firma del registro con los registros de `source`.
  La firma `fields` combina campos con normalización `casefold`, `exact` o
  `port_ranges`; `ip_interval` compara intervalos IP normalizados, con los
  tipos y campos de red y rango declarados por la regla. `field` identifica
  el registro evaluado y `source.key` identifica los registros comparados.
- `referenced_by`: busca el valor de `field` en los `fields` de una o más
  entidades `sources`, resolviendo opcionalmente `groups` anidados. Los
  valores que no representan objetos de la colección pueden declararse en
  `allowed_literals`; otras referencias desconocidas se informan.
- `references_resolve`: resuelve las referencias de `field` contra `target`,
  opcionalmente a través de `groups`; admite `allowed_literals`, `forbidden`
  y una condición `check` para evaluar cada registro resuelto.
- `references_subset`: verifica que todas las referencias de `field`, tras
  expandir `groups`, pertenezcan a `target`.

Cada `target` o `source` de unicidad tiene `__entity__` y `key`. Cada grupo
tiene `__entity__`, `key` y `members`; opcionalmente admite `children`,
`where`, `parent_where`, `defaults` y `key_default`. `item_key` indica la
clave de las referencias representadas como objetos y por defecto es `name`.
Las entidades declaradas mediante `__entity__` se recolectan automáticamente
tanto en backups como en auditorías en vivo. Las identidades y referencias se
comparan sin distinguir mayúsculas por defecto; `case_sensitive: true` activa
la comparación sensible. En firmas `fields`, `normalize: exact` conserva el
valor textual sin normalizar.

Por ejemplo, este control comprueba referencias usando nombres y campos
específicos del catálogo, sin codificarlos en el motor:

```json
{
  "field": "asset_id",
  "operator": "referenced_by",
  "value": {
    "sources": [{"__entity__": "inventory/jobs", "fields": ["resources"]}],
    "groups": [{"__entity__": "inventory/groups", "key": "id", "members": ["entries"]}],
    "item_key": "id"
  }
}
```

`switch` selecciona el primer caso cuya condición `when` cumple y evalúa su
`then`; sin caso coincidente el resultado no cumple. `port_ranges_exclude`
comprueba si los intervalos observados incluyen algún puerto de la lista
configurada. Los parámetros inválidos se rechazan al cargar la regla. Ciclos,
referencias no resolubles y comparaciones incompletas no producen cumplimiento;
una dependencia no disponible hace que el control sea no aplicable.

La campaña IPv4 de buenas prácticas situada fuera del backend usa estos
operadores. La tabla de servicios de FortiGate `custom` puede incluir
predefinidos; no estar referenciado en políticas no autoriza a eliminar un
objeto. Los puertos señalan riesgos potenciales, no demuestran la falta de
cifrado. En auditorías en vivo deben sincronizarse las capacidades del
dispositivo y concederse permisos de lectura para las entidades requeridas.
La migración `0013_fortiguard_log` añade la capacidad de registro FortiGuard
ausente a los snapshots existentes de FortiGate, sin sobrescribir entradas
guardadas. Si falta otra dependencia en las capacidades persistidas, la regla
se marca como no aplicable e indica el recurso faltante.

La migración `0010_deterministic_status` convierte los hallazgos históricos
`PARTIAL` en `FAILED`, suma sus contadores a los fallidos y recalcula los
puntajes. El downgrade no puede recuperar cuáles hallazgos eran parciales ni
sus puntajes originales; haga una copia de seguridad antes de migrar.
La migración `0011_remove_current_value` elimina la columna `current_value`;
su downgrade recrea la columna vacía, sin recuperar sus valores anteriores.
La migración `0012_restore_partial` restaura el estado y contador parcial y
recalcula los puntajes a partir de los hallazgos persistidos. Para datos que
pasaron por `0010`, identifica los posibles parciales por su puntuación
individual (35 % a menos de 100 %); no puede recuperar información perdida.
