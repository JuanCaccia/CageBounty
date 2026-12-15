# Manual de Uso de la Interfaz Web Local de CageBounty (`cagebounty ui`)

Este manual explica cómo usar la interfaz web local de **CageBounty** paso a paso, pensado para personas que tienen nociones básicas de web o sistemas pero **no son especialistas en ciberseguridad**.

> **Regla de oro antes de empezar:** CageBounty está diseñado para probar aplicaciones **tuyas**, laboratorios locales (`127.0.0.1`), o programas públicos con permiso explícito (**VDP** — *Vulnerability Disclosure Program* — o *Bug Bounty*). **Nunca** ejecutes pruebas contra sitios o APIs donde no tengas autorización escrita.

---

## 1. ¿Qué es CageBounty y qué hace (y qué NO hace)?

Imagina que estás revisando una aplicación web donde cada usuario tiene sus propios pedidos, facturas o perfil, y además existen funciones reservadas para administradores. Un error muy frecuente en aplicaciones reales es que el servidor **olvida comprobar permisos** antes de devolver datos o ejecutar una acción.

**CageBounty** automatiza de forma ordenada y segura la comprobación de esos permisos, guardando evidencia verificable y ayudándote a redactar un reporte responsable.

- **Qué SÍ hace:**
  - Ejecuta exactamente **3 peticiones controladas** por caso para demostrar con certeza si existe o no una falla de control de acceso.
  - Trabaja por defecto **en modo lectura** y solo en tu computadora (`127.0.0.1`).
  - Cuando probás un objetivo real autorizado (un VDP), aplica **7 barreras de seguridad**: política escrita de alcance, vista previa sin tráfico (*Dry-Run*), aprobación humana explícita, límite de velocidad, botón de parada de emergencia (*Kill-Switch*), protección contra IPs internas y registro de auditoría verificable.
  - Nunca guarda contraseñas, cookies de sesión ni tokens secretos en disco ni en los reportes.
- **Qué NO hace:**
  - No escanea sitios enteros ni hace fuerza bruta.
  - No modifica datos de otros usuarios (las operaciones que modifican datos están bloqueadas por defecto).
  - No envía reportes automáticamente a ningún programa: siempre genera un borrador local para que **vos lo revises** antes de decidir si reportarlo.

---

## 2. Conceptos clave explicados simple

Si recién te acercás a la seguridad web, estos 8 términos son todo lo que necesitás entender para manejar la interfaz con confianza:

1. **BOLA / IDOR (acceso horizontal entre usuarios iguales):**
   Ocurre cuando el **Usuario A** le pide al servidor un recurso que pertenece al **Usuario B** (por ejemplo, cambiando `/api/orders/101` por `/api/orders/102`) y el servidor se lo entrega sin verificar que el pedido `102` no es de A.
2. **BFLA (acceso vertical entre roles distintos):**
   Ocurre cuando un **usuario común** (`member`) llama a una función que debería ser solo para **administradores** (por ejemplo `/api/admin/audit-summary`) y el servidor la ejecuta igual.
3. **Los 3 veredictos posibles:**
   - **`CONFIRMED` (rojo):** se demostró de forma exacta que el servidor entregó el dato o ejecutó la función sin permiso.
   - **`DISPROVEN` (verde):** el servidor bloqueó correctamente el acceso (por ejemplo respondió `403 Forbidden` o `404 Not Found`) y no filtró ningún dato.
   - **`UNRESOLVED` (ámbar):** algo no cerró (por ejemplo el token expiró, el servidor devolvió otro formato o hubo un error de red). CageBounty es **fail-closed**: ante la mínima duda, **nunca** da un falso positivo ni un falso negativo; te marca `UNRESOLVED` y te explica por qué.
4. **Marcador sintético (`marker`):**
   Es un texto inventado y único que **vos mismo cargás en tu cuenta de prueba** (por ejemplo, ponés `SYNTH_TEST_BOB_002` en la nota o dirección de tu cuenta B). Así CageBounty puede verificar con 100 % de precisión si la cuenta A logró leer ese dato, **sin tocar nunca datos personales reales ni cuentas de terceros**.
5. **Tokens runtime en RAM:**
   Para hacer las pruebas, CageBounty necesita las credenciales de tus dos cuentas de prueba (por ejemplo un token JWT, una API key o una cookie de sesión). En la UI esos tokens se guardan **solo en la memoria RAM** del proceso Python mientras la UI está abierta: nunca se guardan en los archivos `.json`, ni en SQLite, ni en `localStorage` del navegador. Cuando cerrás la UI o tocás **Limpiar toda la RAM**, desaparecen por completo.
6. **VDP y Program Policy (`AuthorizedProgramPolicy`):**
   Un **VDP** es un programa donde una empresa publica reglas claras autorizando a investigadores a reportar fallas de seguridad de buena fe. En CageBounty volcás esas reglas en una **Policy**: qué dominios exactos están dentro del alcance (`in_scope_origins`), qué rutas están permitidas, cuáles están prohibidas (`out_of_scope_*`) y cuántas peticiones por minuto como máximo permitís enviar.
7. **Dry-Run, Plan Digest (SHA-256) y Kill-Switch:**
   Antes de enviar una sola petición a un servidor real, CageBounty hace un **Dry-Run** (simulación con **0 tráfico de red**): te muestra exactamente qué URLs y métodos va a usar y calcula una huella digital única (**`Plan Digest` SHA-256**). Solo cuando revisás el plan y lo aprobás explícitamente se ejecuta. Si en cualquier momento querés frenar todo, activás el **Kill-Switch** (*Emergency Stop*).
8. **Archivo HAR:**
   Es una grabación estándar de tráfico HTTP que podés descargar directo desde Chrome o Firefox (`F12` → pestaña **Network / Red** → clic derecho → *Save all as HAR with content*). CageBounty puede leer un HAR (o dos HARs, de tu Cuenta A y tu Cuenta B) para proponerte casos de prueba automáticamente, descartando tus tokens antes de guardar los borradores.

---

## 3. Cómo abrir la interfaz local

Desde la carpeta del repositorio de CageBounty, ejecutá en tu terminal:

```bash
uv run cagebounty --data-dir ~/cb-data ui --workspace ~/cb-workspace --port 8787
```

Qué significa cada opción:
- **`--data-dir ~/cb-data`:** carpeta donde CageBounty guarda la base de evidencias (`evidence.db`), cuerpos redactados y el registro de auditoría (`audit.jsonl`).
- **`--workspace ~/cb-workspace`:** carpeta donde la UI organiza tus archivos editables en tres subcarpetas: `cases/`, `policies/` y `suites/`.
- **`--port 8787`:** puerto local donde escuchará la interfaz (por defecto `8787`).

Verás en la terminal algo como:
```text
CageBounty local UI listening on http://127.0.0.1:8787 (127.0.0.1 only)
Workspace : /home/usuario/cb-workspace
Data dir  : /home/usuario/cb-data
Press Ctrl+C to stop.
```

Abrí **`http://127.0.0.1:8787`** en tu navegador.

> **¿Es seguro tenerla abierta?** Sí: la UI escucha exclusivamente en `127.0.0.1` (nadie en tu red puede acceder), rechaza peticiones desde otras pestañas o dominios, exige un token de sesión único generado al arrancar y bloquea scripts externos (*Content-Security-Policy* estricta).

---

## 4. Recorrido por la interfaz (barra lateral + 5 pantallas)

### Barra lateral (visible siempre a la izquierda)

Además del menú para cambiar entre las 5 pantallas, abajo a la izquierda tenés dos controles permanentes de seguridad:

1. **Kill-Switch (`INACTIVO` / `ACTIVO`):**
   - Presioná **Activar Emergency Stop** para detener inmediatamente cualquier ejecución *Live* (actual o futura) antes de que salga una nueva petición a red.
   - Mientras esté en rojo (`ACTIVO`), toda corrida Live frenará automáticamente con `IDOR-UNRESOLVED-EMERGENCY-STOP`.
2. **Tokens Runtime (`Gestionar RAM / Env`):**
   - Muestra cuántas variables de credenciales están listas (por ejemplo `2/5 activos`).
   - Al abrir el modal **Credenciales Runtime (RAM-only)** podés ver el origen de cada variable:
     - **`SHELL`:** ya la habías exportado en tu terminal antes de abrir la UI.
     - **`RAM`:** la cargaste desde este formulario y vive solo en la memoria de Python.
     - **`UNSET`:** todavía no tiene valor.
   - Para cargar un token: escribí el nombre de la variable (ej. `CAGEBOUNTY_TOKEN_A`), pegá el valor de tu cuenta de prueba y tocá **Guardar en RAM**. El campo de contraseña se vacía al instante y el valor nunca vuelve al navegador.
   - Al terminar tu sesión, presioná **Limpiar toda la RAM** (o cerrá `cagebounty ui` con `Ctrl+C`).

---

### Pantalla 1: `Dashboard` — Vista general y salud

Es tu punto de partida:
- **Tarjetas superiores (KPIs):** total de corridas `CONFIRMED`, `DISPROVEN`, `UNRESOLVED` y cantidad de archivos en tu workspace (`casos`, `policies` y `suites`).
- **Indicador `Audit: VALID` (arriba a la derecha):** verifica en vivo la cadena SHA-256 de `audit.jsonl` (el historial inmutable de tus dry-runs y ejecuciones Live). Si alguien alteró el archivo manualmente, aparecerá `CORRUPT`.
- **Runs recientes:** lista de las últimas ejecuciones; tocando **Ver** saltás directo al detalle completo en `Runs`.
- **Credenciales runtime detectadas:** resumen rápido para confirmar que tus tokens (`CAGEBOUNTY_TOKEN_A`, `CAGEBOUNTY_TOKEN_B`, etc.) estén cargados antes de ejecutar.

---

### Pantalla 2: `Cases` — Crear, importar, editar y organizar

Tiene 4 pestañas internas para cubrir todo el ciclo de preparación:

#### A) `Casos, Policies y Suites`
- A la izquierda ves tus archivos organizados en tres bloques: **Casos**, **Program Policies (VDP)** y **Suites**.
- Cada caso muestra una etiqueta rápida, por ejemplo: `BOLA · local`, `BFLA · local`, `BOLA·GQL · live`.
- Al hacer clic en cualquiera, se abre en el **Editor JSON validado** a la derecha.
  - Podés modificar campos manualmente y tocar **Validar y Guardar**: CageBounty valida el esquema estricto **antes** de escribir en disco. Si hay un error (por ejemplo un campo mal escrito o un token pegado por accidente donde va un marcador), rechaza el guardado y te explica el motivo.
  - En un caso BOLA local aparece el botón **Promover a Live**: convierte un borrador revisado en un caso `schema_version: 3` listo para un VDP real, verificando que cumpla con la Policy elegida y pidiéndote confirmar explícitamente que revisaste los marcadores sintéticos (**0 tráfico de red**).

#### B) `Nuevo Caso (BOLA / BFLA / GraphQL)`
Formulario guiado para crear un caso desde cero sin escribir JSON a mano:
- **Motor determinista:** elegí `BOLA / IDOR` (comparar Usuario A vs. Usuario B sobre un objeto) o `BFLA` (comparar Admin vs. Usuario común sobre una operación).
- **Modo de destino:** `Local` (pruebas en `127.0.0.1:<puerto>`) o `Live HTTPS` (para un VDP con `https://...`).
- **Path template:**
  - En BOLA suele incluir `{resource_id}`, por ejemplo `/api/v1/orders/{resource_id}` (o bien `/api/v1/order` si el ID viaja en query params o en el body JSON).
  - En BFLA es una ruta concreta sin `{resource_id}`, por ejemplo `/api/v1/admin/audit-summary`.
- **Auth scheme:** `bearer` (`Authorization: Bearer ...`), `header` (ej. `X-API-Key`) o `cookie` (ej. `session`).
- **Marker JSON path / Resource ID JSON path:** la ruta dentro del JSON de respuesta donde aparece tu marcador sintético y el ID del recurso (usando puntos para bajar niveles, ej. `data.order.note` o `data.items.[0].secret`).
- **Soft-404 / códigos de rechazo:** algunas APIs reales devuelven `HTTP 400` en vez de `404`, o devuelven `HTTP 200` con `{"data": null}` cuando algo no existe. En los campos *Negative / Disproven statuses* o *empty JSON path* le indicás exactamente cómo responde esa API sin relajar las reglas de confirmación.
- **Opciones avanzadas (desplegable):** GraphQL (`operationName`, `query`, `variables`), headers auxiliares no secretos (`X-Tenant-ID: acme`), query params, CSRF runtime y el **doble opt-in** si necesitás habilitar una operación mutante sobre un recurso canario propio.

#### C) `Nueva Policy VDP`
Creás el archivo `AuthorizedProgramPolicy` que encierra el alcance de tu VDP:
- **Nombre y URL del programa (`https://...`)** + **tu handle de investigador** (se añade como header identificatorio en las peticiones si el programa lo pide).
- **Rate limit (req/min):** para empezar en un VDP, un valor conservador como `5` o `6` req/min es ideal.
- **In-scope origins:** uno por línea, exactos con `https://` (ej. `https://api.programa.com`, sin wildcards ni IPs).
- **In-scope path prefixes:** prefijos permitidos (ej. `/api/v1/`).
- **Out-of-scope hosts / path prefixes:** exclusiones con prioridad absoluta (*deny-wins*), por ejemplo `/api/v1/admin` o `payments.programa.com`.

#### D) `Importar HAR / Burp`
La forma más rápida de pasar tráfico real a borradores seguros:
- **Captura A (obligatoria):** subí el `.har` (o `.xml` de Burp) grabado mientras navegabas con tu **Cuenta A**.
- **Captura B (opcional — modo A/B recomendado):** subí el `.har` grabado en las mismas pantallas con tu **Cuenta B**. CageBounty compara ambas capturas **en memoria**, empareja automáticamente `resource_a_id` y `resource_b_id`, y sugiere el `marker_json_path` correcto **sin guardar en disco ningún dato personal ni token**.
- Al terminar, te muestra cuántas entradas inspeccionó, cuántos borradores creó (en `cases/` + una suite en `suites/`) y el **desglose exacto de por qué se descartó cada entrada** (por ejemplo `static_asset`, `no_resource_id_parameter`, `duplicate_signature` o `graphql_mutation_requires_opt_in`).

---

### Pantalla 3: `Execute` — Revisar plan, Dry-Run, aprobar y ejecutar

Acá decidís si corrés en modo **Local (`127.0.0.1`)** o **Live VDP (Gate 1–7)**:

#### Modo Local (`127.0.0.1`)
- Elegís un **Caso individual** o una **Suite**.
- Elegís el destino local:
  - **Mock local (vulnerable):** levanta un servidor de práctica interno con la falla activada (útil para comprobar que tu caso detecta `CONFIRMED`).
  - **Mock local (secure):** levanta el mismo servidor pero protegido (útil para comprobar que detecta `DISPROVEN`).
  - **Servicio local en `127.0.0.1:<port>`:** apunta a un laboratorio que vos tengas corriendo localmente (como VAmPI en `5000` o OWASP Juice Shop en `3000`).
- Tocás **Ejecutar en Local** y ves el resultado estructurado al instante, con accesos directos a `Runs` y `Reports`.

#### Modo Live VDP (Gate 1–7)
En modo Live **nunca se dispara tráfico en un solo clic**. El flujo tiene 2 pasos obligatorios:
1. Elegís el caso (o suite) Live (`schema_version: 3`) y su **AuthorizedProgramPolicy**, y presionás **1. Generar Dry-Run Plan (0 tráfico)**.
2. Aparece el panel **Revisión de Dry-Run & Aprobación Humana (Gate 5)**:
   - Leé el plan completo: programa, origen exacto `https://...`, los 3 controles planeados, límite de velocidad y el **`Plan Approval Digest (SHA-256)`**.
   - Verificá que el Kill-Switch esté `INACTIVO` y que tus tokens estén cargados en **Gestionar RAM / Env**.
   - Tildá la casilla de confirmación humana y recién ahí se habilita **2. Aprobar Plan y Ejecutar Live**.
   - Cada paso queda registrado y encadenado criptográficamente en `audit.jsonl`.

---

### Pantalla 4: `Runs` — Historial, controles, evidencias y comparador

- **Historial filtrable:** filtrá por veredicto (`CONFIRMED`, `DISPROVEN`, `UNRESOLVED`) o buscá por nombre de caso / dominio.
- **Detalle de corrida (al tocar `Detalle`):**
  - Resumen arriba: Veredicto + `Rule ID`, Estado, Target, `Reason Codes`, `Config Digest` y estado de integridad SHA-256.
  - **Tabla de los 3 controles:** muestra cada petición ejecutada en orden (`1`, `2`, `3`), método, URL redactada, código HTTP (`200`, `401`, `403`, `404`), **Estructura JSON (sin valores)** (por ejemplo `object{resource:object{id:str, marker:str}}`) e integridad (`VALID`).
  - **Diagnóstico `UNRESOLVED`:** si la corrida terminó `UNRESOLVED`, aparece una tarjeta ámbar indicando el status real, el `Content-Type`, la estructura JSON observada, la causa exacta y una sugerencia concreta (por ejemplo ajustar `marker_json_path` o `negative_expected_statuses`), **sin exponer nunca datos sensibles**.
  - **Botones de acción:**
    - **Verificar SHA-256:** recalcula todos los hashes de los cuerpos y registros almacenados para confirmar que nada se corrompió.
    - **Abrir en Reports:** te lleva esa corrida directo a la pantalla de reportes.
    - **Purgar:** borra definitivamente la evidencia local de esa corrida (pide confirmación).
- **Comparar dos corridas:** elegí una corrida **Run A** (ej. antes de un arreglo, `CONFIRMED`) y una **Run B** (ej. después del arreglo, `DISPROVEN`) y tocá **Comparar** para ver el resumen de transición y confirmar si la configuración (`config_digest`) fue idéntica.

---

### Pantalla 5: `Reports` — Inspeccionar y exportar reportes

- Elegí la corrida, la **Plantilla** y el **Formato** (`Markdown` o `JSON`):
  - **Responsible Disclosure (recomendado para VDP):** genera un borrador completo listo para revisión humana con resumen ejecutivo, matriz de los 3 controles, digests SHA-256, lista de verificación de remediación y bloque de reproducción con comandos **`curl` redactados** (sin secretos).
  - **Reporte técnico estándar:** formato compacto orientado a auditoría interna.
- **AI Advisor (opcional, deshabilitado por defecto):** si querés, podés agregar un comentario consultivo `Offline determinista` o `Ollama local (127.0.0.1)`. La IA nunca puede cambiar el veredicto determinista ni ejecutar peticiones.
- Tocá **Generar vista previa**, revisá todo el contenido y usá **Copiar** o **Descargar** (`.md` / `.json`).

---

## 5. Dos ejercicios prácticos de principio a fin

### Ejercicio A — Práctica 100 % local en 5 minutos (sin riesgo ni Docker)

1. Abrí una terminal y levantá la UI en una carpeta temporal:
   ```bash
   mkdir -p /tmp/cb-practica-data /tmp/cb-practica-ws
   uv run cagebounty --data-dir /tmp/cb-practica-data ui --workspace /tmp/cb-practica-ws --port 8787
   ```
2. Entrá a `http://127.0.0.1:8787`.
3. Tocá **Gestionar RAM / Env** y cargá dos tokens de prueba:
   - `CAGEBOUNTY_TOKEN_A` = `synth-demo-alpha-0001`
   - `CAGEBOUNTY_TOKEN_B` = `synth-demo-bravo-0002`
4. Andá a **Cases → Nuevo Caso**, creá `mi-primer-bola.json` (Motor `BOLA`, Modo `Local`, Puerto `18801`, dejá los valores por defecto) y tocá **Crear archivo**.
5. Andá a **Execute** (modo `Local`):
   - Ejecutá `mi-primer-bola.json` con **Mock local (vulnerable)** → verás **`CONFIRMED`**.
   - Ejecutá el mismo caso con **Mock local (secure)** → verás **`DISPROVEN`**.
6. Andá a **Runs**: abrí el detalle de la corrida `CONFIRMED`, tocá **Verificar SHA-256** (`VALID`), y abajo en **Comparar dos corridas** compará la `CONFIRMED` contra la `DISPROVEN`.
7. Andá a **Reports**: elegí la corrida `CONFIRMED`, seleccioná **Responsible Disclosure** y tocá **Generar vista previa**. Comprobá que el reporte no contiene `synth-demo-alpha-0001`.
8. Al terminar, tocá **Limpiar toda la RAM** y frená la terminal con `Ctrl+C`.

---

### Ejercicio B — Checklist paso a paso para tu primer VDP real

1. **Leé las reglas del VDP completo** (alcance, exclusiones, límite de tráfico, si piden algún header con tu handle, y si permiten crear 2 cuentas propias de prueba).
2. **Creá tu Policy en `Cases → Nueva Policy VDP`** cargando solo los dominios/rutas en alcance, todas las exclusiones en `Out-of-scope` y un rate limit bajo (`5–6 req/min`).
3. **Prepará 2 cuentas de prueba propias (Cuenta A y Cuenta B):**
   - En un campo inofensivo de Cuenta A (ej. nota o título de borrador) poné un texto sintético como `SYNTH_VDP_A_001`.
   - En el mismo tipo de campo de Cuenta B poné `SYNTH_VDP_B_002`.
4. **Grabá dos archivos HAR (solo endpoints de lectura):**
   - Navegá en una ventana privada con Cuenta A viendo tu propio recurso → guardá `cuenta-a.har`.
   - Navegá en otra ventana privada con Cuenta B viendo su propio recurso → guardá `cuenta-b.har`.
5. **Importá ambos HAR en `Cases → Importar HAR / Burp`** (Captura A + Captura B). Revisá el borrador generado en el editor JSON:
   - Confirmá `resource_a_id`, `resource_b_id`, `negative_resource_id` (un ID inexistente), `marker_a`, `marker_b` y `marker_json_path`.
   - Confirmá que **no** sea una mutación y que el método sea `GET` o una query de solo lectura.
6. **Promové el borrador a Live** con el botón **Promover a Live** usando tu Policy VDP.
7. **Cargá tus tokens reales de Cuenta A y Cuenta B en `Gestionar RAM / Env`** (viven solo en RAM).
8. **Andá a `Execute → Live VDP (Gate 1–7)`:**
   - Tocá **1. Generar Dry-Run Plan (0 tráfico)** y revisá cada URL del plan.
   - Si todo coincide con el alcance del VDP, tildá la confirmación y tocá **2. Aprobar Plan y Ejecutar Live**.
9. **Analizá el resultado en `Runs`:**
   - Si dio `UNRESOLVED`, mirá las tarjetas de **Diagnóstico** (ej. el servidor respondió `400` en vez de `404` o `200 {"data": null}`) y ajustá el contrato en `Cases` si corresponde.
   - Si dio `DISPROVEN`, el endpoint está bien protegido.
   - Si dio `CONFIRMED`, verificá integridad en `Runs`, generá el borrador en `Reports → Responsible Disclosure`, **revisalo manualmente línea por línea** (reemplazando cualquier `[REDACTED]` en el `curl` por placeholders claros como `<TOKEN_CUENTA_A>`) y recién ahí redactá tu envío en la plataforma del VDP.
10. **Limpieza final:** presioná **Limpiar toda la RAM** en la UI y verificá que no quedaron credenciales en disco.

---

## 6. Preguntas frecuentes y resolución rápida de dudas

- **¿Por qué una corrida me dio `UNRESOLVED`?**
  Porque algún control no cumplió exactamente el contrato esperado (por ejemplo: tu token venció y devolvió `401`, el ID inexistente devolvió `400` o `200 {"data": null}` en vez de `404`, o `marker_json_path` apunta a un campo distinto al JSON real). Abrí el detalle en **Runs** y leé la tarjeta de **Diagnóstico**: te muestra la estructura JSON (sin valores) y qué parámetro ajustar.
- **¿Por qué en el bloque `curl` del reporte aparece `Authorization: Bearer [REDACTED]`?**
  Es una medida defensiva extra: el servidor de la UI redacta automáticamente cualquier patrón `Bearer <...>` en las respuestas JSON para garantizar cero fugas. Antes de enviar un reporte al VDP, podés dejar `[REDACTED]` o cambiarlo manualmente por un placeholder legible como `<TOKEN_USUARIO_A>`.
- **¿Qué pasa si cierro la terminal o reinicio mi computadora?**
  Todo lo guardado en `--workspace` (casos, policies, suites) y en `--data-dir` (evidencias e historial BOLA + `audit.jsonl`) se conserva en disco. Los tokens cargados en **RAM** y las corridas BFLA en memoria se limpian automáticamente al cerrar `cagebounty ui`.
- **¿Puedo romper algo en un servidor real usando esta UI?**
  Mientras uses operaciones de solo lectura (`GET` o queries `POST`/GraphQL), respetes un rate limit bajo (`5–6 req/min`) y trabajes exclusivamente sobre tus 2 cuentas de prueba propias dentro del alcance del VDP, el impacto es mínimo (solo 3 peticiones por ejecución). Las operaciones mutantes (`PUT`, `PATCH`, `DELETE`, `mutation` GraphQL) están bloqueadas por defecto y requieren doble opt-in explícito.
