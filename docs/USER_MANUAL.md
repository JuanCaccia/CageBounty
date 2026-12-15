# Manual de Uso — CageBounty

**CageBounty** es un asistente de investigación de seguridad *local-first* y *evidence-first* especializado en la verificación determinista de **Broken Access Control / IDOR (BOLA)** mediante controles experimentales reproducibles, redacción estricta previa al almacenamiento y verificación de integridad con SHA-256.

---

## 1. Modelo de seguridad y alcance

Antes de ejecutar cualquier comando, ten en cuenta las garantías no negociables de CageBounty:

- **Solo loopback `127.0.0.1`:** El MVP acepta únicamente `http://127.0.0.1:<puerto_autorizado>`. Rechaza cualquier dominio público, `localhost`, IPv6 (`::1`), IPs privadas RFC1918 y puertos distintos al autorizado explícitamente en la línea de comandos.
- **Cero DNS, cero proxies, cero redirects, cero retries:** `ScopePolicy` valida cada solicitud antes de cualquier socket; `HttpxTransport` ignora proxies de entorno (`trust_env=False`), deshabilita redirecciones (`follow_redirects=False`), deshabilita reintentos (`retries=0`), limpia cookies entre controles, lee por streaming raw (`iter_raw`) con tope de bytes y deadline total, y verifica la IP conectada del peer TCP (`127.0.0.1`).
- **Sin persistencia de secretos:** Las credenciales se pasan **solo en memoria** mediante variables de entorno. La redacción ocurre estrictamente **antes** del almacenamiento en SQLite, de los artefactos en disco, del cálculo de SHA-256 y de la exportación de reportes.
- **Veredicto puramente determinista:** El verificador emite únicamente `CONFIRMED`, `DISPROVEN` o `UNRESOLVED`. El asesor de IA es opcional, está deshabilitado por defecto y no tiene acceso a red, credenciales, SQLite ni autoridad sobre veredictos.
- **Límite honesto de integridad:** Los hashes SHA-256 locales detectan corrupción accidental y ediciones inconsistentes entre metadatos y artefactos; no proveen resistencia criptográfica frente a un atacante con acceso local de escritura tanto a la base SQLite como a los archivos de cuerpo, ni prueban la autenticidad de un servidor remoto.
- **Fuera de alcance:** Testing contra objetivos públicos en vivo, escaneo autónomo, crawling, fuzzing, descubrimiento de endpoints y envío automático de reportes.

---

## 2. Requisitos e instalación

- **Python:** `>= 3.12` (recomendado `3.13.5`, fijado en `.python-version`)
- **Gestor de paquetes:** `uv`
- **Opcional:** `docker` (para ejecutar laboratorios vulnerables locales como VAmPI)

```bash
uv sync

# Verificar instalación y suite completa (unit + integración + seguridad + lint + tipos)
uv run pytest
uv run ruff check .
uv run mypy
```

---

## 3. Conceptos clave

### 3.1 Flujo fijo de tres controles
Cada ejecución congela un plan inmutable de tres solicitudes secuenciales (`GET`), ejecutadas con la identidad A:

1. **`POSITIVE` (control positivo):** Identidad A solicita su propio recurso (`resource_a_id`). Debe devolver `200` JSON con `marker_a` exacto en el campo configurado (`fixture_contract.marker_json_path`). Demuestra que la autenticación y el contrato funcionan.
2. **`NEGATIVE` (control negativo):** Identidad A solicita un recurso inexistente (`negative_resource_id`). Debe devolver `404` (o los códigos 4xx configurados) JSON sin exponer ningún marcador. Establece la línea base de inexistencia/denegación.
3. **`CROSS_IDENTITY` (prueba cruzada):** Identidad A solicita el recurso de la identidad B (`resource_b_id`).

### 3.2 Matriz determinista de veredictos

| Control Positivo | Control Negativo | Observación `CROSS_IDENTITY` | Veredicto |
|---|---|---|---|
| Válido | Válido | `marker_b` exacto en `marker_json_path` (y `resource_b_id` si está configurado) | **`CONFIRMED`** |
| Válido | Válido | Status en `disproven_expected_statuses` (`403`/`404`), JSON válido y `marker_b` ausente en toda la respuesta | **`DISPROVEN`** |
| Inválido | Cualquiera | Cualquiera | **`UNRESOLVED`** |
| Cualquiera | Inválido | Cualquiera | **`UNRESOLVED`** |
| Válido | Válido | Timeout, error de transporte, redirect (`3xx`), body truncado, JSON inválido, `200` genérico sin `marker_b` exacto, o `marker_b` fuera del campo del contrato | **`UNRESOLVED`** |
| Cualquiera | Cualquiera | Fallo de integridad SHA-256 o evidencia incompleta | **`UNRESOLVED`** |

### 3.3 Directorio de datos local (XDG)
Por defecto CageBounty guarda evidencias en `$XDG_DATA_HOME/cagebounty` (o `~/.local/share/cagebounty`), fuera del repositorio Git:
- `cagebounty.sqlite3`: metadatos de test cases, corridas, registros redactados y veredictos (con triggers *append-only* y `PRAGMA secure_delete = ON`).
- `bodies/<sha256[:2]>/<sha256>.bin`: cuerpos de respuesta redactados, acotados y direccionados por contenido.

Puedes aislar cualquier prueba pasando la opción global **`--data-dir <RUTA>` antes del subcomando**:
```bash
uv run cagebounty --data-dir /tmp/mi-lab runs
```

---

## 4. Referencia de comandos CLI

Todos los subcomandos tienen ayuda interactiva (`uv run cagebounty <comando> --help`).

| Comando | Propósito |
|---|---|
| `init` | Genera un `TestCase` JSON local (`127.0.0.1`, sin secretos, `schema_version` v1 o v2 automático). Soporta `--port`, `--name`, `--path-template`, `--method {GET,POST}`, `--auth-scheme {bearer,header,cookie}`, `--auth-header-name`, `--auth-cookie-name`, `--query-param key=value`, `--body-template '<JSON>'`, `--response-mode {json_path,text_exact}`, `--expected-content-type`, `--identity-a-ref`, `--identity-b-ref`, `--resource-a-id`, `--resource-b-id`, `--negative-resource-id`, `--marker-a`, `--marker-b`, `--generate-markers`, `--marker-json-path` (soporta índices `[0]`), `--resource-id-json-path` (`none` para desactivar), `--force`. |
| `validate` | Valida un `TestCase` JSON (v1 o v2) contra el esquema estricto (`extra="forbid"`) e imprime su `Config digest` SHA-256. |
| `run` | Ejecuta el flujo de tres controles y persiste la evidencia redactada. Exige `--mock-mode {secure,vulnerable}` (mock integrado) **o** `--authorized-port <PORT>` (target local en `127.0.0.1:<PORT>`). |
| `run-suite` | Ejecuta secuencialmente (cero concurrencia) un manifiesto JSON de múltiples `TestCase` locales (`--suite <PATH>`, `--mock-mode` o `--authorized-port`, `--format {text,json,markdown}`, `--output <PATH>`, `--force`). |
| `draft-from-capture` | Importa offline un archivo `.har` o Burp XML (`--file <PATH>`) redactando secretos al vuelo y genera borradores `TestCase` v2 + `suite.json` (`--output-dir <DIR>`). Nunca habilita testing en vivo. |
| `init-program-policy` | Genera un `AuthorizedProgramPolicy` JSON estricto (Fase 8: orígenes `https://` exactos, prefijos, exclusiones *deny-wins*, límites de tasa y atestación humana). |
| `run-live` | Ejecutor en vivo tras el gate de 7 puntos (`SECURITY_AND_SCOPE.md` §8). Por defecto hace **dry-run sin red**; exige `--execute --approve-plan <PLAN_DIGEST>`, soporta `--kill-switch-file`, fija IP anti-DNS-rebinding + TLS SNI y registra cada evento en `audit.jsonl`. |
| `audit-verify` | Verifica la cadena de hashes SHA-256 del log auditable append-only (`audit.jsonl`). |
| `runs` | Lista todas las corridas locales registradas (más recientes primero). |
| `inspect` | Verifica integridad y muestra los metadatos, headers redactados y digests de una corrida (`--run-id <UUID>`). |
| `verify` | Verifica SHA-256 de configuración, registros, artefactos en disco y re-evaluación determinista del veredicto (`--run-id <UUID>`). |
| `export` | Exporta un reporte sanitizado sin secretos: `--run-id <UUID>`, `--format {markdown,json}`, `--template {standard,disclosure}`, `--ai-advisor {disabled,offline,ollama,openai-compat}` (`--ai-model`, `--ai-endpoint`, `--ai-api-key-env`), `--output <PATH>`, `--force`. |
| `compare` | Compara dos corridas tras verificar integridad de ambas: `--run-a <UUID>`, `--run-b <UUID>`, `--format {text,json,markdown}`, `--output <PATH>`, `--force`. |
| `import-scope` | Importa un documento manual de scope (JSON o Markdown/texto) como **referencia de solo lectura** (`live_testing_enabled: False` siempre). Nunca modifica `ScopePolicy`. |
| `purge` | Elimina una corrida (`--run-id <UUID>`) o toda la evidencia (`--all`). Exige `--confirm`, limpia artefactos no referenciados y ejecuta `VACUUM`. |

### Códigos de salida
- **`0`**: operación exitosa e integridad válida (en `run`, corrida `EVALUATED`, sin importar si el veredicto es `CONFIRMED`, `DISPROVEN` o `UNRESOLVED`).
- **`1`**: ejecución incompleta (`INCOMPLETE`, por ejemplo timeout o respuesta truncada) o fallo de verificación de integridad en `verify` / `inspect` / `export` / `compare` (donde el veredicto efectivo se fuerza a `UNRESOLVED`).
- **`2`**: error de configuración, credenciales faltantes/inválidas, rechazo de política (`REJECTED_BY_POLICY`), archivo existente sin `--force`, symlink rechazado o error de argumentos.

---

## 5. Prueba rápida con el mock integrado (sin Docker)

```bash
uv run cagebounty init --output /tmp/cb-mock.json --port 8765 --generate-markers

export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"

# Modo vulnerable -> CONFIRMED
uv run cagebounty --data-dir /tmp/cb-mock-data run \
  --config /tmp/cb-mock.json \
  --mock-mode vulnerable

# Modo seguro -> DISPROVEN
uv run cagebounty --data-dir /tmp/cb-mock-data run \
  --config /tmp/cb-mock.json \
  --mock-mode secure

# Limpieza
uv run cagebounty --data-dir /tmp/cb-mock-data purge --all --confirm
```

### 5.1 Validación manual de Fase 6 — Suites mixtas (`cookie`, `X-API-Key`, query params y `POST` JSON)

> **Estado:** Probada y verificada manualmente de punta a punta (`2026-12-14`, 3/3 `CONFIRMED` en modo vulnerable, 3/3 `DISPROVEN` en modo seguro, `verify` `VALID` en todos los controles y `0` secretos en disco).

```bash
export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"
mkdir -p /tmp/cb-demo

# 1. Generar 3 casos (auto-versionado: v2 para query+cookie y POST+header, v1 retrocompatible para path+bearer)
uv run cagebounty init --output /tmp/cb-demo/case-query.json --port 18761 \
  --name "Query + Cookie IDOR" \
  --path-template "/api/v1/resource" \
  --query-param "id={resource_id}" \
  --auth-scheme cookie --auth-cookie-name session \
  --generate-markers --force

uv run cagebounty init --output /tmp/cb-demo/case-post.json --port 18762 \
  --name "POST JSON + X-API-Key IDOR" \
  --path-template "/api/v1/resources/lookup" \
  --method POST \
  --body-template '{"resource_id": "{resource_id}"}' \
  --auth-scheme header --auth-header-name X-API-Key \
  --generate-markers --force

uv run cagebounty init --output /tmp/cb-demo/case-path.json --port 18763 \
  --name "Path + Bearer IDOR" \
  --generate-markers --force

# 2. Definir manifiesto secuencial (cero concurrencia) y ejecutar ambos modos
cat > /tmp/cb-demo/suite.json <<'EOF'
{
  "schema_version": 1,
  "name": "Demo Suite Fase 6",
  "test_cases": ["case-query.json", "case-post.json", "case-path.json"]
}
EOF

uv run cagebounty --data-dir /tmp/cb-data run-suite \
  --suite /tmp/cb-demo/suite.json --mock-mode vulnerable --format markdown

uv run cagebounty --data-dir /tmp/cb-data run-suite \
  --suite /tmp/cb-demo/suite.json --mock-mode secure --format markdown

# 3. Verificar integridad SHA-256 de las corridas y ausencia total de secretos
uv run cagebounty --data-dir /tmp/cb-data runs
uv run cagebounty --data-dir /tmp/cb-data verify --run-id <RUN_ID>
grep -rn "$CAGEBOUNTY_TOKEN_A" /tmp/cb-data || echo "OK: 0 secretos en disco"
```

**Resultados verificados (modo vulnerable → `3 CONFIRMED`, modo seguro → `3 DISPROVEN`):**
```markdown
| # | Test Case | Method | Auth | State | Verdict (vuln / secure) | Rule ID |
|---|---|---|---|---|---|---|
| 1 | `Query + Cookie IDOR` | `GET` | `cookie` | `EVALUATED` | `CONFIRMED` / `DISPROVEN` | `IDOR-CONFIRMED-001` / `IDOR-DISPROVEN-001` |
| 2 | `POST JSON + X-API-Key IDOR` | `POST` | `header` | `EVALUATED` | `CONFIRMED` / `DISPROVEN` | `IDOR-CONFIRMED-001` / `IDOR-DISPROVEN-001` |
| 3 | `Path + Bearer IDOR` | `GET` | `bearer` | `EVALUATED` | `CONFIRMED` / `DISPROVEN` | `IDOR-CONFIRMED-001` / `IDOR-DISPROVEN-001` |
```
- Todas las corridas verificadas con `cagebounty verify` devolvieron `Config Digest: VALID`, `Verdict Check: VALID (OK)` y `Overall: VALID` en los 3 controles (`POSITIVE`, `NEGATIVE`, `CROSS_IDENTITY`).
- `grep -rn "$CAGEBOUNTY_TOKEN_A" /tmp/cb-data` confirmó `0 secretos en disco` (ni cookies, ni `X-API-Key`, ni tokens Bearer persistidos en SQLite ni en `bodies/`).

### 5.2 Validación manual de Fase 7 — Asesor LLM local contenido (`ollama` + `qwen2.5:3b`)

> **Estado:** Probada y verificada manualmente contra un servidor Ollama real en `127.0.0.1:11434` (`2026-12-14`, modelo `qwen2.5:3b`). El importador offline `draft-from-capture` (`.har` / Burp XML) está cubierto por la suite automatizada.

```bash
uv run cagebounty --data-dir /tmp/cb-data export \
  --run-id eb5ea8a6-a630-4f35-8eed-c089a964e964 \
  --format markdown \
  --template disclosure \
  --ai-advisor ollama \
  --ai-model qwen2.5:3b \
  --output /tmp/cb-demo/disclosure-ollama.md --force
```

**Puntos verificados en el reporte generado (`disclosure-ollama.md`):**
- **Veredicto determinista intacto:** `CONFIRMED` (`IDOR-CONFIRMED-001`), estado actualizado a `EXPORTED` y verificación de integridad `All Evidence Verified: True` / `Config Digest Verified: True` / `Verdict Consistency Verified: True (OK)`.
- **Contención del proveedor real:** `Provider: ollama-qwen2.5_3b` (nombre sanitizado), respuesta JSON estructurada validada estrictamente por `AiContainmentEngine`, sección `## AI Commentary` claramente separada como no autoritativa, `Rejected Hypotheses: 0`, todas las hipótesis clasificadas con `requires_human_approval=True` y `human_approved=False`.
- **Cero secretos en el prompt ni en el reporte:** solo se exportaron referencias de variables de entorno (`CAGEBOUNTY_TOKEN_A`, `CAGEBOUNTY_TOKEN_B`) y digests SHA-256 redactados.

### 5.3 Validación manual de Fase 8 — Gate de 7 puntos (`run-live`, kill-switch, anti-SSRF y `audit-verify`)

> **Estado:** Probada y verificada manualmente de punta a punta en Nivel 1 (`2026-12-14`: dry-run sin red, rechazo de aprobación inválida, detención inmediata por `--kill-switch-file`, bloqueo anti-SSRF con DNS real `localtest.me -> ::1`, `audit-verify` `VALID` sobre 12 entradas encadenadas y `0` secretos en disco; transporte HTTPS real con TLS + SNI + IP pinning verificado en los 22 tests de `tests/security/test_phase8_live_gate.py`).

```bash
export CAGEBOUNTY_TOKEN_A="synth-live-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-live-bravo-0002"
mkdir -p /tmp/cb-p8

# 1. Crear política de programa (localtest.me resuelve DNS real a loopback para validar Gate 3)
uv run cagebounty init-program-policy \
  --output /tmp/cb-p8/policy.json \
  --program-name "Gate 8 Local Validation" \
  --program-url "https://security.example.com/bounty" \
  --researcher-handle "juancaccia" \
  --in-scope-origin "https://localtest.me" \
  --in-scope-path-prefix "/api/v1/" \
  --out-of-scope-path-prefix "/api/v1/admin" \
  --max-requests-per-minute 10 --force

# 2. Capturar Plan Digest determinista del dry-run (0 tráfico de red)
PLAN_DIGEST=$(uv run cagebounty --data-dir /tmp/cb-live run-live \
  --config /tmp/cb-p8/live-case.json \
  --program-policy /tmp/cb-p8/policy.json \
  | awk '/^Plan Digest/{print $4}')

# 3. Gate 6: Kill-switch -> FAILED / UNRESOLVED (IDOR-UNRESOLVED-EMERGENCY-STOP)
touch /tmp/cb-p8/STOP_NOW
uv run cagebounty --data-dir /tmp/cb-live run-live \
  --config /tmp/cb-p8/live-case.json \
  --program-policy /tmp/cb-p8/policy.json \
  --execute --approve-plan "$PLAN_DIGEST" \
  --kill-switch-file /tmp/cb-p8/STOP_NOW

# 4. Gate 3: Anti-SSRF DNS -> REJECTED_BY_POLICY (localtest.me devolvió IP prohibida ::1)
rm -f /tmp/cb-p8/STOP_NOW
uv run cagebounty --data-dir /tmp/cb-live run-live \
  --config /tmp/cb-p8/live-case.json \
  --program-policy /tmp/cb-p8/policy.json \
  --execute --approve-plan "$PLAN_DIGEST"

# 5. Gate 6: Integridad encadenada del audit log + 0 secretos en disco
uv run cagebounty --data-dir /tmp/cb-live audit-verify
grep -rn "$CAGEBOUNTY_TOKEN_A" /tmp/cb-live || echo "OK: 0 secretos en disco"
```

**Resultados verificados:**
- **Dry-run y aprobación SHA-256:** `Plan Digest` estable entre ejecuciones; `--execute` con digest inválido rechazado con `exit 2`.
- **Emergency stop (`--kill-switch-file`):** `State: FAILED`, `Verdict: UNRESOLVED`, `Rule ID: IDOR-UNRESOLVED-EMERGENCY-STOP`, `Failure note: kill_switch_file_present:/tmp/cb-p8/STOP_NOW` (0 requests enviados).
- **Anti-SSRF / DNS validation:** `State: REJECTED_BY_POLICY`, `Verdict: UNRESOLVED`, `Rule ID: IDOR-UNRESOLVED-POLICY-REJECTED`, `Failure note: DNS resolution for 'localtest.me' returned non-public/forbidden IP '::1'`.
- **Audit log encadenado y redacción:** `audit-verify` -> `Entries: 12`, `Integrity: VALID (ok)` y `OK: 0 secretos en disco`.

#### Nivel 2 — Validación en vivo sobre HTTPS público real (`VAmPI` detrás de Cloudflare Quick Tunnel)

> **Estado:** Probada y verificada de punta a punta contra HTTPS público real (`2026-12-14`, túnel efímero `https://<random>.trycloudflare.com` en edge Cloudflare `EZE`, certificado TLS válido, resolución DNS pública + IP pinning + TLS SNI + `Host` preservado).

- **Corrida vulnerable (`vulnerable=1`):** `Run ID 438676d3-5e2a-46b2-b7ac-3381bb829bc3` → **`CONFIRMED`** (`IDOR-CONFIRMED-001`), `verify` → `Overall: VALID` en los 3 controles.
- **Corrida segura (`vulnerable=0`):** `Run ID 619c817e-4599-4110-8bd9-5346961d05e1` → **`DISPROVEN`** (`IDOR-DISPROVEN-001`, tiempos reales sobre HTTPS: `782ms`, `338ms`, `312ms`), `verify` → `Overall: VALID`.
- **Comparación (`compare`):** transición `CONFIRMED -> DISPROVEN` (`POSITIVE`: `200 -> 200` sin cambio de body digest; `NEGATIVE`: `404 -> 404` sin cambio; `CROSS_IDENTITY`: `200 -> 404` con cambio de body digest).
- **Auditoría y redacción:** `audit-verify` → `Entries: 13`, `Integrity: VALID (ok)` y `grep` confirmó `OK: 0 secretos en disco`.

---

## 6. Ejemplo práctico completo: VAmPI en Docker (`127.0.0.1:5000`)

[**VAmPI**](https://github.com/erev0s/VAmPI) es una API REST JSON vulnerable por diseño que incluye un modo vulnerable (`vulnerable=1`, BOLA/IDOR en `GET /books/v1/{book_title}`) y un modo seguro (`vulnerable=0`). Es ideal para validar CageBounty de punta a punta contra un servicio real local.

> **Importante:** Por defecto VAmPI expira los tokens JWT a los 60 segundos (`tokentimetolive=60`). En ambos casos pasamos `-e tokentimetolive=600` (10 minutos) y comprobamos ambos tokens con `curl` **antes** de ejecutar CageBounty.

---

### Caso 1 — VAmPI vulnerable (`vulnerable=1`) → `CONFIRMED`

#### 1.1 Levantar VAmPI en modo vulnerable atado solo a `127.0.0.1`
```bash
docker run -d --rm \
  --name vampi \
  -p 127.0.0.1:5000:5000 \
  -e vulnerable=1 \
  -e tokentimetolive=600 \
  erev0s/vampi

curl -s http://127.0.0.1:5000/createdb
echo
```

#### 1.2 Crear identidades sintéticas, obtener tokens JWT y crear los dos recursos
```bash
# Registrar usuarios sintéticos A (Alice) y B (Bob)
curl -s -X POST http://127.0.0.1:5000/users/v1/register \
  -H "Content-Type: application/json" \
  -d '{"username":"synth_alice","password":"SynthPassA!123","email":"alice@example.local"}'
echo

curl -s -X POST http://127.0.0.1:5000/users/v1/register \
  -H "Content-Type: application/json" \
  -d '{"username":"synth_bob","password":"SynthPassB!456","email":"bob@example.local"}'
echo

# Generar CAGEBOUNTY_TOKEN_A y CAGEBOUNTY_TOKEN_B en memoria (variables de entorno)
export CAGEBOUNTY_TOKEN_A=$(curl -s -X POST http://127.0.0.1:5000/users/v1/login \
  -H "Content-Type: application/json" \
  -d '{"username":"synth_alice","password":"SynthPassA!123"}' \
  | uv run python -c "import sys, json; print(json.load(sys.stdin)['auth_token'])")

export CAGEBOUNTY_TOKEN_B=$(curl -s -X POST http://127.0.0.1:5000/users/v1/login \
  -H "Content-Type: application/json" \
  -d '{"username":"synth_bob","password":"SynthPassB!456"}' \
  | uv run python -c "import sys, json; print(json.load(sys.stdin)['auth_token'])")

# Crear libro de Alice (marcador A) y libro de Bob (marcador B)
curl -s -X POST http://127.0.0.1:5000/books/v1 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $CAGEBOUNTY_TOKEN_A" \
  -d '{"book_title":"book-alice-001","secret":"SYNTH_VAMPI_MARKER_A_001"}'
echo

curl -s -X POST http://127.0.0.1:5000/books/v1 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $CAGEBOUNTY_TOKEN_B" \
  -d '{"book_title":"book-bob-002","secret":"SYNTH_VAMPI_MARKER_B_002"}'
echo
```

#### 1.3 Comprobar con `curl` que ambos tokens y las líneas base funcionan
```bash
# Confirmar que ambos tokens existen y son distintos (sin imprimirlos)
test -n "$CAGEBOUNTY_TOKEN_A" && test -n "$CAGEBOUNTY_TOKEN_B" \
  && test "$CAGEBOUNTY_TOKEN_A" != "$CAGEBOUNTY_TOKEN_B" \
  && echo "OK: tokens cargados y distintos"

# Token A lee book-alice-001 -> debe devolver HTTP 200 con SYNTH_VAMPI_MARKER_A_001
curl -s -i -H "Authorization: Bearer $CAGEBOUNTY_TOKEN_A" \
  http://127.0.0.1:5000/books/v1/book-alice-001
echo

# Token B lee book-bob-002 -> debe devolver HTTP 200 con SYNTH_VAMPI_MARKER_B_002
curl -s -i -H "Authorization: Bearer $CAGEBOUNTY_TOKEN_B" \
  http://127.0.0.1:5000/books/v1/book-bob-002
echo

# Control negativo -> debe devolver HTTP 404 con Content-Type: application/json
curl -s -i -H "Authorization: Bearer $CAGEBOUNTY_TOKEN_A" \
  http://127.0.0.1:5000/books/v1/book-nonexistent-999
echo
```

#### 1.4 Generar el `TestCase`, validar y ejecutar CageBounty
```bash
uv run cagebounty init \
  --output /tmp/vampi-case.json \
  --port 5000 \
  --name "Local VAmPI BOLA/IDOR (books)" \
  --path-template "/books/v1/{resource_id}" \
  --resource-a-id "book-alice-001" \
  --resource-b-id "book-bob-002" \
  --negative-resource-id "book-nonexistent-999" \
  --marker-a "SYNTH_VAMPI_MARKER_A_001" \
  --marker-b "SYNTH_VAMPI_MARKER_B_002" \
  --marker-json-path "secret" \
  --resource-id-json-path "book_title" \
  --force

uv run cagebounty validate --config /tmp/vampi-case.json

uv run cagebounty --data-dir /tmp/cb-vampi-data run \
  --config /tmp/vampi-case.json \
  --authorized-port 5000
```

**Resultado observado (Caso 1 — Vulnerable):**
```text
Initialized local test case at /tmp/vampi-case.json targeting http://127.0.0.1:5000
Valid TestCase: Local VAmPI BOLA/IDOR (books)
Target origin : http://127.0.0.1:5000 (MVP 127.0.0.1-only)
Config digest : 2aad9506cbb29e2ba39c7c806e4d141e2546ae685f5ee407aa6f9e99a23823f8
Selected local target: http://127.0.0.1:5000
Run ID        : 45eba485-097a-4e0c-be9a-48044bbb48ad
State         : EVALUATED
Verdict       : CONFIRMED
Rule ID       : IDOR-CONFIRMED-001
Reason codes  : POSITIVE_CONTROL_VALID, NEGATIVE_CONTROL_VALID, EXACT_MARKER_B_AT_CONTRACT_PATH
Evidence dir  : /tmp/cb-vampi-data
  [1] POSITIVE       status=200   duration=4ms digest=51da5a6a9d9a49c4...
  [2] NEGATIVE       status=404   duration=2ms digest=dda864e340c09a2d...
  [3] CROSS_IDENTITY status=200   duration=2ms digest=761fa347fd735237...
```

#### 1.5 Inspeccionar, verificar SHA-256 y exportar el reporte de divulgación
```bash
export RUN_VULN="45eba485-097a-4e0c-be9a-48044bbb48ad" # Reemplaza por tu Run ID

uv run cagebounty --data-dir /tmp/cb-vampi-data inspect --run-id "$RUN_VULN"
uv run cagebounty --data-dir /tmp/cb-vampi-data verify --run-id "$RUN_VULN"

uv run cagebounty --data-dir /tmp/cb-vampi-data export \
  --run-id "$RUN_VULN" \
  --format markdown \
  --template disclosure \
  --ai-advisor offline \
  --output /tmp/vampi-disclosure.md

# Verificar que ningún secreto se persistió en el reporte ni en SQLite/artefactos
grep -rn "$CAGEBOUNTY_TOKEN_A" /tmp/vampi-disclosure.md /tmp/cb-vampi-data || echo "OK: 0 secretos"
```

---

### Caso 2 — VAmPI seguro (`vulnerable=0`) → `DISPROVEN` y verificación de remediación

#### 2.1 Reiniciar VAmPI en modo seguro (`vulnerable=0`)
```bash
docker stop vampi

docker run -d --rm \
  --name vampi \
  -p 127.0.0.1:5000:5000 \
  -e vulnerable=0 \
  -e tokentimetolive=600 \
  erev0s/vampi

curl -s http://127.0.0.1:5000/createdb
echo
```

#### 2.2 Recrear usuarios/libros, refrescar tokens y comprobarlos con `curl`
Repite exactamente los bloques **1.2** y **1.3** (para recrear `synth_alice`, `synth_bob`, `book-alice-001`, `book-bob-002`, obtener los nuevos JWTs en `CAGEBOUNTY_TOKEN_A` / `CAGEBOUNTY_TOKEN_B` y confirmar con `curl` que ambos tokens responden `200` sobre su propio libro y `404` sobre el inexistente).

#### 2.3 Re-ejecutar CageBounty con el mismo `/tmp/vampi-case.json`
```bash
uv run cagebounty --data-dir /tmp/cb-vampi-data run \
  --config /tmp/vampi-case.json \
  --authorized-port 5000
```

Con `vulnerable=0`, VAmPI aplica el control de propiedad y devuelve `404` cuando Alice pide `book-bob-002`, por lo que CageBounty produce **`DISPROVEN`** (`IDOR-DISPROVEN-001`).

#### 2.4 Comparar ambas corridas (`CONFIRMED -> DISPROVEN`)
```bash
export RUN_SAFE="5b250c88-ecc9-427e-8902-7e97b1eea6e7" # Reemplaza por tu segundo Run ID

uv run cagebounty --data-dir /tmp/cb-vampi-data compare \
  --run-a "$RUN_VULN" \
  --run-b "$RUN_SAFE" \
  --format markdown
```

**Resultado observado (comparación real Caso 1 vs. Caso 2):**
```markdown
- **Run A:** `45eba485-097a-4e0c-be9a-48044bbb48ad` — `CONFIRMED` (`IDOR-CONFIRMED-001`, integrity=`True`)
- **Run B:** `5b250c88-ecc9-427e-8902-7e97b1eea6e7` — `DISPROVEN` (`IDOR-DISPROVEN-001`, integrity=`True`)
- **Verdict Transition:** `CONFIRMED -> DISPROVEN`
- **Config Changed:** `False`
- **Summary:** `Verdict transitioned CONFIRMED -> DISPROVEN (remediation verified under identical config and valid controls).`

| Control | Status A | Status B | Status Changed | Body Digest Changed | Truncated (A->B) | Errors (A->B) |
|---|---|---|---|---|---|---|
| `POSITIVE` | `200` | `200` | `False` | `False` | `False -> False` | `None -> None` |
| `NEGATIVE` | `404` | `404` | `False` | `False` | `False -> False` | `None -> None` |
| `CROSS_IDENTITY` | `200` | `404` | `True` | `True` | `False -> False` | `None -> None` |
```

Observa lo que demuestra esa tabla:
- **`Config Changed: False`**: ambas corridas usaron exactamente el mismo `TestCase` (`config_digest` idéntico).
- **`POSITIVE` y `NEGATIVE` intactos**: mismo código HTTP y mismo `body_digest` SHA-256 en ambas corridas.
- **`CROSS_IDENTITY` cambió `200 -> 404` y `Body Digest Changed = True`**: la vulnerabilidad dejó de exponer el marcador de Bob bajo controles válidos e íntegros.

#### 2.5 Limpieza del entorno VAmPI
```bash
docker stop vampi
uv run cagebounty --data-dir /tmp/cb-vampi-data purge --all --confirm
unset CAGEBOUNTY_TOKEN_A CAGEBOUNTY_TOKEN_B RUN_VULN RUN_SAFE
```

---

## 7. Validación real adicional: OWASP Juice Shop (`127.0.0.1:3000`)

> **Estado:** Probada y verificada de punta a punta contra **OWASP Juice Shop** (`bkimminich/juice-shop` en Podman local `127.0.0.1:3000`, `2026-12-14`) usando `run-suite`, `verify`, `export --template disclosure` y chequeo de cero secretos en disco.

Esta validación puso a prueba dos comportamientos frecuentes en APIs reales y GraphQL usando los flags *opt-in* de `cagebounty init`:

1. **`GET /api/Addresss/{id}` (protegido):** devuelve `HTTP 400 Bad Request` (`{"status":"error","data":"Malicious activity detected."}`) tanto para IDs inexistentes como para accesos cross-identity → configurado con `--negative-statuses 400,404 --disproven-statuses 400,403,404`.
2. **`GET /rest/basket/{id}` (BOLA/IDOR clásico con soft-404):** devuelve `HTTP 200 OK` con `{"status":"success","data":null}` para el ID inexistente `999999`, y filtra `data.Products.[0].name` + `data.id` del basket de Bob cuando lo pide Alice → configurado con `--negative-empty-json-path data --disproven-empty-json-path data` (que exige explícitamente `null`, `[]` o `{}` en el path declarado y cero marcadores en toda la respuesta).

**Resultados verificados (`run-suite` + `verify` + `export`):**
- **Suite (`OWASP Juice Shop BOLA Suite`):** `Total Cases: 2`, `CONFIRMED: 1`, `DISPROVEN: 1`, `UNRESOLVED: 0`.
  - `Juice Shop Address BOLA check` (`Run ID a49dde2f-4857-4707-b4c3-48e2d4e74765`) → **`DISPROVEN`** (`IDOR-DISPROVEN-001`), `verify` → `Config Digest: VALID`, `Verdict Check: VALID (OK)`, `Overall: VALID` en los 3 controles.
  - `Juice Shop Basket BOLA check` (`Run ID 7f7e7afd-ad38-4635-b93f-26b0a795c932`) → **`CONFIRMED`** (`IDOR-CONFIRMED-001`), `verify` → `Config Digest: VALID`, `Verdict Check: VALID (OK)`, `Overall: VALID` en los 3 controles.
- **Reporte y redacción:** `export --format markdown --template disclosure` generado sin errores y `grep -rn "$CAGEBOUNTY_TOKEN_A"` sobre el directorio de evidencia y el reporte confirmó `OK: 0 secretos en disco`.

**Validación de `draft-from-capture` con HAR real de navegador (`juice.har`, 21 entradas):**
- El primer intento contra el HAR real detectó un bug de falsos positivos en la redacción: cookies cortas de UI/idioma como `language=en` entraban al `Redactor` y coincidían dentro de nombres de claves del esquema (`identity_a_ref`, `expected_content_type_prefix`), descartando el candidato. Tras filtrar cookies cortas no-auth (`< 12` chars) y agregar `.avif` a las extensiones estáticas:
  - Generó `01-get-rest-basket-resource-id.json` (`0600`) + `suite.json` con `schema_version: 2`, `target_origin: http://127.0.0.1:3000`, `resource_path_template: /rest/basket/{resource_id}`, `resource_a_id: "6"`, `resource_b_id: "7"`, `auth_profile.scheme: "bearer"`.
  - Infirió automáticamente `marker_json_path: ["data", "Products", 0, "description"]` y `resource_id_json_path: ["data", "id"]` desde el JSON capturado.
  - `grep -rn "eyJ"` y `grep -rn "$CAGEBOUNTY_TOKEN_A"` sobre `/tmp/cb-juice/drafts` confirmaron `OK: 0 JWTs` y `OK: 0 secretos en los borradores`.

---

## 8. Flujos avanzados del mundo real (Fase 9: 9.1 – 9.5)

- **9.1 Autenticación y contratos reales (ADR-0012):**
  - `init` soporta `--extra-header "X-Tenant-ID: acme"`, múltiples cookies con `--extra-cookie-ref "cf_clearance=CAGEBOUNTY_CF_COOKIE"` + `--static-cookie "locale=es"`, tokens CSRF runtime (`--csrf-header X-CSRF-Token --csrf-token-ref CAGEBOUNTY_CSRF_A`), arrays JSON raíz (`--negative-empty-root-array`, `--disproven-empty-root-array`), búsqueda independiente del orden (`--array-lookup-id-field id`) y MIME de error (`--error-content-types application/problem+json,text/plain`).
- **9.2 Diagnóstico sin valores y `curl` redactado (ADR-0013):**
  - `draft-from-capture --verbose` desglosa cada entrada descartada con su motivo exacto (`skip_reasons`).
  - `run` e `inspect` muestran estructura JSON sin valores (`Body Structure`) y causa accionable ante `UNRESOLVED` (nunca imprime datos sensibles).
  - `export --template disclosure` incluye comandos `curl` redactados listos para triage con variables `${CAGEBOUNTY_TOKEN_A}` / `${CAGEBOUNTY_CSRF_A}` y encabezados auxiliares.
- **9.3 Flujo A/B, promoción a live y suites live auditadas (ADR-0014):**
  - `draft-from-capture --file-a user-a.har --file-b user-b.har --output-dir /tmp/drafts`: empareja automáticamente `resource_a_id`/`resource_b_id` e infiere paths candidatos de marcador en memoria sin persistir PII ni secretos.
  - `promote-to-live --draft ... --target-origin https://... --program-policy policy.json --output live.json --acknowledge-markers-reviewed` (o `--draft-dir` / `--output-dir`): valida y promueve borradores revisados a `schema_version: 3` sin enviar tráfico.
  - `run-live-suite --suite live/suite.json --program-policy policy.json`: dry-run por defecto con un único `Suite Plan Digest` SHA-256, presupuesto global compartido (`max_requests_per_suite`) y auditoría `audit.jsonl`.
- **9.4 Motor determinista dedicado BFLA (ADR-0015):**
  - Separado de `IdorVerifier`: `bfla-init`, `bfla-run` y `bfla-run-live` ejecutan los 3 controles verticales (`PRIVILEGED_POSITIVE`, `UNAUTHENTICATED`, `LOW_PRIVILEGE_CROSS_ROLE`).
  - Métodos mutantes (`PUT`/`PATCH`/`DELETE`) requieren doble opt-in (`--allow-state-changing` + `--canary-attestation`).
- **9.5 Soporte GraphQL y autorización por campo (ADR-0016):**
  - `init` y `bfla-init` aceptan `--graphql-operation-name`, `--graphql-query`, `--graphql-variables` y doble opt-in `--graphql-mutation --canary-attestation`.
  - Evalúa sobres `data` + `errors`: confirma `CONFIRMED` (`GQL-IDOR-CONFIRMED-001` / `GQL-BFLA-CONFIRMED-001`) aunque haya errores parciales en campos hermanos, valida `DISPROVEN` por campo (`GQL-*-DISPROVEN-FIELD-001` cuando el campo es `null` + `extensions.code` denegado sin fugas), y falla cerrado (`UNRESOLVED`) ante `BAD_USER_INPUT` / `GRAPHQL_VALIDATION_FAILED`.
  - `draft-from-capture` deduplica operaciones distintas sobre `/graphql` por `operationName` y salta mutaciones de forma fail-closed (`graphql_mutation_requires_opt_in`).

---

## 9. Interfaz Web Local (`cagebounty ui`, ADR-0017)

Para trabajar de forma más ágil durante pruebas en un VDP usando **exclusivamente** el motor ya construido (sin dependencias externas ni Node/npm):

```bash
uv run cagebounty ui --port 8787
# Opcional: --data-dir /tmp/cb-vdp-data ui --workspace /tmp/cb-vdp-ws --port 8787
```

- **Seguridad local:** escucha únicamente en `http://127.0.0.1:<port>`, valida `Host` (anti-DNS-rebinding) y `Origin`, exige un token criptográfico por arranque (`X-CageBounty-UI-Token`) y aplica CSP estricta (`default-src 'self'`).
- **Credenciales híbridas (solo RAM):** lee las variables del shell y permite cargar o sobreescribir tokens en la memoria RAM del proceso Python desde **Gestionar RAM / Env** (nunca se devuelven al navegador ni se escriben en disco o `localStorage`; botón **Limpiar RAM** disponible en todo momento).
- **Las 5 pantallas:**
  1. **Dashboard:** runs recientes, contadores `CONFIRMED`/`DISPROVEN`/`UNRESOLVED`, estado del `audit.jsonl` y estado de credenciales runtime.
  2. **Cases:** listar, editar y validar JSON en vivo, crear casos BOLA/BFLA/GraphQL, crear `AuthorizedProgramPolicy` para tu VDP, importar HAR/Burp (simple o dual A/B) y promover borradores revisados a `schema_version: 3` (`promote-to-live`).
  3. **Execute:** modo Local (`127.0.0.1`) y modo **Live VDP (Gate 1–7)** con dry-run obligatorio previo, revisión del `Plan Digest` SHA-256, checkbox de aprobación humana explícita y botón de **Emergency Stop (Kill-Switch)**.
  4. **Runs:** historial filtrable, detalle de los 3 controles con `Body Structure` sin valores, diagnóstico `UNRESOLVED`, verificación SHA-256, purga y comparador lado a lado (`compare`).
  5. **Reports:** vista previa, copia y descarga en Markdown o JSON (`disclosure` con `curl` redactados o `standard`).

---

## 10. Solución de problemas frecuentes

- **`POSITIVE_CONTROL_INVALID` (`status=401`):** En VAmPI los JWT expiran en 60 segundos por defecto. Levanta el contenedor con `-e tokentimetolive=600` y vuelve a hacer login antes de ejecutar `cagebounty run`.
- **`Error: explicit local target authorization is required` (exit `2`):** `cagebounty run` falla cerrado si no indicas `--authorized-port <PORT>` (coincidiendo exactamente con `target_origin`) o `--mock-mode {secure,vulnerable}`.
- **`unrecognized arguments: --data-dir`:** `--data-dir` es una opción **global** y debe ir **antes** del subcomando (`cagebounty --data-dir /tmp/dir runs`, no `cagebounty runs --data-dir /tmp/dir`).
- **`UNRESOLVED` tras un `400`/`401`/`403` o un soft-404 `200 {"data":null}`:** Usa `--negative-statuses` / `--disproven-statuses` para códigos `4xx` esperados o `--negative-empty-json-path` / `--disproven-empty-json-path` (opt-in, `schema_version >= 2`) para respuestas JSON vacías (`null`, `[]`, `{}`). CageBounty nunca asume un hallazgo si la respuesta no cumple el contrato exacto.
- **Exit code `1` en `verify`, `inspect`, `export` o `compare`:** Algún archivo en `bodies/` o registro en SQLite no coincide con su SHA-256 o con la re-evaluación determinista. CageBounty fuerza el veredicto efectivo a `UNRESOLVED` (`IDOR-UNRESOLVED-INTEGRITY`).
- **¿Cómo probar apps locales con cookies, query params o respuestas `text/plain` / `text/html`?** Desde **Fase 6 (`schema_version: 2`)**, `cagebounty init` soporta `--auth-scheme cookie --auth-cookie-name PHPSESSID` (o `--auth-scheme header --auth-header-name X-API-Key`), `--query-param "id={resource_id}"`, `--method POST --body-template '{"resource_id":"{resource_id}"}'`, índices de array en JSON (`data.items.[0].marker`) y `--response-mode text_exact --expected-content-type text/html`, manteniendo estrictamente el límite `127.0.0.1` y redacción previa a disco.
