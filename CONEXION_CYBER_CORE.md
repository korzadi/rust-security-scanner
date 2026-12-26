# Conexión con Axyron Cyber Core

Las funciones de análisis asistido por IA de RSS son **exclusivas de Axyron
Cyber Core** (<https://github.com/AxyronAtomic/Axyron-Cyber-Core>). No se admite
ningún otro proveedor de IA (APIs compatibles con OpenAI, Ollama ni ningún otro
fabricante).

Sin IA configurada, el escaneo local de RSS funciona con normalidad y no se
realiza ninguna llamada de red para IA. Las funciones de IA son opcionales,
están desactivadas por defecto y nunca sustituyen a los hallazgos deterministas.

## Configuración

```toml
[ai]
enabled = true
provider = "cyber-core"
# URL base del despliegue de Cyber Core; RSS llama a <base_url>/mcp.
base_url = "https://core.example.test"
# Pista opcional de modelo. Cyber Core decide el modelo y el enrutamiento.
model = "default"
# Variable de entorno que contiene el token bearer de Cyber Core.
api_key_env = "RSS_AI_API_KEY"
# Mantener en false salvo que se permita enviar fragmentos de evidencia.
allow_source_code = false
timeout_seconds = 30
max_output_tokens = 800
max_input_chars = 12000
```

Reglas aplicadas por la validación de configuración de `rss-core`:

- `provider` debe ser `cyber-core`.
- `base_url` es obligatoria cuando `ai.enabled = true`, no puede contener
  credenciales embebidas y debe usar HTTPS. Solo se acepta HTTP sin TLS para
  hosts de loopback (`localhost`, `127.0.0.1`, `::1`).
- `api_key_env` debe nombrar una variable de entorno válida. El token se lee en
  tiempo de ejecución y nunca se guarda en archivos de configuración.
- `model` es opcional porque Cyber Core selecciona el modelo.
- `allow_source_code` es `false` por defecto; los fragmentos de evidencia
  (`snippets`) se omiten de las peticiones salvo que se active explícitamente.
- El token bearer se lee de la variable indicada por `api_key_env`; si no
  existe o está vacía, la operación de IA falla con un error de autenticación.

## Contrato del cliente MCP

`rss-ai` envía JSON-RPC 2.0 sobre HTTP a `POST <base_url>/mcp` con
`Authorization: Bearer <token>`:

1. `initialize` con versión de protocolo `2025-06-18`; captura la cabecera
   `Mcp-Session-Id` de la respuesta.
2. `notifications/initialized` (debe responder con estado 2xx, por ejemplo
   `202`).
3. `tools/list` para verificar que la herramienta de IA requerida está expuesta.
4. `tools/call` con el nombre de la herramienta y argumentos redactados.

Contratos esperados de las herramientas de IA de Cyber Core:

| Herramienta | Propósito |
| --- | --- |
| `ai_explain_finding` | Explicar un hallazgo, evaluar el riesgo y sugerir remediación. |
| `ai_interpret_risk` | Interpretar el riesgo y enumerar factores contribuyentes. |
| `ai_summarize_report` | Resumir un informe usando conteos deterministas del informe. |

Cada herramienta recibe contexto redactado del hallazgo y
`max_output_tokens`.

Cyber Core expone estas tres herramientas MCP además de las de plano de control
(`agents_*`, `tools_catalog`, `artifacts_upload`, `jobs_*`,
`artifacts_download`, `approvals_*`). Cada llamada exige autenticación bearer y
una suscripción de pago activa, valida una entrada acotada (512 KiB como
máximo), registra un evento de auditoría y devuelve asesoramiento estructurado
acotado según la pista `max_output_tokens`.

La implementación actual de Cyber Core genera asesoramiento determinista a
partir del contexto redactado recibido; no llama a proveedores externos de
modelos, no ejecuta herramientas ni modifica hallazgos. Si un despliegue antiguo
o incompleto de Cyber Core no publica una de estas herramientas (o devuelve un
error), RSS sigue fallando de forma cerrada con un error claro de herramienta
no expuesta ("does not expose required AI tool") en lugar de degradar
silenciosamente a otro proveedor.

Formas de respuesta esperadas por RSS:

- `ai_explain_finding`: `finding_id`, `explanation`, `risk_level`,
  `remediation`, `confidence`.
- `ai_interpret_risk`: `finding_id`, `overall_risk`, `confidence`,
  `contributing_factors`.
- `ai_summarize_report`: `summary_paragraph` (RSS conserva sus propios conteos
  deterministas del informe).

## Uso desde la CLI

La CLI integra la IA en comandos explícitos; no se llama a Cyber Core durante
`rss scan`, `rss web-scan`, `rss discover`, el servidor API, el agente ni MCP:

```bash
rss scan . --format json > report.json

# Requiere [ai] enabled = true y Cyber Core accesible
rss ai summarize report.json --format text
rss ai explain report.json --finding-id RSS-SECRET-001
rss ai interpret-risk report.json --finding-id RSS-SECRET-001 --format json
```

- Sin `[ai].enabled = true`, estos comandos fallan con un mensaje de que la IA
  está desactivada (código de salida 2); no hacen llamadas de red.
- El informe se lee de un archivo `ScanReport` JSON con `schema_version`
  `1.0.0`; no se envían archivos de código fuente.
- `--format text` imprime una salida legible con aviso de que es asesoramiento
  no verificado de Cyber Core; `--format json` imprime el resultado estructurado.
- Los mensajes de salida se redactan y se escapan caracteres de control antes
  de escribirse en la terminal.

## Seguridad y comportamiento ante fallos

- Las redirecciones están deshabilitadas; los tokens bearer nunca se registran
  en logs ni se almacenan.
- Las respuestas se limitan a 1 MiB y las peticiones a `ai.max_input_chars`.
- Se validan las cabeceras de autenticación, los identificadores de petición y
  los errores JSON-RPC.
- Las respuestas 401/403 se asignan a no autorizado; la ausencia de la
  herramienta requerida se asigna a no encontrado; los rechazos por permisos o
  suscripción se asignan a prohibido; los errores de cuota se asignan a límite
  excedido; los fallos de transporte y tiempos de espera agotados devuelven
  errores de red o tiempo agotado.
- Todo el texto de los hallazgos, ubicaciones, atributos de evidencia y
  referencias pasa por el redactor de RSS antes de enviarse. Los fragmentos de
  evidencia solo se incluyen cuando `allow_source_code = true` y aun así se
  redactan.
- La salida del modelo es asesoramiento no confiable: hay que validarla y volver
  a analizar antes de confiar en ella. Ninguna sugerencia de IA modifica el
  código ni la política de seguridad automáticamente.

## Verificación

- `crates/rss-ai` incluye pruebas unitarias y de integración con un servidor
  simulado que cubren el handshake MCP, la reutilización de sesión, la
  autenticación bearer, la redacción, el opt-in de fragmentos, las herramientas
  ausentes, los errores de herramientas y los resúmenes en texto plano.
- `crates/rss-cli/tests/cli_cloud_ai.rs` prueba los comandos `rss ai` contra un
  Cyber Core simulado: IA desactivada por defecto, rechazo de otros proveedores,
  variable de entorno ausente, redacción de secretos, ausencia de fragmentos por
  defecto y fallo cerrado cuando falta la herramienta de IA.
- En Cyber Core, `tests/server/test_mcp.py` cubre la exposición de las tres
  herramientas, sus contratos de respuesta, validación y límites de entrada,
  requisito de suscripción de pago activa, auditoría y ausencia de fuga de URLs.
- `scripts/smoke_cyber_core.py` ejecuta una prueba local cruzada real contra un
  servidor Cyber Core real en proceso con clave Ed25519 efímera y un tenant de
  pago y otro sin suscripción: ejecuta `rss scan` y los comandos `rss ai`
  reales, y verifica handshake MCP, respuestas, auditoría, rechazo sin
  suscripción, ausencia del secreto crudo y de snippets en las peticiones.
  Requiere el checkout hermano de Cyber Core y su entorno Python de desarrollo.

Comandos de verificación:

```bash
cargo test -p rss-ai --all-targets
cargo test -p rss-cli --test cli_cloud_ai
cargo build -p rss-cli
../Axyron-Cyber-Core/.venv/bin/python scripts/smoke_cyber_core.py \
  --cyber-core ../Axyron-Cyber-Core --rss-bin target/debug/rss
```
