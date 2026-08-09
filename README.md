# wazuh-geoip-pipeline

Automatiza la construcción y (opcionalmente) la aplicación de fallbacks
prioridad/fallback en el `geoip` processor del ingest pipeline de
Wazuh/OpenSearch — por ejemplo, priorizar `original_srcip` sobre `srcip`
cuando ambos existen, y caer automáticamente a `srcip` cuando el log no
trae `original_srcip` (típico en eventos detrás de un proxy/WAF).

El script preserva intactos todos los processors `geoip` default del
pipeline de Wazuh (AWS, GCP, Office365, Windows, etc.) — solo modifica o
inserta los pares que le indiques.

## Requisitos

- Python 3.9+
- Acceso HTTP(S) al Wazuh indexer (OpenSearch), con usuario/rol que tenga
  permiso sobre `_ingest/pipeline` (lectura y, en modo `apply`, escritura).

## Instalación

Este proyecto usa `venv` (incluido en la stdlib de Python, sin dependencias
externas de gestor de paquetes) + `requirements.txt`. No requiere `poetry`
ni `uv` para funcionar, aunque son compatibles si prefieres usarlos.

```bash
git clone <url-del-repo>
cd wazuh-geoip-pipeline

# Crear y activar el entorno virtual
python3 -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate         # Windows PowerShell

# Instalar dependencias
pip install -r requirements.txt
```

Para salir del entorno virtual en cualquier momento: `deactivate`.

### Alternativa con `uv` (opcional, más rápido)

Si tienes [`uv`](https://github.com/astral-sh/uv) instalado, es el
equivalente más cercano a `pnpm install` (resuelve, crea el venv e instala
en un solo paso):

```bash
uv venv
uv pip install -r requirements.txt
```

## Configuración de credenciales

El script resuelve las credenciales del Wazuh indexer en este orden (el
primero que encuentre, gana):

1. Argumentos `--user` / `--password`
2. Variables de entorno `WAZUH_USER` / `WAZUH_PASS`
3. Archivo `.env` en el directorio de trabajo
4. Si nada de lo anterior existe, se piden por `input()` interactivo
   (el password se oculta con `getpass`)

Copia la plantilla y edítala con tus credenciales reales:

```bash
cp .env.example .env
```

`.env` está en `.gitignore` — nunca se sube al repositorio.

## Uso
 
### Ayuda general
 
```bash
python3 wazuh_geoip_pipeline.py --help
```
 
```
usage: wazuh_geoip_pipeline.py [-h] --host HOST --pipeline-id PIPELINE_ID
                               [--pairs-file PAIRS_FILE] [--pair PAIR]
                               [--properties [PROPERTIES ...]]
                               [--output OUTPUT] [--user USER]
                               [--password PASSWORD]
                               [--simulate-docs SIMULATE_DOCS]
                               {generate,apply}
 
Genera y opcionalmente aplica fallbacks GeoIP en el pipeline de Wazuh.
 
positional arguments:
  {generate,apply}      generate = solo arma el JSON. apply = arma y aplica en
                        Wazuh.
 
options:
  -h, --help            show this help message and exit
  --host HOST           URL del Wazuh indexer, ej. https://localhost:9200
  --pipeline-id PIPELINE_ID
                        Nombre del pipeline, ej. filebeat-7.10.2-wazuh-alerts-
                        pipeline
  --pairs-file PAIRS_FILE
                        Archivo JSON con lista de pares priority/fallback
  --pair PAIR           Par en formato prioridad:fallback. Repetible.
  --properties [PROPERTIES ...]
                        Propiedades geoip a extraer
  --output OUTPUT       Archivo de salida para el JSON generado
  --user USER           Usuario del indexer (si no, WAZUH_USER o prompt)
  --password PASSWORD   Password del indexer (si no, WAZUH_PASS o prompt)
  --simulate-docs SIMULATE_DOCS
                        Archivo JSON con lista de docs para el _simulate
                        previo al apply
```
 
Al correr `generate` o `apply`, el script guarda **dos archivos**:
 
1. `pipeline_generado.json` (o el nombre que pases en `--output`) — el JSON
   puro del pipeline, útil para diffs, versionado en git, o para pasarlo
   como body a un `PUT` vía `curl`/Python.
2. `pipeline_generado.devtools.txt` — el mismo contenido pero **con el
   verbo y endpoint como primera línea** (`PUT _ingest/pipeline/<id>`),
   en el formato exacto que espera la consola de Dev Tools de Wazuh/
   OpenSearch. Se puede copiar y pegar completo, sin editar nada.
El contenido de `pipeline_generado.devtools.txt` también se imprime en
pantalla al final de la corrida, delimitado por marcadores
`----- COPIAR DESDE AQUÍ -----` / `----- HASTA AQUÍ -----` para copiarlo
directo de la terminal si no quieres abrir el archivo.
 
### Modo `generate` — solo construir el JSON (no toca Wazuh)
 
Igual necesita `GET` al pipeline actual (para detectar los campos geoip
default), pero nunca escribe nada.
 
```bash
python3 wazuh_geoip_pipeline.py generate \
  --host https://localhost:9200 \
  --pipeline-id filebeat-7.10.2-wazuh-alerts-pipeline \
  --pairs-file pares.json \
  --output pipeline_nuevo.json
```
 
### Modo `apply` — generar, simular y aplicar
 
En este modo, `--simulate-docs` es obligatorio: el script nunca hace el
`PUT` sin antes correr un `_simulate` limpio, y pide confirmación explícita
(`si`) antes de escribir en el indexer.
 
```bash
python3 wazuh_geoip_pipeline.py apply \
  --host https://localhost:9200 \
  --pipeline-id filebeat-7.10.2-wazuh-alerts-pipeline \
  --pairs-file pares.json \
  --simulate-docs docs_prueba.json
```
 
## Definir pares prioridad/fallback
 
Se pueden combinar ambas formas en la misma corrida:
 
**Archivo JSON** (`pares.json`):
 
```json
[
  {"priority": "data.original_srcip", "fallback": "data.srcip"},
  {"priority": "data.original_srccountry", "fallback": "data.srccountry"}
]
```
 
**Argumento CLI repetible** (`prioridad:fallback`):
 
```bash
--pair data.win.log.address:data.address
```
 
Funciona con cualquier profundidad de anidamiento (`data.srcip`,
`data.win.log.address`, `data.aws.service.action...ipAddressV4`, etc.) — la
condición de fallback se construye dinámicamente con el operador null-safe
`?.` de Painless, así que no revienta si un nivel intermedio del documento
no existe.
 
## Qué hace el script internamente
 
1. `GET _ingest/pipeline/<pipeline-id>` — obtiene el pipeline actual.
2. Escanea todos los processors `geoip` existentes y detecta qué campos
   están indexados por default.
3. Por cada par `(priority, fallback)`:
   - Si existe un `geoip` default apuntando al campo `fallback`, lo
     **reemplaza en su misma posición** por dos processors: uno de
     prioridad (`ignore_missing: true`) y uno de fallback con una
     condición `if` que solo se ejecuta cuando el campo de prioridad no
     existe, es `null` o está vacío.
   - Si no hay default previo para ese `fallback`, inserta el par nuevo
     al inicio del bloque de processors `geoip`.
   - El resto de processors (AWS, GCP, Office365, Windows, `date`,
     `remove`, etc.) se preserva sin cambios.
4. Guarda el pipeline resultante en `--output`.
5. (Solo en `apply`) Corre `_ingest/pipeline/_simulate` con los docs de
   `--simulate-docs`; si hay errores, aborta sin aplicar. Si no, pide
   confirmación y hace `PUT _ingest/pipeline/<pipeline-id>`.
## Notas
 
- El cambio en el pipeline solo afecta a **documentos nuevos** que se
  indexen después de aplicarlo. No reprocesa datos históricos — para eso
  se necesita un `_reindex` aparte apuntando al pipeline actualizado.
- Si tu Wazuh indexer usa certificado autofirmado, el script ya deshabilita
  la verificación TLS (`verify=False`) y silencia el warning
  correspondiente de `urllib3`. Si tu entorno usa un CA propio, se puede
  ajustar para pasar `verify=<ruta-al-cert>` en vez de `False`.
- El archivo `*.devtools.txt` generado también queda ignorado por git
  (mismo patrón que `*_generado.json` en `.gitignore`), ya que es un
  artefacto local por corrida, no algo para versionar.