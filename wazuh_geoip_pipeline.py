#!/usr/bin/env python3
"""
wazuh_geoip_pipeline.py

Automatiza la construcción y (opcionalmente) aplicación de fallbacks
prioridad/fallback en el processor `geoip` del ingest pipeline de
Wazuh/OpenSearch (ej. usar `original_srcip` si existe, si no caer a
`srcip`), preservando intactos todos los processors geoip default
(AWS, GCP, Office365, Windows, etc.).

MODOS
-----
generate   Solo construye el JSON del pipeline modificado y lo guarda
           en disco. No toca el indexer.
apply      Construye el JSON, corre un _simulate contra el indexer con
           documentos de prueba, y si no hay errores, hace el PUT real.

PARES PRIORIDAD/FALLBACK
-------------------------
Se pueden definir de dos formas (se pueden combinar):

1) Archivo JSON (--pairs-file pares.json):
   [
     {"priority": "data.original_srcip", "fallback": "data.srcip"},
     {"priority": "data.original_srccountry", "fallback": "data.srccountry"}
   ]

2) Argumentos CLI repetibles (--pair prioridad:fallback):
   --pair data.original_srcip:data.srcip

CREDENCIALES
------------
Orden de resolución (el primero que exista gana):
  1. Argumentos --user / --password
  2. Variables de entorno WAZUH_USER / WAZUH_PASS
  3. Archivo .env en el directorio actual (WAZUH_USER=... WAZUH_PASS=...)
  4. Si nada de lo anterior existe, se piden por input() interactivo
     (password oculto con getpass).

EJEMPLOS
--------
# Solo generar el JSON, combinando archivo + CLI, sin tocar Wazuh
python3 wazuh_geoip_pipeline.py generate \
    --host https://localhost:9200 \
    --pipeline-id filebeat-7.10.2-wazuh-alerts-pipeline \
    --pairs-file pares.json \
    --pair data.original_srcport:data.srcport \
    --output pipeline_nuevo.json

# Generar y aplicar (con simulate previo obligatorio)
python3 wazuh_geoip_pipeline.py apply \
    --host https://localhost:9200 \
    --pipeline-id filebeat-7.10.2-wazuh-alerts-pipeline \
    --pair data.original_srcip:data.srcip \
    --simulate-docs docs_prueba.json
"""

import argparse
import getpass
import json
import os
import sys
from copy import deepcopy
from pathlib import Path

import requests
import urllib3

try:
    from dotenv import load_dotenv
    load_dotenv()  # carga .env si existe en el cwd, no falla si no existe
except ImportError:
    pass

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_GEOIP_PROPERTIES = ["city_name", "country_name", "region_name", "location"]


# --------------------------------------------------------------------------
# Credenciales
# --------------------------------------------------------------------------
def resolve_credentials(args):
    user = args.user or os.getenv("WAZUH_USER")
    password = args.password or os.getenv("WAZUH_PASS")

    if not user:
        user = input("Usuario del Wazuh indexer: ").strip()
    if not password:
        password = getpass.getpass("Password del Wazuh indexer: ")

    return user, password


# --------------------------------------------------------------------------
# Pares prioridad/fallback
# --------------------------------------------------------------------------
def load_pairs(args):
    pairs = []

    if args.pairs_file:
        path = Path(args.pairs_file)
        if not path.exists():
            sys.exit(f"[ERROR] No existe el archivo de pares: {path}")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for item in data:
            if "priority" not in item or "fallback" not in item:
                sys.exit(f"[ERROR] Par mal formado en {path}: {item}")
            pairs.append((item["priority"], item["fallback"]))

    if args.pair:
        for raw in args.pair:
            if ":" not in raw:
                sys.exit(f"[ERROR] Formato inválido en --pair '{raw}'. Usa prioridad:fallback")
            priority, fallback = raw.split(":", 1)
            pairs.append((priority.strip(), fallback.strip()))

    if not pairs:
        sys.exit("[ERROR] No se definió ningún par. Usa --pairs-file y/o --pair.")

    # Dedup preservando orden
    seen = set()
    unique_pairs = []
    for p in pairs:
        if p not in seen:
            seen.add(p)
            unique_pairs.append(p)

    return unique_pairs


# --------------------------------------------------------------------------
# Wazuh / OpenSearch API
# --------------------------------------------------------------------------
def get_pipeline(session, host, pipeline_id, auth):
    url = f"{host}/_ingest/pipeline/{pipeline_id}"
    resp = session.get(url, auth=auth, verify=False, timeout=15)
    resp.raise_for_status()
    body = resp.json()
    if pipeline_id not in body:
        sys.exit(f"[ERROR] El pipeline '{pipeline_id}' no existe en {host}")
    return body[pipeline_id]


def simulate_pipeline(session, host, pipeline_body, docs, auth):
    url = f"{host}/_ingest/pipeline/_simulate"
    payload = {"pipeline": pipeline_body, "docs": docs}
    resp = session.post(url, auth=auth, verify=False, timeout=15, json=payload)
    resp.raise_for_status()
    return resp.json()


def put_pipeline(session, host, pipeline_id, pipeline_body, auth):
    url = f"{host}/_ingest/pipeline/{pipeline_id}"
    resp = session.put(url, auth=auth, verify=False, timeout=15, json=pipeline_body)
    resp.raise_for_status()
    return resp.json()


# --------------------------------------------------------------------------
# Descubrimiento de campos default + construcción del pipeline nuevo
# --------------------------------------------------------------------------
def find_default_geoip_fields(pipeline_body):
    """Devuelve lista de (index_en_processors, field) para cada processor geoip existente."""
    found = []
    for idx, proc in enumerate(pipeline_body.get("processors", [])):
        if "geoip" in proc:
            field = proc["geoip"].get("field")
            found.append((idx, field))
    return found


def build_priority_processor(field, properties):
    return {
        "geoip": {
            "ignore_failure": True,
            "field": field,
            "target_field": "GeoLocation",
            "properties": properties,
            "ignore_missing": True,
        }
    }


def build_fallback_processor(field, priority_field, properties):
    # Condición null-safe con el operador ?. de Painless, válida para
    # cualquier profundidad de anidamiento (data.srcip, data.win.log.address,
    # data.aws.service.action...ipAddressV4, etc.) sin riesgo de
    # NullPointerException en niveles intermedios inexistentes.
    parts = priority_field.split(".")
    safe_path = "ctx?." + "?.".join(parts)
    full_path = "ctx." + ".".join(parts)
    condition = f"{safe_path} == null || {full_path} == ''"

    return {
        "geoip": {
            "ignore_failure": True,
            "field": field,
            "target_field": "GeoLocation",
            "properties": properties,
            "ignore_missing": True,
            "if": condition,
        }
    }


def merge_pairs_into_pipeline(pipeline_body, pairs, properties):
    """
    Reemplaza, para cada par (priority, fallback), el processor geoip default
    que apunta a `fallback` por dos processors (priority + fallback con if).
    Si no existe un processor default para ese fallback, inserta el par al
    inicio de la lista de processors geoip (antes del primer geoip existente).
    Preserva todo lo demás sin tocar.
    """
    new_pipeline = deepcopy(pipeline_body)
    processors = new_pipeline["processors"]

    default_fields = find_default_geoip_fields(new_pipeline)
    report = {"reemplazados": [], "insertados_nuevos": [], "ya_existian": []}

    for priority_field, fallback_field in pairs:
        match_idx = None
        for idx, field in default_fields:
            if field == fallback_field:
                match_idx = idx
                break

        priority_proc = build_priority_processor(priority_field, properties)
        fallback_proc = build_fallback_processor(fallback_field, priority_field, properties)

        if match_idx is not None:
            # Reemplaza el processor default por los dos nuevos, en su misma posición
            processors[match_idx:match_idx + 1] = [priority_proc, fallback_proc]
            report["reemplazados"].append((priority_field, fallback_field))
            # Recalcular índices porque la lista cambió de tamaño
            default_fields = find_default_geoip_fields(new_pipeline)
        else:
            # No había default para ese fallback: se inserta al inicio del bloque geoip
            first_geoip_idx = next(
                (i for i, p in enumerate(processors) if "geoip" in p), len(processors)
            )
            processors[first_geoip_idx:first_geoip_idx] = [priority_proc, fallback_proc]
            report["insertados_nuevos"].append((priority_field, fallback_field))
            default_fields = find_default_geoip_fields(new_pipeline)

    return new_pipeline, report


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Genera y opcionalmente aplica fallbacks GeoIP en el pipeline de Wazuh."
    )
    parser.add_argument("mode", choices=["generate", "apply"], help="generate = solo arma el JSON. apply = arma y aplica en Wazuh.")
    parser.add_argument("--host", required=True, help="URL del Wazuh indexer, ej. https://localhost:9200")
    parser.add_argument("--pipeline-id", required=True, help="Nombre del pipeline, ej. filebeat-7.10.2-wazuh-alerts-pipeline")
    parser.add_argument("--pairs-file", help="Archivo JSON con lista de pares priority/fallback")
    parser.add_argument("--pair", action="append", help="Par en formato prioridad:fallback. Repetible.")
    parser.add_argument("--properties", nargs="*", default=DEFAULT_GEOIP_PROPERTIES, help="Propiedades geoip a extraer")
    parser.add_argument("--output", default="pipeline_generado.json", help="Archivo de salida para el JSON generado")
    parser.add_argument("--user", help="Usuario del indexer (si no, WAZUH_USER o prompt)")
    parser.add_argument("--password", help="Password del indexer (si no, WAZUH_PASS o prompt)")
    parser.add_argument("--simulate-docs", help="Archivo JSON con lista de docs para el _simulate previo al apply")

    args = parser.parse_args()

    pairs = load_pairs(args)
    session = requests.Session()
    auth = resolve_credentials(args) if args.mode == "apply" or args.host else (None, None)

    # Para generate también necesitamos leer el pipeline actual, así que
    # pedimos credenciales en ambos modos (GET requiere auth igual que PUT).
    if args.mode == "generate" and auth == (None, None):
        auth = resolve_credentials(args)

    print(f"[INFO] Obteniendo pipeline actual '{args.pipeline_id}' desde {args.host} ...")
    current_pipeline = get_pipeline(session, args.host, args.pipeline_id, auth)

    default_fields = find_default_geoip_fields(current_pipeline)
    print(f"[INFO] Campos geoip default detectados ({len(default_fields)}):")
    for idx, field in default_fields:
        print(f"       - {field}")

    new_pipeline, report = merge_pairs_into_pipeline(current_pipeline, pairs, args.properties)

    print("\n[INFO] Resultado del merge:")
    for pair in report["reemplazados"]:
        print(f"       [REEMPLAZADO] {pair[1]}  ->  prioridad {pair[0]} + fallback {pair[1]}")
    for pair in report["insertados_nuevos"]:
        print(f"       [INSERTADO NUEVO] {pair[0]} -> {pair[1]} (no había default previo)")

    out_path = Path(args.output)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(new_pipeline, f, indent=2, ensure_ascii=False)
    print(f"\n[OK] Pipeline generado guardado en: {out_path.resolve()}")

    # Archivo adicional en sintaxis de Dev Tools de Wazuh/OpenSearch, listo
    # para copiar y pegar directo en la consola (PUT + body en una sola pieza).
    devtools_path = out_path.with_suffix(".devtools.txt")
    devtools_body = json.dumps(new_pipeline, indent=2, ensure_ascii=False)
    devtools_text = f"PUT _ingest/pipeline/{args.pipeline_id}\n{devtools_body}\n"
    with open(devtools_path, "w", encoding="utf-8") as f:
        f.write(devtools_text)
    print(f"[OK] Request para Dev Tools guardado en: {devtools_path.resolve()}")
    print("\n----- COPIAR DESDE AQUÍ PARA DEV TOOLS -----")
    print(devtools_text)
    print("----- HASTA AQUÍ -----")

    if args.mode == "generate":
        print("[INFO] Modo generate: no se aplicó nada en Wazuh.")
        return

    # ---- modo apply ----
    if not args.simulate_docs:
        sys.exit("[ERROR] --simulate-docs es obligatorio en modo apply (no se aplica a ciegas).")

    docs_path = Path(args.simulate_docs)
    if not docs_path.exists():
        sys.exit(f"[ERROR] No existe el archivo de docs de prueba: {docs_path}")
    with open(docs_path, "r", encoding="utf-8") as f:
        docs = json.load(f)

    print("\n[INFO] Corriendo _simulate antes de aplicar ...")
    sim_result = simulate_pipeline(session, args.host, new_pipeline, docs, auth)

    errors = [d for d in sim_result.get("docs", []) if "error" in d.get("doc", {}) or "error" in d]
    if errors:
        print("[ERROR] El simulate arrojó errores, no se aplica el pipeline:")
        print(json.dumps(errors, indent=2, ensure_ascii=False))
        sys.exit(1)

    print("[OK] Simulate sin errores. Resultado:")
    print(json.dumps(sim_result, indent=2, ensure_ascii=False))

    confirm = input("\n¿Aplicar este pipeline en Wazuh ahora? (escribe 'si' para confirmar): ").strip().lower()
    if confirm != "si":
        print("[INFO] Cancelado por el usuario. No se aplicó nada.")
        return

    print("[INFO] Aplicando PUT al pipeline ...")
    put_result = put_pipeline(session, args.host, args.pipeline_id, new_pipeline, auth)
    print("[OK] Resultado del PUT:")
    print(json.dumps(put_result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()