import html
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template_string, request
try:
    from pymongo import MongoClient
except ImportError:
    MongoClient = None

load_dotenv()

app = Flask(__name__)

# Límite de tamaño de payload (anti-abuso). Configurable vía env.
MAX_REPORT_BYTES = int(os.getenv("MAX_REPORT_BYTES", str(512 * 1024)))  # 512 KB
app.config["MAX_CONTENT_LENGTH"] = MAX_REPORT_BYTES

# Token compartido con los ESP (header X-Pax-Token). Vacío = endpoint abierto (no recomendado).
PAX_API_TOKEN = os.getenv("PAX_API_TOKEN", "")

# Tope de objetivos aceptados por reporte (defensa ante payloads anómalos).
MAX_OBJETIVOS_POR_REPORTE = int(os.getenv("MAX_OBJETIVOS_POR_REPORTE", "256"))

# Lock global para serializar el acceso a la memoria de entidades entre hilos.
_report_lock = threading.Lock()

# Antigüedad máxima de una entidad sin verse antes de purgarla (0 = nunca).
ENTITY_DECAY_DAYS = float(os.getenv("ENTITY_DECAY_DAYS", "0"))

APP_VERSION = "2.2.0"
REPORT_STALE_SECONDS = int(os.getenv("REPORT_STALE_SECONDS", "60"))
HOME_PROX_THRESHOLD = int(os.getenv("HOME_PROX_THRESHOLD", "60"))
RECENT_REPORT_LIMIT = 256
DB_PATH = os.getenv("PAX_MEMORY_PATH", "memoria_agente.json")
SIMILARITY_MATCH_THRESHOLD = 0.86
MIN_STRONG_FEATURE_MATCHES = 3
MIN_MATCH_MARGIN = 0.05
ALIAS_CONFIRMATION_HITS = 2
MAX_FEATURE_SAMPLES = 20
PENDING_MATCH_TTL = timedelta(minutes=5)
# Ponderacion por rareza: un valor compartido por muchas entidades pesa menos.
RARITY_MIN_ENTITIES = 5      # con menos entidades en memoria no se corrige
RARITY_MIN_FACTOR = 0.15     # piso del peso de un campo muy comun
RARITY_STRONG_MIN = 0.5      # un campo cuenta como "fuerte" solo si <50% lo comparte

ENABLE_OMNISTATUS = os.getenv("ENABLE_OMNISTATUS", "0")
OMNISTATUS_API = os.getenv("OMNISTATUS_ENDPOINT", "")

MONGO_URI = os.getenv("MONGO_URI", "")
MONGO_DB_NAME = os.getenv("MONGO_DB", "omnistatus")
MONGO_EVENTS_COLLECTION = os.getenv("MONGO_EVENTS_COLLECTION", "events")
MONGO_SERVER_SELECTION_TIMEOUT_MS = int(os.getenv("MONGO_SERVER_SELECTION_TIMEOUT_MS", "2500"))

ENABLE_TELEGRAM = os.getenv("ENABLE_TELEGRAM", "0")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
TELEGRAM_MIN_PROX = int(os.getenv("TELEGRAM_MIN_PROX", "60"))
TELEGRAM_COOLDOWN_SECONDS = int(os.getenv("TELEGRAM_COOLDOWN_SECONDS", "300"))

# ===== Memoria PAX en Mongo (colección aparte, separada de Sentinex/events) =====
# Reutiliza MONGO_URI / MONGO_DB pero en su PROPIA colección.
MONGO_MEMORY_COLLECTION = os.getenv("MONGO_MEMORY_COLLECTION", "pax_memory")
MEMORY_DOC_ID = "pax_memory_state"

# ===== Motor de detección local (reglas) =====
# Las reglas SOLO etiquetan cada dispositivo (obj["alerts"]); NO mandan a Telegram
# salvo que ENABLE_REALTIME_ALERTS=1. El canal Telegram lo maneja el cron de OpenAI.
ENABLE_LOCAL_ANALYSIS = os.getenv("ENABLE_LOCAL_ANALYSIS", "1")
ENABLE_REALTIME_ALERTS = os.getenv("ENABLE_REALTIME_ALERTS", "0")  # 0 = solo IA decide qué avisar
ALERT_ON_UNKNOWN = os.getenv("ALERT_ON_UNKNOWN", "1")          # desconocido cerca
ALERT_ON_RETURN = os.getenv("ALERT_ON_RETURN", "1")           # recurrente vuelve
ALERT_ON_NIGHT = os.getenv("ALERT_ON_NIGHT", "1")            # anomalía horaria
ALERT_ON_CROWD = os.getenv("ALERT_ON_CROWD", "1")            # aglomeración
ALERT_RETURN_ABSENCE_MIN = int(os.getenv("ALERT_RETURN_ABSENCE_MIN", "30"))
ALERT_CROWD_THRESHOLD = int(os.getenv("ALERT_CROWD_THRESHOLD", "15"))
ALERT_QUIET_START = int(os.getenv("ALERT_QUIET_START", "0"))   # hora local inicio franja "rara"
ALERT_QUIET_END = int(os.getenv("ALERT_QUIET_END", "6"))     # hora local fin franja "rara"
ALERT_TZ_OFFSET = int(os.getenv("ALERT_TZ_OFFSET", "0"))      # offset horas vs UTC (ej. Chile -4)

# ===== Análisis IA -> Telegram (canal principal de avisos) =====
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")
OPENAI_MAX_TOKENS = int(os.getenv("OPENAI_MAX_TOKENS", "400"))
OPENAI_TEMPERATURE = float(os.getenv("OPENAI_TEMPERATURE", "0.3"))
AI_CRON_INTERVAL_HOURS = float(os.getenv("AI_CRON_INTERVAL_HOURS", "3"))   # corre cada 3 h
AI_CRON_WINDOW_HOURS = float(os.getenv("AI_CRON_WINDOW_HOURS", "12"))      # mira 12 h atrás
AI_ANALYSIS_PROMPT = os.getenv(
    "AI_ANALYSIS_PROMPT",
    (
        "Eres el analista de PaxRadar, un sensor WiFi que detecta dispositivos por sus probe requests. "
        "Recibes conteos de direcciones Wi-Fi por barrido o eventos con ID corto, nombre, intensidad relativa (0-100), recurrencia, "
        "confianza, hora, y etiquetas de alerta (desconocido_cerca, recurrente_vuelve, anomalia_horaria, aglomeracion). "
        "Resume la actividad de radio para Telegram. Una señal intensa no determina la ubicación de una persona. "
        "Prioriza: desconocidos cercanos repetidos, recurrentes que reaparecen, actividad en horarios inusuales y aglomeraciones. "
        "Sé concreto y breve (máximo ~600 caracteres), en español, sin inventar datos. "
        "Si no hay nada relevante, responde exactamente: SIN_NOVEDAD."
    ),
)

FIELD_WEIGHTS = {
    "ies": 0.22,
    "rates": 0.14,
    "xrates": 0.06,
    "vendors": 0.15,
    "extcaps": 0.10,
    "htcaps": 0.10,
    "vhtcaps": 0.05,
    "rsn": 0.07,
    "extids": 0.05,
    "probe_bucket": 0.03,
    "wildcard_bucket": 0.03,
}

STABLE_PROFILE_FIELDS = (
    "ies",
    "rates",
    "xrates",
    "vendors",
    "extcaps",
    "htcaps",
    "vhtcaps",
    "rsn",
    "extids",
)


mongo_client = None
mongo_events_collection = None
mongo_memory_collection = None

if MONGO_URI and MongoClient:
    try:
        mongo_client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=MONGO_SERVER_SELECTION_TIMEOUT_MS,
        )
        mongo_client.admin.command("ping")
        mongo_events_collection = mongo_client[MONGO_DB_NAME][MONGO_EVENTS_COLLECTION]
        # Colección PROPIA para la memoria PAX (entidades). Aislada de 'events'.
        mongo_memory_collection = mongo_client[MONGO_DB_NAME][MONGO_MEMORY_COLLECTION]
    except Exception as exc:
        print(f"MongoDB Error: {exc}")
        mongo_client = None
        mongo_events_collection = None
        mongo_memory_collection = None


def mongo_events_enabled():
    return mongo_events_collection is not None


def mongo_event_count():
    if mongo_events_collection is None:
        return 0
    try:
        return mongo_events_collection.count_documents({})
    except Exception as exc:
        print(f"MongoDB count error: {exc}")
        return 0


def recent_omnistatus_events(limit=12):
    if mongo_events_collection is None:
        return []

    try:
        rows = mongo_events_collection.find(
            {},
            {
                "source": 1,
                "text": 1,
                "score": 1,
                "detected_at": 1,
                "created_at": 1,
                "pattern_id": 1,
                "display_id": 1,
                "prox": 1,
                "confidence_label": 1,
                "type": 1,
                "pax": 1,
            },
        ).sort("_id", -1).limit(limit)

        events = []
        for row in rows:
            created_at = row.get("created_at", "")
            if isinstance(created_at, datetime):
                created_at = created_at.replace(microsecond=0).isoformat() + "Z"

            events.append({
                "type": row.get("type", ""),
                "pax": row.get("pax"),
                "source": row.get("source", ""),
                "text": row.get("text", ""),
                "score": row.get("score", 0),
                "detected_at": row.get("detected_at", ""),
                "created_at": created_at,
                "pattern_id": row.get("pattern_id", ""),
                "display_id": row.get("display_id", "--"),
                "prox": row.get("prox", 0),
                "confidence_label": row.get("confidence_label", ""),
            })
        return events
    except Exception as exc:
        print(f"MongoDB recent events error: {exc}")
        return []


def save_omnistatus_event(event):
    if not MONGO_URI:
        return False, "disabled"
    if not MongoClient:
        return False, "missing_pymongo"
    if mongo_events_collection is None:
        return False, "unavailable"

    try:
        mongo_events_collection.insert_one(event)
        return True, "saved"
    except Exception as exc:
        print(f"MongoDB event save error: {exc}")
        return False, "error"


def build_omnistatus_event(obj, score, detected_at, esp_id="", esp_location=""):
    source = f"PaxRadar-{obj.get('display_id', '--')}"
    text = obj.get("signal_summary", "")
    return {
        "source": source,
        "text": text,
        "score": score,
        "service": "PaxRadar",
        "type": "pax_radar_detection",
        "detected_at": detected_at,
        "created_at": utc_now(),
        "esp_id": esp_id,
        "esp_location": esp_location,
        "pattern_id": obj.get("pattern_id", ""),
        "profile_id": obj.get("profile_id", ""),
        "display_id": obj.get("display_id", "--"),
        "custom_name": obj.get("custom_name", ""),
        "prox": int(obj.get("prox", 0) or 0),
        "score_pct": obj.get("score_pct", 0),
        "confidence_label": obj.get("confidence_label", "Baja"),
        "recurrent": bool(obj.get("recurrent")),
        "rotated": bool(obj.get("rotated")),
        "payload": obj.copy(),
    }


def inject_omnistatus(source: str, text: str, score: float):
    if ENABLE_OMNISTATUS != "1" or not OMNISTATUS_API:
        return

    target_url = OMNISTATUS_API
    if not target_url.endswith("/event") and not target_url.endswith("/events"):
        target_url = target_url.rstrip("/") + "/event"

    try:
        payload = {"source": source, "text": text, "score": score}
        r = requests.post(target_url, json=payload, timeout=5)

        if r.status_code == 422:
            print(f"OmniStatus 422 Unprocessable Entity! Response: {r.text} | Payload: {json.dumps(payload)}")
        elif r.status_code != 200:
            print(f"OmniStatus returned {r.status_code}: {r.text}")

    except Exception as e:
        print(f"OmniStatus Error: {e}")


def telegram_enabled():
    return ENABLE_TELEGRAM == "1" and bool(TELEGRAM_BOT_TOKEN) and bool(TELEGRAM_CHAT_ID)


def send_telegram_alert(message: str):
    if not telegram_enabled():
        return False, "disabled"

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    try:
        response = requests.post(url, json=payload, timeout=6)
        if response.status_code == 200:
            return True, "sent"
        print(f"Telegram returned {response.status_code}: {response.text}")
        return False, f"http_{response.status_code}"
    except Exception as exc:
        print(f"Telegram Error: {exc}")
        return False, "error"


# ===== Motor de análisis local (reglas) + despacho de alertas =====
_alert_cooldowns = {}
_alert_lock = threading.Lock()


def _local_hour(dt=None):
    dt = dt or utc_now()
    return (dt + timedelta(hours=ALERT_TZ_OFFSET)).hour


def is_quiet_hour(hour=None):
    hour = _local_hour() if hour is None else hour
    start, end = ALERT_QUIET_START, ALERT_QUIET_END
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end  # franja que cruza medianoche


def alert_cooldown_ok(key):
    now = time.time()
    with _alert_lock:
        last = _alert_cooldowns.get(key, 0)
        if now - last < TELEGRAM_COOLDOWN_SECONDS:
            return False
        _alert_cooldowns[key] = now
        return True


def dispatch_alert(key, message):
    if not telegram_enabled():
        return False
    if not alert_cooldown_ok(key):
        return False
    ok, status = send_telegram_alert(message)
    server_status["last_alert_at"] = now_iso()
    server_status["last_alert_status"] = status
    print(f">> Alerta Telegram key={key} ok={ok} status={status}")
    return ok


def analizar_objetivo(obj, prev_seen_last, esp_location, live=True):
    """Reglas locales por dispositivo. SIEMPRE devuelve las etiquetas detectadas.
    El envío directo a Telegram solo ocurre si ENABLE_REALTIME_ALERTS=1; de lo
    contrario el canal Telegram lo maneja el cron de OpenAI (que usa estas etiquetas)."""
    if ENABLE_LOCAL_ANALYSIS != "1":
        return []

    disparadas = []
    realtime = live and ENABLE_REALTIME_ALERTS == "1"
    nombre = html.escape(obj.get("custom_name") or obj.get("display_id", "--"))
    prox = int(obj.get("prox", 0) or 0)
    pattern_id = obj.get("pattern_id", "")
    loc = html.escape(esp_location or "?")
    resumen = html.escape(obj.get("signal_summary", ""))

    # 1) Desconocido cerca: nuevo (no recurrente) y con proximidad alta
    if ALERT_ON_UNKNOWN == "1" and not obj.get("recurrent") and not obj.get("association_pending") and prox >= TELEGRAM_MIN_PROX:
        disparadas.append("desconocido_cerca")
        if realtime:
            dispatch_alert(
                f"unknown:{pattern_id}",
                f"\U0001F7E5 <b>Señal intensa de una dirección nueva</b> ({loc})\n"
                f"ID {nombre} · señal {prox}% · {resumen}",
            )

    # 2) Recurrente vuelve: conocido que reaparece tras una ausencia
    if ALERT_ON_RETURN == "1" and obj.get("recurrent"):
        prev = parse_iso(prev_seen_last)
        ahora = parse_iso(obj.get("detected_at"))
        if prev and ahora and (ahora - prev).total_seconds() / 60.0 >= ALERT_RETURN_ABSENCE_MIN:
            gap_min = (ahora - prev).total_seconds() / 60.0
            disparadas.append("recurrente_vuelve")
            if realtime:
                dispatch_alert(
                    f"return:{pattern_id}",
                    f"\U0001F7EA <b>Recurrente volvió</b> ({loc})\n"
                    f"ID {nombre} · sin observar durante {int(gap_min)} min · señal {prox}% "
                    f"· visto {obj.get('seen_count', 1)}x",
                )

    # 3) Anomalía horaria: actividad cercana en franja inusual
    hour = _local_hour(parse_iso(obj.get("detected_at")))
    if ALERT_ON_NIGHT == "1" and prox >= TELEGRAM_MIN_PROX and is_quiet_hour(hour):
        disparadas.append("anomalia_horaria")
        if realtime:
            dispatch_alert(
                f"night:{pattern_id}",
                f"\U0001F7E7 <b>Actividad en horario inusual</b> ({loc})\n"
                f"ID {nombre} · {hour:02d}h local · señal {prox}%",
            )

    return disparadas


def analizar_aglomeracion(pax_total, esp_location, live=True):
    if ENABLE_LOCAL_ANALYSIS != "1" or ALERT_ON_CROWD != "1":
        return False
    total = int(pax_total or 0)
    if total < ALERT_CROWD_THRESHOLD:
        return False
    if live and ENABLE_REALTIME_ALERTS == "1":
        dispatch_alert(
            f"crowd:{esp_location}",
            f"\U0001F7E6 <b>Alta actividad Wi-Fi</b> ({html.escape(esp_location or '?')})\n"
            f"{total} direcciones en un barrido (umbral {ALERT_CROWD_THRESHOLD})",
        )
    return True


def build_analysis_payload(window_hours):
    cutoff = utc_now() - timedelta(hours=window_hours)
    events = []

    if mongo_events_collection is not None:
        try:
            rows = mongo_events_collection.find(
                {"service": "PaxRadar", "detected_at": {"$gte": cutoff.isoformat(timespec="seconds") + "Z"}},
                {"display_id": 1, "prox": 1, "recurrent": 1, "rotated": 1,
                 "confidence_label": 1, "detected_at": 1, "custom_name": 1,
                 "esp_location": 1, "payload.alerts": 1, "type": 1, "pax": 1},
            ).sort("_id", -1).limit(200)
            for row in rows:
                if row.get("type") == "pax_radar_sweep":
                    events.append({
                        "pax": row["pax"], "loc": row.get("esp_location", ""),
                        "at": row.get("detected_at", ""), "alerts": row.get("payload", {}).get("alerts", []),
                    })
                    continue
                events.append({
                    "id": row.get("display_id", "--"),
                    "name": row.get("custom_name", ""),
                    "prox": row.get("prox", 0),
                    "recurrent": row.get("recurrent", False),
                    "rotated": row.get("rotated", False),
                    "conf": row.get("confidence_label", ""),
                    "loc": row.get("esp_location", ""),
                    "at": row.get("detected_at", ""),
                    "alerts": (row.get("payload", {}) or {}).get("alerts", []),
                })
        except Exception as exc:
            print(f"AI cron: MongoDB query error: {exc}")

    if not events:
        cutoff_iso = cutoff.isoformat(timespec="seconds") + "Z"
        sweep = radar_data.get("sweep")
        if sweep and sweep["mode"] == "count" and parse_iso(sweep["captured_at"]) >= cutoff:
            events.append({"pax": sweep["pax"], "loc": sweep["esp_location"],
                           "at": sweep["captured_at"], "alerts": sweep["alerts"]})
        for entity in agente_memory.get("entities", {}).values():
            if (entity.get("seen_last", "") or "") >= cutoff_iso:
                events.append({
                    "id": (entity.get("last_id") or "--")[-6:],
                    "name": entity.get("custom_name", ""),
                    "recurrent": entity.get("seen_count", 0) > 1,
                    "conf": entity.get("last_confidence", ""),
                    "at": entity.get("seen_last", ""),
                })

    return events


def call_openai_analysis(events, window_hours):
    if not OPENAI_API_KEY:
        return None, "no_api_key"

    user_msg = f"Ventana: últimas {window_hours}h. Datos: {json.dumps(events, ensure_ascii=False)}"
    payload = {
        "model": OPENAI_MODEL,
        "messages": [
            {"role": "system", "content": AI_ANALYSIS_PROMPT},
            {"role": "user", "content": user_msg},
        ],
        "max_tokens": OPENAI_MAX_TOKENS,
        "temperature": OPENAI_TEMPERATURE,
    }

    try:
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
            json=payload,
            timeout=30,
        )
        if resp.status_code == 200:
            return resp.json()["choices"][0]["message"]["content"].strip(), "ok"
        print(f"OpenAI returned {resp.status_code}: {resp.text}")
        return None, f"http_{resp.status_code}"
    except Exception as exc:
        print(f"OpenAI error: {exc}")
        return None, "error"


def run_ai_cron():
    while True:
        time.sleep(AI_CRON_INTERVAL_HOURS * 3600)
        try:
            events = build_analysis_payload(AI_CRON_WINDOW_HOURS)
            if not events:
                print("AI cron: sin eventos en la ventana, skip")
                continue
            analysis, ai_status = call_openai_analysis(events, AI_CRON_WINDOW_HOURS)
            if not analysis:
                print(f"AI cron: análisis fallido ({ai_status})")
                continue
            if analysis.strip().upper().startswith("SIN_NOVEDAD"):
                print(f"AI cron: IA reportó sin novedad ({len(events)} eventos), no se envía")
                continue
            msg = (
                f"<b>PaxRadar · Análisis IA</b> ({OPENAI_MODEL})\n"
                f"Ventana: {AI_CRON_WINDOW_HOURS}h · Eventos: {len(events)}\n\n"
                f"{html.escape(analysis)}"
            )
            ok, tg_status = send_telegram_alert(msg)
            print(f"AI cron: enviado={ok} tg={tg_status}")
            server_status["last_alert_at"] = now_iso()
            server_status["last_alert_status"] = tg_status
        except Exception as exc:
            print(f"AI cron error: {exc}")


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>PaxRadar v{{ app_version }}</title>
    <style>
        :root {
            --bg: #050505;
            --panel: #111111;
            --ink: #00ff55;
            --muted: #7a7a7a;
            --accent: #00d1ff;
            --warn: #ff4d4d;
            --recurrent: #ff4dff;
        }
        body {
            background: radial-gradient(circle at top left, #0b0b0b, var(--bg) 55%);
            color: var(--ink);
            font-family: monospace;
            padding: 20px;
        }
        .header {
            border-bottom: 2px solid var(--ink);
            padding-bottom: 10px;
            margin-bottom: 20px;
        }
        .main-wrap {
            display: flex;
            gap: 20px;
        }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
            gap: 15px;
            flex: 3;
        }
        .sidebar {
            flex: 1;
            border: 1px solid var(--ink);
            background: linear-gradient(180deg, rgba(20,20,20,0.95), rgba(10,10,10,0.95));
            padding: 15px;
            min-width: 250px;
            height: fit-content;
        }
        .log-item {
            font-size: 0.8em;
            padding: 8px 0;
            border-bottom: 1px solid #333;
        }
        .status-line {
            color: var(--muted);
            font-size: 0.8em;
            margin-top: 6px;
        }
        .btn {
            background: var(--warn);
            color: #fff;
            border: none;
            padding: 5px 10px;
            cursor: pointer;
            font-family: monospace;
            font-weight: bold;
            float: right;
        }
        .card {
            border: 1px solid var(--ink);
            padding: 15px;
            background: linear-gradient(180deg, rgba(20,20,20,0.95), rgba(10,10,10,0.95));
            min-height: 175px;
        }
        .card.recurrent {
            border-color: var(--recurrent);
            box-shadow: 0 0 10px rgba(255, 77, 255, 0.25);
        }
        .card.new {
            border-color: var(--warn);
            box-shadow: 0 0 10px rgba(255, 77, 77, 0.5);
        }
        .card.high {
            border-color: var(--accent);
            box-shadow: 0 0 10px rgba(0, 209, 255, 0.2);
        }
        .card.home {
            border-color: #ffd166;
            box-shadow: 0 0 12px rgba(255, 209, 102, 0.35);
        }
        .eyebrow {
            font-size: 0.75em;
            color: var(--muted);
            margin-bottom: 4px;
        }
        .score {
            font-size: 2em;
            margin: 6px 0 10px;
        }
        .detail {
            font-size: 0.75em;
            color: var(--muted);
            margin-top: 6px;
            overflow-wrap: anywhere;
        }
        .meta {
            margin-top: 8px;
            font-size: 0.85em;
        }
        .clue-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 6px;
            margin-top: 10px;
        }
        .clue {
            border: 1px solid #2b2b2b;
            padding: 6px;
            background: rgba(255, 255, 255, 0.03);
            min-width: 0;
        }
        .clue-label {
            color: var(--muted);
            font-size: 0.72em;
            margin-bottom: 3px;
        }
        .clue-value {
            color: #e8e8e8;
            font-size: 0.85em;
            overflow-wrap: anywhere;
        }
        .chips {
            display: flex;
            flex-wrap: wrap;
            gap: 5px;
            margin-top: 10px;
        }
        .chip {
            border: 1px solid #333;
            color: #e8e8e8;
            padding: 3px 6px;
            font-size: 0.72em;
            background: rgba(0, 209, 255, 0.08);
        }
        .hint {
            color: var(--muted);
            font-size: 0.75em;
            margin-top: 10px;
            line-height: 1.35;
        }
        .recurrent-name {
            font-size: 1.2em;
            color: var(--ink);
            font-weight: bold;
            display: inline-block;
            margin-bottom: 5px;
        }
        .edit-btn {
            cursor: pointer;
            color: var(--accent);
            background: transparent;
            border: 0;
            margin-left: 10px;
            font-size: 0.9em;
        }
        .edit-btn:hover {
            color: #fff;
        }
        .side-section {
            margin-top: 18px;
            padding-top: 12px;
            border-top: 1px solid #333;
        }
        .section-title {
            margin: 0 0 8px;
            color: var(--accent);
        }
        @media (max-width: 700px) {
            body { padding: 8px; }
            .main-wrap { flex-direction: column; }
            .sidebar { min-width: 0; }
        }
    </style>
    <script>
        const HOME_PROX_THRESHOLD = {{ home_prox_threshold | tojson }};
        let audioCtx;
        let knownIds = new Set();

        document.addEventListener('click', () => {
            const Audio = window.AudioContext || window.webkitAudioContext;
            if (Audio) {
                audioCtx = new Audio();
                audioCtx.resume();
            }
        }, {once: true});

        document.addEventListener('click', event => {
            const button = event.target.closest('button[data-pattern]');
            if (button) setCustomName(button.dataset.pattern, button.dataset.name);
        });

        function playBeep() {
            if (!audioCtx || audioCtx.state === 'suspended') return;
            const oscillator = audioCtx.createOscillator();
            const gainNode = audioCtx.createGain();
            oscillator.type = 'sawtooth';
            oscillator.frequency.value = 880;
            oscillator.connect(gainNode);
            gainNode.connect(audioCtx.destination);
            oscillator.start();
            gainNode.gain.exponentialRampToValueAtTime(0.00001, audioCtx.currentTime + 0.15);
            oscillator.stop(audioCtx.currentTime + 0.15);
        }

        function resetCounters() {
            if (confirm("¿Borrar la memoria de equipos y el último barrido del panel?")) {
                fetch('/api/reset', {method: 'POST'}).then(response => {
                    if (response.ok) knownIds.clear();
                });
            }
        }

        function setCustomName(patternId, currentName) {
            const newName = prompt("Ingresa un nombre para este dispositivo:", currentName || "");
            if (newName !== null) {
                fetch('/api/name', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({pattern_id: patternId, name: newName})
                });
            }
        }

        function esc(value) {
            return String(value ?? "")
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#39;");
        }

        function cleanMac(id) {
            return String(id || "").replace(/[^0-9a-f]/gi, "").toUpperCase();
        }

        function macKind(id) {
            const clean = cleanMac(id);
            if (clean.length < 2) return "sin dato";
            const firstByte = parseInt(clean.slice(0, 2), 16);
            return (firstByte & 0x02) ? "MAC aleatoria" : "MAC global";
        }

        function macOui(id) {
            const clean = cleanMac(id);
            if (clean.length < 6) return "--";
            if (macKind(clean) === "MAC aleatoria") return clean.slice(0, 6) + " (no fabricante)";
            return clean.slice(0, 6);
        }

        function vendorLabel(vendors) {
            const names = {
                "0017F2": "Apple",
                "000A27": "Apple",
                "0050F2": "Microsoft/WMM",
                "506F9A": "Wi-Fi Alliance",
                "001018": "Broadcom",
                "001374": "Atheros/Qualcomm",
                "8CFDF0": "Qualcomm",
                "00E04C": "Realtek",
                "AABBCC": "Privado/Test"
            };
            const tokens = String(vendors || "").split(";").filter(Boolean);
            const labels = tokens.map(token => names[token] || token);
            return labels.length ? labels.join(", ") : "sin OUI IE";
        }

        function featureChips(o) {
            const chips = [];
            if (o.rsn) chips.push("RSN/WPA");
            if (o.htcaps) chips.push("HT 802.11n");
            if (o.vhtcaps) chips.push("VHT 802.11ac");
            if (o.extcaps) chips.push("ExtCaps");
            if (o.extids) chips.push("Ext IE " + o.extids);
            if (!chips.length) chips.push("huella basica");
            return chips.map(label => `<span class="chip">${esc(label)}</span>`).join("");
        }

        function renderCard(o) {
            const classes = ["card"];
            if (o.association_pending) {
                classes.push("high");
            } else if (o.recurrent) {
                classes.push("recurrent");
            } else {
                classes.push("new");
            }
            if (o.score_pct >= 82 && o.recurrent) classes.push("high");
            if (o.home_estimate) classes.push("home");

            const status = o.association_pending
                ? "[ASOCIACION PENDIENTE]"
                : o.recurrent
                    ? `[${esc(o.recurrent_label)}]`
                    : "[PATRON NUEVO]";
            const editButton = o.association_pending ? "" :
                `<button type="button" class="edit-btn" data-pattern="${esc(o.pattern_id)}" data-name="${esc(o.custom_name)}" aria-label="Editar nombre">✎</button>`;
            const seenCountHtml = o.seen_count > 1 ? `<div class="meta" style="color: var(--accent);">Visto: ${esc(o.seen_count)} veces</div>` : "";
            const homeStatusHtml = o.home_estimate
                ? `<div class="meta" style="color: #ffd166;">En casa (estimado) · señal ≥ ${HOME_PROX_THRESHOLD}%</div>`
                : "";

            const titleHtml = o.custom_name
                ? `<div class="recurrent-name">${esc(o.custom_name)}</div>`
                : "";
            const detectedAt = o.detected_at ? new Date(o.detected_at).toLocaleString() : "--";
            const fullId = String(o.id || "").toUpperCase();
            const probes = Number(o.probes || 0);
            const wildcards = Number(o.wildcards || 0);
            const directed = Math.max(probes - wildcards, 0);
            const wildcardRatio = probes ? Math.round((wildcards / probes) * 100) : 0;

            return `
                <div class="${classes.join(" ")}">
                    ${titleHtml}
                    <div class="eyebrow">
                        MAC vista: ${esc(o.display_id)} ${status}
                        ${editButton}
                    </div>
                    <div class="score">Señal ${esc(o.prox ?? "—")}${o.prox == null ? "" : "%"}</div>
                    ${homeStatusHtml}
                    <div class="clue-grid">
                        <div class="clue">
                            <div class="clue-label">Tipo MAC</div>
                            <div class="clue-value">${macKind(fullId)}</div>
                        </div>
                        <div class="clue">
                            <div class="clue-label">OUI MAC</div>
                            <div class="clue-value">${esc(macOui(fullId))}</div>
                        </div>
                        <div class="clue">
                            <div class="clue-label">Vendor IE</div>
                            <div class="clue-value">${esc(vendorLabel(o.vendors))}</div>
                        </div>
                        <div class="clue">
                            <div class="clue-label">Radio</div>
                            <div class="clue-value">vistos ${esc(o.observed_channels || "--")} · anunciado ${esc(o.channel || "--")} · RSSI ${esc(o.rssi ?? "--")} dBm</div>
                        </div>
                        <div class="clue">
                            <div class="clue-label">Probes</div>
                            <div class="clue-value">${probes} total · ${directed} dirigidos · ${wildcardRatio}% wildcard</div>
                        </div>
                    </div>
                    <div class="chips">${featureChips(o)}</div>
                    <div class="meta">Patron: ${esc(o.pattern_id)}</div>
                    <div class="meta">Huella: ${esc(o.profile_id)}</div>
                    ${seenCountHtml}
                    <div class="meta">Fecha: ${detectedAt}</div>
                    <div class="meta">Confianza: ${esc(o.confidence_label)} (${esc(o.score_pct)}%)</div>
                    <div class="detail">MAC completa: ${esc(fullId || "--")}</div>
                    <div class="detail">IEs: ${esc(o.ies || "--")}</div>
                    <div class="detail">Senales: ${esc(o.signal_summary)}</div>
                </div>
            `;
        }

        function renderData(data) {
            const sweep = data.sweep;
            const current = data.status.scan_state === "current";
            document.getElementById('pax').textContent = current ? data.pax : "—";
            const info = [];
            const grid = document.getElementById('grid');
            if (!sweep) {
                grid.textContent = "Esperando el primer barrido del sensor.";
            } else {
                if (sweep.esp_id) info.push(sweep.esp_id);
                if (sweep.esp_location) info.push(sweep.esp_location);
                if (sweep.age_known) info.push("Captura " + new Date(sweep.captured_at).toLocaleString());
                info.push("Recibido " + new Date(sweep.received_at).toLocaleString());
                if (sweep.scan_ms != null) info.push("Barrido de " + (sweep.scan_ms / 1000).toFixed(1) + " s");
                if (sweep.dropped_packets > 0) info.push("Lectura parcial · paquetes descartados: " + sweep.dropped_packets);
                if (!current) {
                    grid.textContent = "Sin datos recientes. Último conteo: " + data.pax;
                } else if (sweep.mode === "count") {
                    grid.textContent = "Modo solo conteo";
                } else {
                    grid.innerHTML = data.objetivos.map(renderCard).join('') || "Ninguna dirección observada en este barrido.";
                    let newFound = false;
                    for (const o of data.objetivos) {
                        if (o.association_pending || knownIds.has(o.pattern_id)) continue;
                        knownIds.add(o.pattern_id);
                        if (!o.recurrent) newFound = true;
                    }
                    if (newFound) playBeep();
                }
            }
            document.getElementById('sweep-line').textContent = info.join(" · ");
            const tg = data.status.telegram_enabled ? "Telegram ON" : "Telegram OFF";
            const mongo = data.status.mongo_events_enabled ? "Mongo ON (" + data.status.mongo_event_count + ")" : "Mongo OFF";
            document.getElementById('status-line').textContent = tg + " · " + mongo + " · evento: " + data.status.last_mongo_event_status;

            document.getElementById('recent-list').innerHTML = data.recent.map(r => {
                const timeStr = new Date(r.seen_last).toLocaleString();
                const nameDisplay = r.custom_name ? esc(r.custom_name) : "ID: " + esc(r.display_id);
                return `<div class="log-item"><span style="color:var(--muted)">[${timeStr}]</span> ${nameDisplay}<br>Visto: ${esc(r.seen_count)} veces</div>`;
            }).join('') || "Sin detecciones guardadas";

            document.getElementById('mongo-events-list').innerHTML = data.mongo_recent.map(e => {
                const when = e.detected_at || e.created_at || "";
                const timeStr = when ? new Date(when).toLocaleString() : "--";
                const label = e.source || "PaxRadar-" + (e.display_id || "--");
                const detail = e.type === "pax_radar_sweep" ? "" : ` · señal ${esc(e.prox)}% · ${esc(e.confidence_label)}`;
                return `<div class="log-item">[${timeStr}] ${esc(label)}${detail}<br>${esc(e.text || "sin detalle")}</div>`;
            }).join('') || "Sin eventos guardados";
        }

        async function refresh() {
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 5000);
            try {
                const response = await fetch('/api/data', {signal: controller.signal, cache: 'no-store'});
                if (!response.ok) throw new Error();
                renderData(await response.json());
            } catch {
                document.getElementById('pax').textContent = "—";
                document.getElementById('grid').textContent = "Sin conexión con el servidor.";
                document.getElementById('status-line').textContent = "";
            } finally {
                clearTimeout(timeout);
                setTimeout(refresh, 1000);
            }
        }
        document.addEventListener('DOMContentLoaded', refresh);
    </script>
</head>
<body>
    <div class="header">
        <button class="btn" onclick="resetCounters()">Resetear Radar</button>
        <h1>PAX-RADAR v{{ app_version }}</h1>
        <div>Direcciones Wi-Fi en el último barrido</div>
        <strong id="pax" class="score">—</strong>
        <div id="sweep-line" class="status-line"></div>
        <div id="status-line" class="status-line">Estado inicializando...</div>
        <div style="font-size: 0.8em; color: var(--muted); margin-top: 5px;">(Haz click en cualquier parte de la pagina para activar el audio de alertas)</div>
    </div>
    <div class="main-wrap">
        <div id="grid" class="grid"></div>
        <div class="sidebar">
            <h3 class="section-title">Últimas Detecciones</h3>
            <div id="recent-list">Esperando datos...</div>
            <div class="side-section">
                <h3 class="section-title">Eventos OmniStatus</h3>
                <div id="mongo-events-list">Esperando eventos...</div>
            </div>
        </div>
    </div>
</body>
</html>
"""


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def now_iso():
    return utc_now().isoformat(timespec="seconds") + "Z"


def parse_iso(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


def build_empty_memory():
    return {
        "schema_version": 3,
        "next_entity_seq": 1,
        "entities": {},
        "pending_matches": {},
    }


def prune_stale_entities(memory):
    """Elimina entidades no vistas en más de ENTITY_DECAY_DAYS (0 = desactivado).
    Devuelve cuántas se purgaron. Mantiene acotada la memoria con el tiempo."""
    if ENTITY_DECAY_DAYS <= 0:
        return 0
    cutoff = utc_now() - timedelta(days=ENTITY_DECAY_DAYS)
    entities = memory.get("entities", {})
    stale = []
    for entity_id, entity in entities.items():
        seen = parse_iso(entity.get("seen_last"))
        if seen and seen < cutoff:
            stale.append(entity_id)
    for entity_id in stale:
        entities.pop(entity_id, None)
    if stale:
        print(f">> Purga de memoria: {len(stale)} entidades viejas (> {ENTITY_DECAY_DAYS}d)")
    return len(stale)


def mongo_memory_enabled():
    return mongo_memory_collection is not None


def _load_memory_from_json():
    if os.path.exists(DB_PATH):
        with open(DB_PATH, "r", encoding="utf-8") as file:
            return json.load(file)
    return build_empty_memory()


def load_raw_memory():
    # Preferimos Mongo (colección pax_memory). Si no hay Mongo, caemos al JSON local.
    if mongo_memory_enabled():
        try:
            doc = mongo_memory_collection.find_one({"_id": MEMORY_DOC_ID})
            if doc:
                doc.pop("_id", None)
                doc.pop("updated_at", None)
                return doc
            # Primera vez con Mongo: migramos el JSON existente si lo hay.
            if os.path.exists(DB_PATH):
                migrated = _load_memory_from_json()
                save_memory(migrated)
                print(f">> Memoria migrada de {DB_PATH} a Mongo ({MONGO_DB_NAME}.{MONGO_MEMORY_COLLECTION})")
                return migrated
            return build_empty_memory()
        except Exception as exc:
            print(f"MongoDB memory load error: {exc} (uso JSON local)")
            return _load_memory_from_json()
    return _load_memory_from_json()


def save_memory(data):
    if mongo_memory_enabled():
        try:
            doc = dict(data)
            doc["_id"] = MEMORY_DOC_ID
            doc["updated_at"] = utc_now()
            mongo_memory_collection.replace_one({"_id": MEMORY_DOC_ID}, doc, upsert=True)
            return
        except Exception as exc:
            print(f"MongoDB memory save error: {exc} (respaldo en JSON local)")
    directory = os.path.dirname(os.path.abspath(DB_PATH))
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as file:
        try:
            json.dump(data, file, indent=4, ensure_ascii=False)
            file.close()
            os.replace(file.name, DB_PATH)
        finally:
            if os.path.exists(file.name):
                os.unlink(file.name)


def allocate_entity_id(memory):
    entity_id = f"PT-{memory['next_entity_seq']:04d}"
    memory["next_entity_seq"] += 1
    return entity_id


def upgrade_memory(raw):
    if (
        isinstance(raw, dict)
        and raw.get("schema_version") == 3
        and isinstance(raw.get("entities"), dict)
    ):
        raw.setdefault("pending_matches", {})
        return raw

    if (
        isinstance(raw, dict)
        and raw.get("schema_version") == 2
        and isinstance(raw.get("entities"), dict)
    ):
        upgraded = build_empty_memory()
        upgraded["next_entity_seq"] = int(raw.get("next_entity_seq", 1) or 1)
        for entity_id, legacy_entity in raw["entities"].items():
            entity = dict(legacy_entity)
            features = entity.get("features", {})
            entity["feature_samples"] = [features] if features else []
            entity["features"] = consensus_features(entity["feature_samples"])
            upgraded["entities"][entity_id] = entity
        return upgraded

    upgraded = build_empty_memory()
    if not isinstance(raw, dict):
        return upgraded

    for legacy_fp, legacy_data in raw.items():
        entity_id = allocate_entity_id(upgraded)
        last_id = ""
        seen_first = now_iso()

        if isinstance(legacy_data, dict):
            last_id = str(legacy_data.get("last_id", "")).upper()
            seen_first = legacy_data.get("visto_por_primera_vez", seen_first)

        upgraded["entities"][entity_id] = {
            "entity_id": entity_id,
            "primary_profile_id": str(legacy_fp).upper()[:12],
            "profile_ids": [str(legacy_fp).upper()[:12]],
            "last_id": last_id,
            "aliases": [last_id] if last_id else [],
            "seen_first": seen_first,
            "seen_last": seen_first,
            "seen_count": 1,
            "features": {},
            "feature_samples": [],
            "last_score": 1.0,
            "last_confidence": "Legado",
            "custom_name": "",
        }

    return upgraded


def normalize_text(value):
    return str(value or "").strip().upper()


def bucket_probe_count(value):
    if value <= 1:
        return "1"
    if value <= 3:
        return "2-3"
    if value <= 6:
        return "4-6"
    if value <= 10:
        return "7-10"
    return "11+"


def bucket_wildcard_ratio(wildcards, probes):
    if probes <= 0:
        return ""

    ratio = wildcards / probes
    if ratio == 0:
        return "DIR"
    if ratio < 0.35:
        return "MIX-LOW"
    if ratio < 0.70:
        return "MIX"
    if ratio < 1:
        return "MIX-HIGH"
    return "WILD"


def split_tokens(value, chunk_size=None, separator="-"):
    raw = normalize_text(value)
    if not raw:
        return []

    if chunk_size:
        return [raw[index:index + chunk_size] for index in range(0, len(raw), chunk_size)]

    return [token for token in raw.split(separator) if token]


def token_similarity(left, right, separator="-"):
    left_tokens = split_tokens(left, separator=separator)
    right_tokens = split_tokens(right, separator=separator)
    if not left_tokens and not right_tokens:
        return None
    if not left_tokens or not right_tokens:
        return 0.0

    left_set = set(left_tokens)
    right_set = set(right_tokens)
    jaccard = len(left_set & right_set) / len(left_set | right_set)
    ordered = SequenceMatcher(None, left_tokens, right_tokens).ratio()
    return round((jaccard + ordered) / 2, 4)


def byte_similarity(left, right):
    left_tokens = split_tokens(left, chunk_size=2)
    right_tokens = split_tokens(right, chunk_size=2)
    if not left_tokens and not right_tokens:
        return None
    if not left_tokens or not right_tokens:
        return 0.0

    matches = sum(1 for l_val, r_val in zip(left_tokens, right_tokens) if l_val == r_val)
    return round(matches / max(len(left_tokens), len(right_tokens)), 4)


def categorical_similarity(left, right):
    left = normalize_text(left)
    right = normalize_text(right)
    if not left and not right:
        return None
    if not left or not right:
        return 0.0
    return 1.0 if left == right else 0.0


def consensus_features(samples):
    valid_samples = [sample for sample in samples if isinstance(sample, dict)]
    consensus = {}

    for field in FIELD_WEIGHTS:
        values = [
            normalize_text(sample.get(field))
            for sample in valid_samples
            if normalize_text(sample.get(field))
        ]
        if not values:
            consensus[field] = ""
            continue

        counts = Counter(values)
        highest_count = max(counts.values())
        consensus[field] = next(
            value for value in reversed(values) if counts[value] == highest_count
        )

    return consensus


def is_locally_administered(identifier):
    clean = normalize_text(identifier).replace(":", "").replace("-", "")
    if len(clean) < 2:
        return False
    try:
        return bool(int(clean[:2], 16) & 0x02)
    except ValueError:
        return False


def build_features(obj):
    probes = int(obj.get("probes", 0) or 0)
    wildcards = int(obj.get("wildcards", 0) or 0)

    features = {
        "ies": normalize_text(obj.get("ies")),
        "rates": normalize_text(obj.get("rates")),
        "xrates": normalize_text(obj.get("xrates")),
        "vendors": normalize_text(obj.get("vendors")),
        "extcaps": normalize_text(obj.get("extcaps")),
        "htcaps": normalize_text(obj.get("htcaps")),
        "vhtcaps": normalize_text(obj.get("vhtcaps")),
        "rsn": normalize_text(obj.get("rsn")),
        "extids": normalize_text(obj.get("extids")),
        "probe_bucket": bucket_probe_count(probes),
        "wildcard_bucket": bucket_wildcard_ratio(wildcards, probes),
    }

    profile_parts = [
        f"{key}={features[key]}"
        for key in STABLE_PROFILE_FIELDS
        if features.get(key)
    ]

    profile_source = "|".join(profile_parts)
    if profile_source:
        profile_id = hashlib.sha1(profile_source.encode("utf-8")).hexdigest()[:12].upper()
    else:
        fallback = normalize_text(obj.get("id")) or now_iso()
        profile_id = hashlib.sha1(fallback.encode("utf-8")).hexdigest()[:12].upper()

    return features, profile_id


def build_feature_stats(memory):
    """Cuenta cuantas entidades comparten cada valor de cada campo estable.
    Sirve para restar peso a los valores que casi todos los equipos tienen
    iguales (p. ej. rates 02040B16 en 2,4 GHz), que no distinguen a nadie."""
    entities = [
        entity for entity in memory.get("entities", {}).values()
        if isinstance(entity.get("features"), dict) and entity["features"]
    ]
    counts = {field: Counter() for field in STABLE_PROFILE_FIELDS}
    for entity in entities:
        for field in STABLE_PROFILE_FIELDS:
            value = normalize_text(entity["features"].get(field))
            if value:
                counts[field][value] += 1
    return {"total": len(entities), "counts": counts}


def rarity_factor(stats, field, value):
    """1.0 para un valor unico; baja hacia RARITY_MIN_FACTOR cuanto mas
    entidades lo comparten. Sin poblacion suficiente no corrige nada."""
    if not stats or field not in STABLE_PROFILE_FIELDS:
        return 1.0
    total = stats.get("total", 0)
    value = normalize_text(value)
    if total < RARITY_MIN_ENTITIES or not value:
        return 1.0
    share = stats["counts"][field].get(value, 0) / total
    return max(RARITY_MIN_FACTOR, 1.0 - share)


def compare_feature_details(current, stored, stats=None):
    weighted_score = 0.0
    possible_score = 0.0
    base_possible = 0.0
    strong_fields = []

    comparers = {
        "ies": lambda a, b: token_similarity(a, b, separator="-"),
        "rates": byte_similarity,
        "xrates": byte_similarity,
        "vendors": lambda a, b: token_similarity(a, b, separator=";"),
        "extcaps": byte_similarity,
        "htcaps": byte_similarity,
        "vhtcaps": byte_similarity,
        "rsn": byte_similarity,
        "extids": lambda a, b: token_similarity(a, b, separator="-"),
        "probe_bucket": categorical_similarity,
        "wildcard_bucket": categorical_similarity,
    }

    for field, base_weight in FIELD_WEIGHTS.items():
        similarity = comparers[field](current.get(field, ""), stored.get(field, ""))
        if similarity is None:
            continue
        rarity = rarity_factor(stats, field, stored.get(field, ""))
        weight = base_weight * rarity
        base_possible += base_weight
        possible_score += weight
        weighted_score += weight * similarity
        # Un campo comun a casi todos no cuenta como evidencia fuerte.
        if (
            field in STABLE_PROFILE_FIELDS
            and similarity >= 0.80
            and rarity >= RARITY_STRONG_MIN
        ):
            strong_fields.append(field)

    if possible_score == 0:
        return 0.0, strong_fields

    # La cobertura mide cuantos campos trajo el reporte, no su rareza.
    coverage = base_possible / sum(FIELD_WEIGHTS.values())
    base_score = weighted_score / possible_score
    score = round(base_score * (0.65 + 0.35 * coverage), 4)
    return score, strong_fields


def compare_features(current, stored):
    score, _ = compare_feature_details(current, stored)
    return score


def confidence_label(score):
    if score >= 0.82:
        return "Alta"
    if score >= 0.68:
        return "Media"
    return "Baja"


def recurrent_label(score):
    if score >= 0.82:
        return "ALTA RECURRENCIA"
    if score >= 0.68:
        return "CORRELACION MEDIA"
    return "SIMILITUD BAJA"


def short_id(value):
    value = normalize_text(value)
    if not value:
        return "--"
    return value[-6:]


def build_signal_summary(features):
    parts = []

    if features.get("ies"):
        parts.append(f"IE {features['ies'][:26]}")

    phy = []
    if features.get("htcaps"):
        phy.append("HT")
    if features.get("vhtcaps"):
        phy.append("VHT")
    if features.get("rsn"):
        phy.append("RSN")
    if features.get("extids"):
        phy.append(f"EXT {features['extids']}")
    if phy:
        parts.append("/".join(phy))

    if features.get("vendors"):
        parts.append(f"OUI {features['vendors'][:24]}")

    behavior = []
    if features.get("probe_bucket"):
        behavior.append(f"probes {features['probe_bucket']}")
    if features.get("wildcard_bucket"):
        behavior.append(features["wildcard_bucket"])
    if behavior:
        parts.append(" | ".join(behavior))

    return " · ".join(parts) if parts else "ritmo 1"


def _ies_token_set(features):
    return set(split_tokens(normalize_text(features.get("ies", "")), separator="-"))


def _prefilter_candidate(features, entity_features):
    """Descartador barato previo al cálculo completo de similitud.
    Solo descarta cuando AMBOS lados tienen firma IE no vacía y NO comparten
    ningún Information Element: en ese caso son stacks distintos y nunca
    alcanzarían el umbral. Conservador: nunca descarta un match posible."""
    a = _ies_token_set(features)
    b = _ies_token_set(entity_features)
    if not a or not b:
        return True  # sin datos suficientes: comparar igual
    return bool(a & b)


def match_entity(memory, features, profile_id, current_id="", excluded=None, stats=None):
    """excluded: entity_ids que no pueden ser este dispositivo porque otra MAC
    del mismo barrido ya les pertenece (dos MAC vistas a la vez no son el
    mismo aparato)."""
    excluded = excluded or set()
    best_entity = None
    best_score = 0.0
    second_best_score = 0.0
    best_strong_fields = []

    for entity in memory.get("entities", {}).values():
        if current_id and current_id in entity.get("aliases", []):
            return entity, 1.0, True

    for entity in memory.get("entities", {}).values():
        if entity.get("entity_id") in excluded:
            continue

        entity_features = entity.get("features", {})
        if not _prefilter_candidate(features, entity_features):
            continue

        score, strong_fields = compare_feature_details(
            features,
            entity_features,
            stats,
        )
        if score > best_score:
            second_best_score = best_score
            best_entity = entity
            best_score = score
            best_strong_fields = strong_fields
        elif score > second_best_score:
            second_best_score = score

    if (
        best_score >= SIMILARITY_MATCH_THRESHOLD
        and len(best_strong_fields) >= MIN_STRONG_FEATURE_MATCHES
        and best_score - second_best_score >= MIN_MATCH_MARGIN
    ):
        return best_entity, best_score, False
    return None, best_score, False


def prune_pending_matches(memory, seen_at):
    current = parse_iso(seen_at)
    if not current:
        return

    pending_matches = memory.setdefault("pending_matches", {})
    stale_ids = []
    for current_id, pending in pending_matches.items():
        previous = parse_iso(pending.get("seen_last"))
        if not previous or current - previous > PENDING_MATCH_TTL:
            stale_ids.append(current_id)

    for current_id in stale_ids:
        pending_matches.pop(current_id, None)


def confirm_alias_candidate(memory, current_id, entity_id, score, seen_at):
    pending_matches = memory.setdefault("pending_matches", {})
    previous = pending_matches.get(current_id, {})
    previous_seen = parse_iso(previous.get("seen_last"))
    current_seen = parse_iso(seen_at)
    if previous_seen and current_seen and current_seen < previous_seen:
        return False
    still_fresh = (
        previous_seen
        and current_seen
        and current_seen - previous_seen <= timedelta(minutes=2)
    )

    if previous.get("entity_id") == entity_id and still_fresh:
        hits = int(previous.get("hits", 0) or 0) + 1
    else:
        hits = 1

    pending_matches[current_id] = {
        "entity_id": entity_id,
        "hits": hits,
        "score": score,
        "seen_last": seen_at,
    }

    if hits >= ALIAS_CONFIRMATION_HITS:
        pending_matches.pop(current_id, None)
        return True
    return False


def create_entity(memory, current_id, profile_id, features, seen_at=None):
    entity_id = allocate_entity_id(memory)
    seen_at = seen_at or now_iso()
    entity = {
        "entity_id": entity_id,
        "primary_profile_id": profile_id,
        "profile_ids": [profile_id],
        "last_id": current_id,
        "aliases": [current_id] if current_id else [],
        "seen_first": seen_at,
        "seen_last": seen_at,
        "seen_count": 0,
        "features": features,
        "feature_samples": [],
        "last_score": 0.0,
        "last_confidence": "Baja",
        "custom_name": "",
    }
    memory["entities"][entity_id] = entity
    return entity


def update_entity(entity, current_id, profile_id, features, score, matched_existing, seen_at):
    entity["seen_count"] = int(entity.get("seen_count", 0) or 0) + 1
    entity["seen_first"] = min(entity.get("seen_first") or seen_at, seen_at)
    if seen_at < (entity.get("seen_last") or ""):
        return
    if profile_id and profile_id not in entity.get("profile_ids", []):
        entity.setdefault("profile_ids", []).append(profile_id)
    if current_id and current_id not in entity.get("aliases", []):
        entity.setdefault("aliases", []).append(current_id)

    entity["last_id"] = current_id or entity.get("last_id", "")
    entity["seen_last"] = seen_at
    if features:
        samples = entity.setdefault("feature_samples", [])
        samples.append(features)
        del samples[:-MAX_FEATURE_SAMPLES]
        entity["features"] = consensus_features(samples)
    entity["last_score"] = score
    entity["last_confidence"] = confidence_label(score if matched_existing else 0.0)
    entity.setdefault("custom_name", "")


raw_memory = load_raw_memory()
agente_memory = upgrade_memory(raw_memory)
prune_stale_entities(agente_memory)
save_memory(agente_memory)
server_status = {
    "started_at": now_iso(),
    "last_report_at": "",
    "last_alert_at": "",
    "last_alert_status": "idle",
    "last_mongo_event_at": "",
    "last_mongo_event_status": "idle",
}
radar_data = {"pax": 0, "objetivos": [], "sweep": None}


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE, app_version=APP_VERSION, home_prox_threshold=HOME_PROX_THRESHOLD)


def sweep_state(sweep):
    if not sweep:
        return "waiting"
    age = (utc_now() - parse_iso(sweep["captured_at"])).total_seconds()
    return "current" if age < REPORT_STALE_SECONDS else "stale"


def current_status(snapshot=None):
    if snapshot is None:
        snapshot = radar_data
    return {
        "version": APP_VERSION,
        "scan_state": sweep_state(snapshot.get("sweep")),
        "home_prox_threshold": HOME_PROX_THRESHOLD,
        "stale_after_seconds": REPORT_STALE_SECONDS,
        "started_at": server_status.get("started_at", ""),
        "last_report_at": server_status.get("last_report_at", ""),
        "last_alert_at": server_status.get("last_alert_at", ""),
        "last_alert_status": server_status.get("last_alert_status", "idle"),
        "telegram_enabled": telegram_enabled(),
        "telegram_min_prox": TELEGRAM_MIN_PROX,
        "omnistatus_enabled": ENABLE_OMNISTATUS == "1" and bool(OMNISTATUS_API),
        "mongo_events_enabled": mongo_events_enabled(),
        "mongo_memory_enabled": mongo_memory_enabled(),
        "local_analysis_enabled": ENABLE_LOCAL_ANALYSIS == "1",
        "realtime_alerts_enabled": ENABLE_REALTIME_ALERTS == "1",
        "ai_enabled": bool(OPENAI_API_KEY),
        "ai_model": OPENAI_MODEL,
        "ai_interval_hours": AI_CRON_INTERVAL_HOURS,
        "ai_window_hours": AI_CRON_WINDOW_HOURS,
        "mongo_db": MONGO_DB_NAME if MONGO_URI else "",
        "mongo_events_collection": MONGO_EVENTS_COLLECTION if MONGO_URI else "",
        "mongo_memory_collection": MONGO_MEMORY_COLLECTION if MONGO_URI else "",
        "mongo_event_count": mongo_event_count(),
        "last_mongo_event_at": server_status.get("last_mongo_event_at", ""),
        "last_mongo_event_status": server_status.get("last_mongo_event_status", "idle"),
    }


@app.route("/api/data")
def api_data():
    recent = []
    snapshot = radar_data
    entities = list(agente_memory["entities"].values())
    entities.sort(key=lambda x: x.get("seen_last", ""), reverse=True)
    for e in entities[:15]:
        recent.append({
            "display_id": e.get("last_id", "")[-6:] if e.get("last_id") else "--",
            "custom_name": e.get("custom_name", ""),
            "seen_last": e.get("seen_last", ""),
            "seen_count": e.get("seen_count", 0),
            "pattern_id": e.get("entity_id", "")
        })
    return jsonify({**snapshot, "recent": recent, "mongo_recent": recent_omnistatus_events(),
                    "status": current_status(snapshot)})


@app.route("/api/status")
def api_status():
    return jsonify(current_status())


@app.route("/api/reset", methods=["POST"])
def api_reset():
    global agente_memory, radar_data
    with _report_lock:
        empty = build_empty_memory()
        save_memory(empty)
        agente_memory = empty
        radar_data = {"pax": 0, "objetivos": [], "sweep": None}
        server_status.update(last_report_at="", last_alert_at="", last_alert_status="idle")
    return jsonify({"status": "ok"}), 200


@app.route("/api/name", methods=["POST"])
def api_name():
    global agente_memory, radar_data
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("pattern_id"), str) or not isinstance(data.get("name"), str):
        return jsonify({"status": "bad_request"}), 400
    pattern_id, name = data["pattern_id"], data["name"].strip()
    with _report_lock:
        entities = dict(agente_memory["entities"])
        if pattern_id not in entities:
            return jsonify({"status": "not_found"}), 404
        entities[pattern_id] = {**entities[pattern_id], "custom_name": name}
        memory = {**agente_memory, "entities": entities}
        save_memory(memory)
        agente_memory = memory
        rows = [
            {**obj, "custom_name": name} if obj["pattern_id"] == pattern_id and not obj["association_pending"] else obj
            for obj in radar_data["objetivos"]
        ]
        radar_data = {**radar_data, "objetivos": rows}
    return jsonify({"status": "ok"})


def process_objectives(memory, objetivos, detected_at):
    processed = []
    # Coocurrencia: cada entidad que ya es duena de una MAC de este barrido
    # queda reservada para esa MAC, y cada entidad asignada en el barrido
    # deja de estar disponible para las demas MAC.
    report_ids = {obj["id"] for obj in objetivos}
    reserved_by = {}
    for entity in memory.get("entities", {}).values():
        for alias in entity.get("aliases", []):
            if alias in report_ids:
                reserved_by[entity["entity_id"]] = alias
    claimed = set()
    feature_stats = build_feature_stats(memory)

    for obj in objetivos:
        current_id = obj["id"]
        features, profile_id = build_features(obj)
        excluded = claimed | {
            entity_id for entity_id, owner in reserved_by.items()
            if owner != current_id
        }
        entity, score, known_alias = match_entity(
            memory,
            features,
            profile_id,
            current_id,
            excluded=excluded,
            stats=feature_stats,
        )
        matched_existing = known_alias
        association_pending = False

        if entity and not known_alias:
            if is_locally_administered(current_id):
                matched_existing = confirm_alias_candidate(
                    memory,
                    current_id,
                    entity["entity_id"],
                    score,
                    detected_at,
                )
                association_pending = not matched_existing
            else:
                entity = None

        if not entity:
            memory["pending_matches"].pop(current_id, None)
            entity = create_entity(memory, current_id, profile_id, features, detected_at)
            score = 0.0
        elif not association_pending:
            # Las entidades intactas se comparten con la instantánea ya guardada.
            entity = deepcopy(entity)
            memory["entities"][entity["entity_id"]] = entity

        if not association_pending:
            claimed.add(entity["entity_id"])

        previous_aliases = set(entity.get("aliases", []))
        prev_seen_last = entity.get("seen_last", "")
        if not association_pending:
            update_entity(
                entity,
                current_id,
                profile_id,
                features,
                score,
                matched_existing,
                detected_at,
            )

        recurrent = (
            not association_pending
            and (matched_existing or entity.get("seen_count", 0) > 1)
        )
        rotated = (
            not association_pending
            and matched_existing
            and current_id
            and current_id not in previous_aliases
            and bool(previous_aliases)
        )

        obj["display_id"] = short_id(current_id)
        obj["home_estimate"] = obj["prox"] >= HOME_PROX_THRESHOLD if "prox" in obj else None
        obj["pattern_id"] = entity["entity_id"]
        obj["profile_id"] = profile_id
        obj["recurrent"] = recurrent
        obj["rotated"] = rotated
        obj["association_pending"] = association_pending
        obj["recurrent_label"] = recurrent_label(score if matched_existing else 0.0)
        obj["confidence_label"] = (
            "Pendiente" if association_pending else confidence_label(score)
        )
        obj["score_pct"] = int(round(score * 100))
        obj["signal_summary"] = build_signal_summary(features)
        obj["custom_name"] = "" if association_pending else entity.get("custom_name", "")
        obj["seen_count"] = entity.get("seen_count", 1)
        obj["detected_at"] = detected_at
        processed.append((obj, score, prev_seen_last))
    return processed


def report_integer(value, field, minimum=0, maximum=0xFFFFFFFF):
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,10}", value):
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{field} fuera de rango")
    return value


def read_sweep(data, age_header):
    if not isinstance(data, dict):
        raise ValueError("se esperaba un objeto JSON")
    mode = data.get("mode", "detail" if "objetivos" in data else "count")
    rows = data.get("objetivos", [])
    if mode not in ("detail", "count") or not isinstance(rows, list):
        raise ValueError("modo u objetivos inválidos")
    if len(rows) > MAX_OBJETIVOS_POR_REPORTE:
        raise ValueError("demasiados objetivos")

    by_id = {}
    if mode == "count":
        if rows:
            raise ValueError("el modo conteo solo acepta el total")
        pax = report_integer(data.get("pax"), "pax")
    else:
        if "objetivos" not in data:
            raise ValueError("falta la lista de objetivos del barrido")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                raise ValueError("objetivo sin dirección")
            mac = normalize_text(row["id"]).replace(":", "").replace("-", "")
            if not re.fullmatch(r"[0-9A-F]{12}", mac):
                raise ValueError("dirección Wi-Fi inválida")
            row["id"] = mac
            for field, low, high in (
                ("prox", 0, 100), ("rssi", -128, 127), ("probes", 0, 0xFFFFFFFF),
                ("wildcards", 0, 0xFFFFFFFF), ("channel", 0, 255),
            ):
                if field in row:
                    row[field] = report_integer(row[field], field, low, high)
            # Si el emisor repite una dirección, conservar la lectura de mayor señal.
            if mac not in by_id or row.get("rssi", -129) > by_id[mac].get("rssi", -129):
                by_id[mac] = row
        pax = len(by_id)

    received = utc_now()
    age_ms = report_integer(age_header, "X-Pax-Age-Ms") if age_header is not None else 0
    captured = received - timedelta(milliseconds=age_ms)
    sweep = {
        "mode": mode, "pax": pax, "age_known": age_header is not None,
        "captured_at": captured.isoformat(timespec="milliseconds") + "Z",
        "received_at": received.isoformat(timespec="milliseconds") + "Z",
    }
    for field in ("esp_id", "esp_location", "report_id"):
        value = data.get(field, "")
        if not isinstance(value, str) or len(value) > 128:
            raise ValueError(f"{field} inválido")
        sweep[field] = value
    for field in ("scan_ms", "dropped_packets"):
        sweep[field] = report_integer(data[field], field) if field in data else None
    return sweep, list(by_id.values())


def publish_sweep_events(sweep, processed, detected_at, live):
    location = sweep["esp_location"]
    crowd = analizar_aglomeracion(sweep["pax"], location, live)
    sweep["alerts"] = ["aglomeracion"] if crowd else []
    events = []
    for obj, score, prev_seen_last in processed:
        obj["alerts"] = analizar_objetivo(obj, prev_seen_last, location, live)
        events.append(build_omnistatus_event(obj, score, detected_at, sweep["esp_id"], location))
    if sweep["mode"] == "count" or crowd:
        events.append({
            "type": "pax_radar_sweep", "service": "PaxRadar", "source": "PaxRadar",
            "text": f"{sweep['pax']} direcciones Wi-Fi en un barrido",
            "created_at": utc_now(), "detected_at": detected_at,
            "esp_id": sweep["esp_id"], "esp_location": location, "pax": sweep["pax"],
            "scan_ms": sweep["scan_ms"], "dropped_packets": sweep["dropped_packets"],
            "payload": {"alerts": sweep["alerts"]},
        })
    for event in events:
        saved, status = save_omnistatus_event(event)
        server_status["last_mongo_event_status"] = status
        if saved:
            server_status["last_mongo_event_at"] = sweep["received_at"]
        if event["type"] == "pax_radar_detection":
            inject_omnistatus(event["source"], event["text"], event["score"])


@app.route("/api/report", methods=["POST"])
def api_report():
    global radar_data, agente_memory
    if PAX_API_TOKEN:
        provided = request.headers.get("X-Pax-Token", "")
        if not hmac.compare_digest(provided.encode(), PAX_API_TOKEN.encode()):
            return jsonify({"status": "unauthorized"}), 401

    try:
        sweep, objectives = read_sweep(request.get_json(force=True, silent=True), request.headers.get("X-Pax-Age-Ms"))
    except ValueError as exc:
        return jsonify({"status": "bad_request", "error": str(exc)}), 400

    with _report_lock:
        key = [sweep["esp_id"], sweep["report_id"]]
        receipts = agente_memory.get("recent_reports", [])
        if sweep["report_id"] and key in receipts:
            return jsonify({"status": "ok", "duplicate": True})

        captured = parse_iso(sweep["captured_at"])
        detected_at = captured.isoformat(timespec="seconds") + "Z"
        latest = radar_data.get("sweep")
        is_latest = latest is None or captured >= parse_iso(latest["captured_at"])
        memory = dict(agente_memory)
        processed = []
        if objectives:
            memory["entities"] = dict(agente_memory["entities"])
            memory["pending_matches"] = dict(agente_memory.get("pending_matches", {}))
            prune_pending_matches(memory, detected_at)
            processed = process_objectives(memory, objectives, detected_at)
        if sweep["report_id"]:
            memory["recent_reports"] = (receipts + [key])[-RECENT_REPORT_LIMIT:]
        if processed or sweep["report_id"]:
            try:
                save_memory(memory)
            except OSError:
                app.logger.exception("No se pudo guardar el barrido")
                return jsonify({"status": "unavailable"}), 503
            agente_memory = memory

        live = is_latest and sweep_state(sweep) == "current"
        publish_sweep_events(sweep, processed, detected_at, live)
        if is_latest:
            radar_data = {"pax": sweep["pax"], "objetivos": objectives, "sweep": sweep}
        server_status["last_report_at"] = sweep["received_at"]
        return jsonify({"status": "ok"})


if __name__ == "__main__":
    # Canal principal de avisos: cron IA (OpenAI) -> Telegram.
    # Las reglas locales solo etiquetan dispositivos y alimentan a la IA.
    if OPENAI_API_KEY:
        threading.Thread(target=run_ai_cron, daemon=True).start()
        print(f">> Cron IA activo: {OPENAI_MODEL} cada {AI_CRON_INTERVAL_HOURS}h, ventana {AI_CRON_WINDOW_HOURS}h -> Telegram")
    else:
        print(">> Sin OPENAI_API_KEY: no hay avisos IA. (Activa ENABLE_REALTIME_ALERTS=1 para alertas directas por reglas)")

    print(f">> Memoria PAX: {'Mongo ' + MONGO_DB_NAME + '.' + MONGO_MEMORY_COLLECTION if mongo_memory_enabled() else 'JSON ' + DB_PATH}")
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
