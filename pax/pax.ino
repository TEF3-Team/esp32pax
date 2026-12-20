#include "esp_wifi.h"
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"
#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#include <vector>
#include <esp_random.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include "secrets.h"   // credenciales locales (no versionado). Ver secrets.h.example

// ===== CONFIGURACION =====
const char* FIRMWARE_VERSION = "2.2.0";
#ifndef PAX_COUNT_ONLY
#define PAX_COUNT_ONLY 0
#endif
const char* ESP_ID           = "esp32-01";       // ID unico de este nodo
const char* ESP_LOCATION     = "Los_Naranjos";       // Ubicacion fisica

// Credenciales y endpoint: se definen en secrets.h
const char* WIFI_SSID      = SECRET_WIFI_SSID;
const char* WIFI_PASSWORD  = SECRET_WIFI_PASSWORD;
const char* SERVER_HOST    = SECRET_SERVER_HOST;
const uint16_t SERVER_PORT = SECRET_SERVER_PORT;
const char* SERVER_PATH    = "/api/report";
const char* PAX_API_TOKEN  = SECRET_PAX_API_TOKEN;  // header X-Pax-Token

// Reintentos de envio: si el POST falla, se reencolan ciclos para no perder datos
constexpr uint8_t MAX_PENDING_CYCLES = 6;   // ciclos en buffer RAM
constexpr uint8_t MAX_SEND_ATTEMPTS  = 3;   // intentos por envio
constexpr uint16_t RETRY_BASE_MS     = 800; // backoff base (se duplica por intento)

constexpr unsigned long TIEMPO_BARRIDO = 10000;
constexpr unsigned long WIFI_CONNECT_TIMEOUT_MS = 15000;
constexpr uint16_t HTTP_TIMEOUT_MS = 5000;
constexpr int MIN_PROBE_PACKET_LEN = 26;
constexpr unsigned long CHANNEL_DWELL_MS = 350;
constexpr uint8_t SNIFFER_CHANNELS[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
constexpr size_t SNIFFER_CHANNEL_COUNT = sizeof(SNIFFER_CHANNELS) / sizeof(SNIFFER_CHANNELS[0]);

// Estructuras de datos
struct PacketTraits {
  String ieSignature, rates, extRates, vendorOUIs, extCaps, htCaps, vhtCaps, rsn, extIds;
  uint8_t channel = 0;
  bool wildcard = false;
};

struct CapturedDevice {
  int bestRssi = -127;
  uint16_t probeCount = 0;
  uint16_t wildcardCount = 0;
  uint16_t observedChannelMask = 0;
  String ieSignature, rates, extRates, vendorOUIs, extCaps, htCaps, vhtCaps, rsn, extIds;
  uint8_t channel = 0;
};

struct Objetivo {
  String id, ieSignature, rates, extRates, vendorOUIs, extCaps, htCaps, vhtCaps, rsn, extIds, observedChannels;
  int prox, rssi;
  uint16_t probeCount, wildcardCount;
  uint8_t channel;
};

#if PAX_COUNT_ONLY
using Captura = std::set<uint64_t>;
#else
using Captura = std::map<String, CapturedDevice>;
#endif
struct Reporte {
  String body;
  unsigned long fin_captura;
};
enum class ResultadoEnvio { aceptado, reintentar, rechazado };

Captura dispositivos;
// El callback del sniffer corre en la tarea de WiFi y loop() en otra: sin este
// mutex ambos tocaban el mapa a la vez (posible corrupcion de heap / cuelgues).
StaticSemaphore_t mutex_storage;
SemaphoreHandle_t dispositivos_mutex = nullptr;
constexpr size_t MAX_DISPOSITIVOS = 128;   // tope de memoria por ciclo
std::atomic<uint32_t> paquetes_descartados{0};
bool escaneando = false;
unsigned long inicio_ciclo = 0;
unsigned long ultimo_salto_canal = 0;
size_t indice_canal = 0;

// --- Funciones de Utilidad ---
String hex_byte(uint8_t value) {
  char out[3];
  sprintf(out, "%02X", value);
  return String(out);
}

String bytes_a_hex(const uint8_t* data, size_t len, size_t maxLen = 0) {
  size_t usable = (maxLen > 0 && maxLen < len) ? maxLen : len;
  String out;
  out.reserve(usable * 2);
  for (size_t i = 0; i < usable; i++) out += hex_byte(data[i]);
  return out;
}

String canales_a_texto(uint16_t mask) {
  String out;
  for (uint8_t channel = 1; channel <= 13; channel++) {
    if ((mask & (1U << (channel - 1))) == 0) continue;
    if (!out.isEmpty()) out += ",";
    out += String(channel);
  }
  return out;
}

// Busca el token completo (entre separadores), no como substring: con indexOf
// a secas, "23" se encontraba dentro de "FF23" y el IE 0x23 se perdia.
bool contiene_token(const String& destino, const String& token, char separador) {
  int desde = 0;
  while (true) {
    int pos = destino.indexOf(token, desde);
    if (pos == -1) return false;
    int fin = pos + token.length();
    bool inicio_ok = (pos == 0) || destino.charAt(pos - 1) == separador;
    bool fin_ok = (fin == (int)destino.length()) || destino.charAt(fin) == separador;
    if (inicio_ok && fin_ok) return true;
    desde = pos + 1;
  }
}

void agregar_token_unico(String& destino, const String& token, char separador) {
  if (token.isEmpty() || contiene_token(destino, token, separador)) return;
  if (!destino.isEmpty()) destino += separador;
  destino += token;
}

int riqueza_traits(const PacketTraits& t) {
  return t.ieSignature.length() + t.rates.length() + t.vendorOUIs.length() + t.rsn.length();
}

int riqueza_capturada(const CapturedDevice& d) {
  return d.ieSignature.length() + d.rates.length() + d.vendorOUIs.length() + d.rsn.length();
}

// --- Procesamiento de Probes ---
PacketTraits extraer_traits_probe(const uint8_t* payload, int packetLen) {
  PacketTraits traits;
  int pos = 24;
  while (pos + 2 <= packetLen) {
    uint8_t id = payload[pos];
    uint8_t len = payload[pos + 1];
    pos += 2;
    if (pos + len > packetLen) break;
    const uint8_t* data = payload + pos;

    if (id == 0) traits.wildcard = (len == 0);
    else if (id == 3 && len >= 1) traits.channel = data[0];
    else if (id == 255 && len >= 1) {
      String extId = hex_byte(data[0]);
      agregar_token_unico(traits.extIds, extId, '-');
      agregar_token_unico(traits.ieSignature, "FF" + extId, '-');
    } else {
      agregar_token_unico(traits.ieSignature, hex_byte(id), '-');
    }

    switch (id) {
      case 1: traits.rates = bytes_a_hex(data, len); break;
      case 45: traits.htCaps = bytes_a_hex(data, len, 8); break;
      case 48: traits.rsn = bytes_a_hex(data, len, 12); break;
      case 50: traits.extRates = bytes_a_hex(data, len); break;
      case 127: traits.extCaps = bytes_a_hex(data, len, 10); break;
      case 191: traits.vhtCaps = bytes_a_hex(data, len, 6); break;
      case 221: if (len >= 3) agregar_token_unico(traits.vendorOUIs, bytes_a_hex(data, 3), ';'); break;
    }
    pos += len;
  }
  return traits;
}

// --- Sniffer Core ---
void sniffer(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  if (pkt->rx_ctrl.sig_len < MIN_PROBE_PACKET_LEN || pkt->payload[0] != 0x40) return;

#if PAX_COUNT_ONLY
  uint64_t id = 0;
  memcpy(&id, pkt->payload + 10, 6);
#else
  String id = bytes_a_hex(pkt->payload + 10, 6);
  PacketTraits traits = extraer_traits_probe(pkt->payload, pkt->rx_ctrl.sig_len);
#endif

  // Nunca bloquear la tarea de WiFi: si loop() tiene el mapa, se descarta.
  if (dispositivos_mutex == nullptr || xSemaphoreTake(dispositivos_mutex, 0) != pdTRUE) {
    paquetes_descartados++;
    return;
  }
  if (dispositivos.size() >= MAX_DISPOSITIVOS && !dispositivos.count(id)) {
    paquetes_descartados++;
    xSemaphoreGive(dispositivos_mutex);
    return;
  }
#if PAX_COUNT_ONLY
  dispositivos.insert(id);
#else
  CapturedDevice& d = dispositivos[id];

  d.probeCount++;
  if (traits.wildcard) d.wildcardCount++;
  uint8_t observedChannel = pkt->rx_ctrl.channel;
  if (observedChannel >= 1 && observedChannel <= 13) {
    d.observedChannelMask |= (1U << (observedChannel - 1));
  }

  int nR = riqueza_traits(traits);
  int aR = riqueza_capturada(d);

  if (d.probeCount == 1 || nR > aR || (nR == aR && pkt->rx_ctrl.rssi > d.bestRssi)) {
    d.ieSignature = traits.ieSignature; d.rates = traits.rates; d.extRates = traits.extRates;
    d.vendorOUIs = traits.vendorOUIs; d.extCaps = traits.extCaps; d.htCaps = traits.htCaps;
    d.vhtCaps = traits.vhtCaps; d.rsn = traits.rsn; d.extIds = traits.extIds;
    d.channel = traits.channel;
  }
  if (pkt->rx_ctrl.rssi > d.bestRssi) d.bestRssi = pkt->rx_ctrl.rssi;
#endif
  xSemaphoreGive(dispositivos_mutex);
}

void iniciar_sniffer() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(false);
  indice_canal = 0;

  esp_err_t cb_err = esp_wifi_set_promiscuous_rx_cb(&sniffer);
  esp_err_t prom_err = esp_wifi_set_promiscuous(true);
  esp_err_t ch_err = esp_wifi_set_channel(SNIFFER_CHANNELS[indice_canal], WIFI_SECOND_CHAN_NONE);

  escaneando = (cb_err == ESP_OK && prom_err == ESP_OK);
  if (!escaneando) {
    Serial.printf(">> No se pudo iniciar la captura Wi-Fi (cb=%d prom=%d ch=%d)\n",
                  cb_err, prom_err, ch_err);
    return;
  }
  if (ch_err != ESP_OK) {
    Serial.printf(">> Aviso: no se pudo fijar canal inicial %u (err=%d)\n",
                  SNIFFER_CHANNELS[indice_canal], ch_err);
  }
  inicio_ciclo = ultimo_salto_canal = millis();
  Serial.printf(">> Sniffer ON, canal %u\n", SNIFFER_CHANNELS[indice_canal]);
}

void actualizar_canal_sniffer() {
  if (millis() - ultimo_salto_canal < CHANNEL_DWELL_MS) return;

  indice_canal = (indice_canal + 1) % SNIFFER_CHANNEL_COUNT;
  esp_err_t result = esp_wifi_set_channel(SNIFFER_CHANNELS[indice_canal], WIFI_SECOND_CHAN_NONE);
  if (result == ESP_OK) {
    ultimo_salto_canal = millis();
  } else {
    Serial.printf(">> Error cambiando a canal %u: %d\n", SNIFFER_CHANNELS[indice_canal], result);
    ultimo_salto_canal = millis();
  }
}

// --- Logging Fingerprint ---
void imprimir_fingerprint(const Objetivo& o) {
  Serial.println(F("  ------------------------------------------"));
  Serial.printf("  MAC/ID   : %s  %s\n",
                o.id.c_str(),
                ((strtoul(o.id.substring(0, 2).c_str(), NULL, 16) & 0x02) ? "[random/LAA]" : "[global]"));
  Serial.printf("  RSSI/prox: %d dBm / %d%%   canal(DS)=%u  canales_vistos=%s\n",
                o.rssi, o.prox, o.channel, o.observedChannels.c_str());
  Serial.printf("  probes   : %u   wildcards(broadcast): %u\n", o.probeCount, o.wildcardCount);
  Serial.printf("  ies      : %s\n", o.ieSignature.c_str());
  Serial.printf("  rates    : %s   xrates: %s\n", o.rates.c_str(), o.extRates.c_str());
  Serial.printf("  vendors  : %s\n", o.vendorOUIs.c_str());
  Serial.printf("  htcaps   : %s   vhtcaps: %s\n", o.htCaps.c_str(), o.vhtCaps.c_str());
  Serial.printf("  extcaps  : %s   rsn: %s   extids: %s\n",
                o.extCaps.c_str(), o.rsn.c_str(), o.extIds.c_str());
}

// --- Comunicación ---
// Cola de payloads que no se pudieron enviar (se reintentan en el siguiente ciclo).
std::vector<Reporte> pendientes;

// Escapa los caracteres especiales de JSON para no romper el payload.
String json_escape(const String& value) {
  String out;
  out.reserve(value.length() + 4);
  for (size_t i = 0; i < value.length(); i++) {
    char c = value.charAt(i);
    switch (c) {
      case '"':  out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n";  break;
      case '\r': out += "\\r";  break;
      case '\t': out += "\\t";  break;
      default:
        if ((uint8_t)c < 0x20) {
          char buf[7];
          sprintf(buf, "\\u%04x", (uint8_t)c);
          out += buf;
        } else {
          out += c;
        }
    }
  }
  return out;
}

String json_pair(const char* key, const String& value) {
  return String("\"") + key + "\":\"" + json_escape(value) + "\"";
}

String json_pair(const char* key, int value) {
  return String("\"") + key + "\":" + String(value);
}

// Construye el payload JSON completo de un ciclo.
String construir_payload(const std::vector<Objetivo>& ranking, int total,
                         unsigned long duracion_ms, uint32_t descartados) {
  char report_id[17];
  snprintf(report_id, sizeof(report_id), "%08lx%08lx",
           (unsigned long)esp_random(), (unsigned long)esp_random());
  String json = "{\"firmware_version\":\"" + json_escape(String(FIRMWARE_VERSION)) +
                "\",\"esp_id\":\"" + json_escape(String(ESP_ID)) +
                "\",\"esp_location\":\"" + json_escape(String(ESP_LOCATION)) +
                "\",\"report_id\":\"" + report_id +
                "\",\"scan_ms\":" + String(duracion_ms) +
                ",\"dropped_packets\":" + String(descartados) +
                ",\"pax\":" + String(total);
  if (PAX_COUNT_ONLY) return json + ",\"mode\":\"count\"}";
  json += ",\"mode\":\"detail\",\"objetivos\":[";
  for (size_t i = 0; i < ranking.size(); i++) {
    json += "{";
    json += json_pair("id", ranking[i].id);
    json += "," + json_pair("prox", ranking[i].prox);
    json += "," + json_pair("rssi", ranking[i].rssi);
    json += "," + json_pair("ies", ranking[i].ieSignature);
    json += "," + json_pair("rates", ranking[i].rates);
    json += "," + json_pair("xrates", ranking[i].extRates);
    json += "," + json_pair("vendors", ranking[i].vendorOUIs);
    json += "," + json_pair("extcaps", ranking[i].extCaps);
    json += "," + json_pair("htcaps", ranking[i].htCaps);
    json += "," + json_pair("vhtcaps", ranking[i].vhtCaps);
    json += "," + json_pair("rsn", ranking[i].rsn);
    json += "," + json_pair("extids", ranking[i].extIds);
    json += "," + json_pair("observed_channels", ranking[i].observedChannels);
    json += "," + json_pair("probes", ranking[i].probeCount);
    json += "," + json_pair("wildcards", ranking[i].wildcardCount);
    json += "," + json_pair("channel", ranking[i].channel);
    json += "}";
    if (i < ranking.size() - 1) json += ",";
  }
  json += "]}";
  return json;
}

// Postea un payload con reintentos y backoff. Asume WiFi ya conectado.
ResultadoEnvio postear_json(const Reporte& reporte) {
  String url = String("http://") + SERVER_HOST + ":" + SERVER_PORT + SERVER_PATH;
  for (uint8_t intento = 1; intento <= MAX_SEND_ATTEMPTS; intento++) {
    HTTPClient http;
    http.begin(url);
    http.setTimeout(HTTP_TIMEOUT_MS);
    http.addHeader("Content-Type", "application/json");
    http.addHeader("X-Pax-Age-Ms", String(millis() - reporte.fin_captura));
    if (strlen(PAX_API_TOKEN) > 0) http.addHeader("X-Pax-Token", PAX_API_TOKEN);

    int code = http.POST(reporte.body);
    Serial.printf(">> POST intento %u/%u -> code %d\n", intento, MAX_SEND_ATTEMPTS, code);
    http.end();

    if (code >= 200 && code < 300) return ResultadoEnvio::aceptado;
    if (code >= 400 && code < 500 && code != 408 && code != 429) {
      Serial.println(">> Reporte rechazado. Revisa el token y el formato del reporte.");
      return ResultadoEnvio::rechazado;
    }
    if (intento < MAX_SEND_ATTEMPTS) delay(RETRY_BASE_MS * intento);  // backoff lineal
  }
  return ResultadoEnvio::reintentar;
}

// Encola un payload fallido para reintentar luego (buffer acotado en RAM).
void encolar_pendiente(const Reporte& reporte) {
  if (pendientes.size() >= MAX_PENDING_CYCLES) {
    pendientes.erase(pendientes.begin());  // descarta el mas viejo
    Serial.println(">> Buffer lleno: descarto el ciclo mas antiguo");
  }
  pendientes.push_back(reporte);
  Serial.printf(">> Ciclo encolado. Pendientes=%u\n", (unsigned)pendientes.size());
}

void enviar_http(const Reporte& reporte) {
  Serial.println(">> Conectando WiFi...");
  esp_wifi_set_promiscuous(false);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long t = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t < WIFI_CONNECT_TIMEOUT_MS) delay(100);

  Serial.print(">> Payload bytes: ");
  Serial.println(reporte.body.length());

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print(">> WiFi IP: ");   Serial.println(WiFi.localIP());
    Serial.print(">> POST URL: http://"); Serial.printf("%s:%u%s\n", SERVER_HOST, SERVER_PORT, SERVER_PATH);

    // 1) Vaciar primero la cola de ciclos pendientes (FIFO).
    while (!pendientes.empty() && postear_json(pendientes.front()) != ResultadoEnvio::reintentar) {
      pendientes.erase(pendientes.begin());
    }

    // Mantener el orden si el envío más antiguo sigue pendiente.
    if (!pendientes.empty() || postear_json(reporte) == ResultadoEnvio::reintentar) {
      encolar_pendiente(reporte);
    }
  } else {
    Serial.print(">> Error WiFi, status: ");
    Serial.println(WiFi.status());
    encolar_pendiente(reporte);
  }

  WiFi.disconnect();
  iniciar_sniffer();
}

void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);
  Serial.begin(115200);
  Serial.printf("\n>> PaxRadar firmware v%s\n", FIRMWARE_VERSION);
  WiFi.persistent(false);
  dispositivos_mutex = xSemaphoreCreateMutexStatic(&mutex_storage);
  iniciar_sniffer();
}

Reporte cerrar_barrido() {
  unsigned long fin = millis();
  esp_wifi_set_promiscuous(false);

  // Saca la captura del ciclo bajo el mutex y la procesa sin bloquear al sniffer.
  Captura captura;
  xSemaphoreTake(dispositivos_mutex, portMAX_DELAY);
  captura.swap(dispositivos);
  uint32_t descartados = paquetes_descartados.exchange(0);
  xSemaphoreGive(dispositivos_mutex);

  Serial.printf(">> Direcciones observadas: %u (paquetes descartados: %u)\n",
                (unsigned)captura.size(), (unsigned)descartados);

  std::vector<Objetivo> ranking;
#if !PAX_COUNT_ONLY
  ranking.reserve(captura.size());
  for (auto const& [id, d] : captura) {
    int p = constrain(map(d.bestRssi, -100, -30, 0, 100), 0, 100);
    ranking.push_back({
      id, d.ieSignature, d.rates, d.extRates, d.vendorOUIs, d.extCaps,
      d.htCaps, d.vhtCaps, d.rsn, d.extIds, canales_a_texto(d.observedChannelMask),
      p, d.bestRssi, d.probeCount, d.wildcardCount, d.channel
    });
  }

  std::sort(ranking.begin(), ranking.end(), [](const Objetivo& a, const Objetivo& b) {
    return a.prox > b.prox;
  });

  Serial.println(F("=========== FINGERPRINTS DEL CICLO ==========="));
  for (size_t i = 0; i < ranking.size(); i++) {
    Serial.printf(">> [%u/%u]\n", (unsigned)(i + 1), (unsigned)ranking.size());
    imprimir_fingerprint(ranking[i]);
  }
  Serial.println(F("=============================================="));
#endif
  return {construir_payload(ranking, captura.size(), fin - inicio_ciclo, descartados), fin};
}

void loop() {
  if (!escaneando) {
    delay(1000);
    iniciar_sniffer();
    return;
  }
  actualizar_canal_sniffer();
  if (millis() - inicio_ciclo >= TIEMPO_BARRIDO) enviar_http(cerrar_barrido());
  delay(10);
}
