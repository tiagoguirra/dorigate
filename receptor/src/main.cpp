#include <Arduino.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <NimBLEDevice.h>
#include <mbedtls/md.h>
#include "secrets.h"

// ===================================================================
// Configuração de pinos
// ===================================================================
#define GATE_SENSOR_PIN  27   // reed switch: LOW = portão fechado
#define GATE_RELAY_PIN   26   // relé: pulso para acionar portão
#define STATUS_LED_PIN   4    // LED externo: liga junto com o relé
#define BEACON_LED_PIN   2    // LED onboard DevKit: aceso = beacon presente

// ===================================================================
// Temporização (ms, exceto SCAN_DURATION que é em segundos)
// ===================================================================
#define SCAN_DURATION       1       // segundos por ciclo de scan
#define READ_TIMEOUT        2000    // aguarda resposta do beacon
#define READ_INTERVAL       50      // entre tentativas de leitura
#define REAUTH_INTERVAL     30000   // entre reautenticações
#define RELAY_PULSE_MS      300     // duração do pulso do relé
#define BEACON_LOST_GRACE   5000    // tempo mínimo sem beacon para fechar portão
#define MQTT_RECONNECT_MS   5000    // cooldown entre tentativas de reconexão MQTT
#define AUTO_CLOSE_MS  300000 

// ===================================================================
// Crypto
// ===================================================================
#define NONCE_SIZE  16
#define HMAC_SIZE   32
const uint8_t SECRET[] = SECRET_KEY;

// ===================================================================
// MQTT
// ===================================================================
#define MQTT_CLIENT  "gate"
#define TOPIC_DESIRED   "gate/shadow/desired"
#define TOPIC_REPORTED  "gate/shadow/reported"
#define TOPIC_HA_LOCK        "homeassistant/lock/gate/config"
#define TOPIC_HA_BEACON      "homeassistant/binary_sensor/doridrive_beacon/config"
#define TOPIC_HA_AUTOCLOSE   "homeassistant/switch/gate_autoclose/config"
#define TOPIC_AUTOCLOSE_CMD   "gate/autoclose/set"
#define TOPIC_AUTOCLOSE_STATE "gate/autoclose/state"
#define TOPIC_AVAILABILITY    "gate/status"

// ===================================================================
// Estado global
// ===================================================================
static NimBLEAdvertisedDevice* targetDevice       = nullptr;
static bool                    beaconPresent      = false;
static unsigned long           lastAuthTime       = 0;
static unsigned long           beaconLostAt       = 0;     // 0 = beacon presente
static bool                    lastGateClosed     = true;  // estado anterior do sensor
static bool                    mqttJustConnected  = false; // drena retained ao reconectar
static bool                    autoCloseEnabled   = false; // fechamento automático
static unsigned long           gateOpenedAt       = 0;     // momento em que o portão abriu
static unsigned long           lastReconnectAt    = 0;     // cooldown de reconexão MQTT

// ===================================================================
// MQTT — declarações forward
// ===================================================================
void publishShadowReported();
void onMQTTMessage(char* topic, byte* payload, unsigned int length);

static WiFiClient   wifiClient;
static PubSubClient mqttClient(wifiClient);

// ===================================================================
// Portão
// ===================================================================
bool isGateClosed() {
    return digitalRead(GATE_SENSOR_PIN) == LOW;
}

// Detecta mudança física no reed switch e publica se o estado mudou
void checkGateStatusChange() {
    bool closed = isGateClosed();
    if (closed == lastGateClosed) return;

    lastGateClosed = closed;
    Serial.printf("[portão] mudança detectada: %s\n", closed ? "fechado" : "aberto");
    gateOpenedAt = closed ? 0 : millis();
    publishShadowReported();
}

void pulseRelay() {
    Serial.println("[relay] acionando portão...");
    digitalWrite(GATE_RELAY_PIN, HIGH);
    digitalWrite(STATUS_LED_PIN, HIGH);
    delay(RELAY_PULSE_MS);
    digitalWrite(GATE_RELAY_PIN, LOW);
    digitalWrite(STATUS_LED_PIN, LOW);
    Serial.println("[relay] pulso concluído");
}

// Fecha o portão automaticamente após AUTO_CLOSE_MS se a opção estiver ativa
void handleAutoClose() {
    if (!autoCloseEnabled || gateOpenedAt == 0 || beaconPresent)  return;
    if ((millis() - gateOpenedAt) < AUTO_CLOSE_MS) return;

    Serial.printf("[auto-close] %.0fs desde abertura — fechando\n",
                  (millis() - gateOpenedAt) / 1000.0f);
    gateOpenedAt = 0;
    pulseRelay();
}

// ===================================================================
// Crypto: HMAC-SHA256(SECRET, nonce) → 32 bytes em `out`
// ===================================================================
void computeHMAC(const uint8_t* nonce, uint8_t* out) {
    mbedtls_md_hmac(
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
        SECRET, sizeof(SECRET) - 1,
        nonce, NONCE_SIZE,
        out
    );
}

// ===================================================================
// Callback de scan
// ===================================================================
class ScanCallbacks : public NimBLEAdvertisedDeviceCallbacks {
    void onResult(NimBLEAdvertisedDevice* device) override {
        if (device->getName() != BLE_DEVICE_NAME)                        return;
        if (!device->haveServiceUUID())                              return;
        if (!device->isAdvertisingService(NimBLEUUID(BLE_SERVICE_UUID))) return;

        Serial.printf("[scan] beacon: %s\n",
                      device->getAddress().toString().c_str());

        targetDevice = device;
        NimBLEDevice::getScan()->stop();
    }
};

static ScanCallbacks scanCallbacks;

// ===================================================================
// Handshake challenge-response
// Retorna true se autenticado com sucesso
// ===================================================================
bool authenticate() {
    NimBLEClient* pClient = NimBLEDevice::createClient();

    Serial.print("[auth] conectando... ");
    if (!pClient->connect(targetDevice)) {
        Serial.println("falha");
        NimBLEDevice::deleteClient(pClient);
        return false;
    }
    Serial.println("ok");

    NimBLERemoteService* pService = pClient->getService(BLE_SERVICE_UUID);
    if (!pService) {
        Serial.println("[auth] serviço não encontrado");
        pClient->disconnect();
        NimBLEDevice::deleteClient(pClient);
        return false;
    }

    NimBLERemoteCharacteristic* pCharChallenge =
        pService->getCharacteristic(BLE_CHAR_CHALLENGE_UUID);
    NimBLERemoteCharacteristic* pCharResponse =
        pService->getCharacteristic(BLE_CHAR_RESPONSE_UUID);

    if (!pCharChallenge || !pCharResponse) {
        Serial.println("[auth] characteristics não encontradas");
        pClient->disconnect();
        NimBLEDevice::deleteClient(pClient);
        return false;
    }

    // Gera nonce usando todos os 32 bits do RNG por chamada
    uint8_t nonce[NONCE_SIZE];
    esp_fill_random(nonce, NONCE_SIZE);

    uint8_t expectedHMAC[HMAC_SIZE];
    computeHMAC(nonce, expectedHMAC);

    // Envia nonce ao beacon e aguarda HMAC via polling
    pCharChallenge->writeValue(nonce, NONCE_SIZE);

    uint8_t       receivedHMAC[HMAC_SIZE];
    bool          responseOk = false;
    unsigned long t0         = millis();

    while ((millis() - t0) < READ_TIMEOUT) {
        std::string val = pCharResponse->readValue();
        if (val.length() == HMAC_SIZE) {
            memcpy(receivedHMAC, val.data(), HMAC_SIZE);
            responseOk = true;
            break;
        }
        delay(READ_INTERVAL);
    }

    pClient->disconnect();
    NimBLEDevice::deleteClient(pClient);

    if (!responseOk) {
        Serial.println("[auth] timeout: beacon não respondeu");
        return false;
    }

    // Comparação em tempo constante (evita timing attack)
    bool valid = (memcmp(receivedHMAC, expectedHMAC, HMAC_SIZE) == 0);
    Serial.println(valid ? "[auth] ✓ sucesso" : "[auth] ✗ HMAC inválido");
    return valid;
}

// ===================================================================
// BLE scan — retorna true se o beacon foi encontrado
// ===================================================================
bool scanForBeacon() {
    targetDevice = nullptr;
    Serial.println("[*] escaneando...");
    NimBLEDevice::getScan()->start(SCAN_DURATION, false);
    return (targetDevice != nullptr);
}

// ===================================================================
// Lógica de beacon ausente
// ===================================================================
void handleBeaconAbsent() {
    if (beaconPresent) {
        beaconPresent = false;
        beaconLostAt  = millis();
        digitalWrite(BEACON_LED_PIN, LOW);
        Serial.println("[!] beacon desapareceu");
        publishShadowReported();
    } else {
        Serial.println("[-] beacon não encontrado");
    }

    if (beaconLostAt > 0 &&
        (millis() - beaconLostAt) >= BEACON_LOST_GRACE &&
        !isGateClosed()) {
        Serial.printf("[portão] beacon ausente há %.0fs — fechando\n",
                      (millis() - beaconLostAt) / 1000.0f);
        pulseRelay();
        beaconLostAt = 0;
    }
}

// ===================================================================
// Lógica de autenticação / reautenticação
// ===================================================================
void handleAuthentication() {
    bool needsAuth = !beaconPresent ||
                     (millis() - lastAuthTime) >= REAUTH_INTERVAL;

    if (!needsAuth) {
        Serial.printf("[=] beacon presente (próxima reauth em %.0fs)\n",
                      (REAUTH_INTERVAL - (millis() - lastAuthTime)) / 1000.0f);
        delay(500);
        return;
    }

    bool firstAuth = !beaconPresent;

    if (firstAuth)
        Serial.println("[+] beacon detectado — autenticando");
    else
        Serial.printf("[~] reautenticando (%.0fs desde última auth)\n",
                      (millis() - lastAuthTime) / 1000.0f);

    if (authenticate()) {
        beaconPresent = true;
        lastAuthTime  = millis();
        digitalWrite(BEACON_LED_PIN, HIGH); // Led beacon presente
        Serial.println("[✓] beacon autenticado e presente");
        publishShadowReported();

        if (firstAuth && isGateClosed()) {
            Serial.println("[portão] beacon autenticado — abrindo");
            pulseRelay();
        }
    } else {
        if (beaconPresent) {
            Serial.println("[!] reautenticação falhou — tentando novamente em breve");
            lastAuthTime = millis() - REAUTH_INTERVAL + 5000;
        } else {
            Serial.println("[✗] autenticação falhou — ignorando beacon");
        }
        delay(2000);
    }
}

// ===================================================================
// MQTT: publica estado atual (reported shadow)
// ===================================================================
void publishShadowReported() {
    if (!mqttClient.connected()) return;

    JsonDocument doc;
    JsonObject reported = doc["state"]["reported"].to<JsonObject>();
    reported["gate"]   = isGateClosed() ? "closed" : "open";
    reported["beacon"] = beaconPresent  ? "present" : "absent";

    char buf[128];
    serializeJson(doc, buf, sizeof(buf));
    mqttClient.publish(TOPIC_REPORTED, buf, /*retain=*/true);
    Serial.printf("[mqtt] reported: %s\n", buf);
}

// ===================================================================
// MQTT: callback de mensagem recebida (desired shadow)
// ===================================================================
void onMQTTMessage(char* topic, byte* payload, unsigned int length) {
    if (length == 0 || length > 256) return;

    // Ignora mensagens retained entregues no primeiro loop() após conexão
    if (mqttJustConnected) {
        Serial.println("[mqtt] mensagem ignorada (retained pós-conexão)");
        return;
    }

    char buf[257];
    memcpy(buf, payload, length);
    buf[length] = '\0';
    Serial.printf("[mqtt] %s: %s\n", topic, buf);

    // Comando de auto-close (switch ON/OFF — payload texto puro)
    if (strcmp(topic, TOPIC_AUTOCLOSE_CMD) == 0) {
        autoCloseEnabled = (strcmp(buf, "ON") == 0);
        Serial.printf("[auto-close] %s\n", autoCloseEnabled ? "ativado" : "desativado");
        mqttClient.publish(TOPIC_AUTOCLOSE_STATE, autoCloseEnabled ? "ON" : "OFF", /*retain=*/true);
        if (!autoCloseEnabled) gateOpenedAt = 0;
        return;
    }

    // Comando de portão (shadow desired — payload JSON)
    JsonDocument doc;
    if (deserializeJson(doc, buf) != DeserializationError::Ok) {
        Serial.println("[mqtt] JSON inválido — ignorando");
        return;
    }

    const char* cmd = doc["state"]["desired"]["gate"];
    if (cmd) {
        if (strcmp(cmd, "open") == 0 && isGateClosed()) {
            Serial.println("[mqtt] comando: abrir portão");
            pulseRelay();
        } else if (strcmp(cmd, "close") == 0 && !isGateClosed()) {
            Serial.println("[mqtt] comando: fechar portão");
            pulseRelay();
        } else {
            Serial.printf("[mqtt] comando '%s' ignorado — portão já está no estado correto\n", cmd);
            publishShadowReported();
        }
    }
}

// ===================================================================
// MQTT: publica discovery para Home Assistant
// ===================================================================
void fillDevice(JsonDocument& doc) {
    JsonObject device      = doc["device"].to<JsonObject>();
    JsonArray  identifiers = device["identifiers"].to<JsonArray>();
    identifiers.add("gate");
    device["name"]  = "Gate";
    device["model"] = "ESP32 DevKit v1";
}

void publishHADiscovery() {
    // Lock (portão)
    {
        JsonDocument doc;
        doc["name"]               = "Portão garagem";
        doc["unique_id"]          = "garage_door";
        doc["availability_topic"] = TOPIC_AVAILABILITY;
        doc["command_topic"]      = TOPIC_DESIRED;
        doc["state_topic"]        = TOPIC_REPORTED;
        doc["command_template"]   = "{% if value == 'LOCK' %}"
                                    "{\"state\":{\"desired\":{\"gate\":\"close\"}}}"
                                    "{% else %}"
                                    "{\"state\":{\"desired\":{\"gate\":\"open\"}}}"
                                    "{% endif %}";
        doc["value_template"]     = "{{ 'locked' if value_json.state.reported.gate == 'closed' else 'unlocked' }}";
        doc["state_locked"]       = "locked";
        doc["state_unlocked"]     = "unlocked";
        fillDevice(doc);

        char buf[768];
        serializeJson(doc, buf, sizeof(buf));
        mqttClient.publish(TOPIC_HA_LOCK, buf, /*retain=*/true);
        Serial.println("[mqtt] HA discovery: lock publicado");
    }

    // Binary sensor (beacon)
    {
        JsonDocument doc;
        doc["name"]               = "Beacon";
        doc["unique_id"]          = "drive_beacon";
        doc["device_class"]       = "presence";
        doc["availability_topic"] = TOPIC_AVAILABILITY;
        doc["state_topic"]        = TOPIC_REPORTED;
        doc["value_template"]     = "{{ 'ON' if value_json.state.reported.beacon == 'present' else 'OFF' }}";
        doc["payload_on"]         = "ON";
        doc["payload_off"]        = "OFF";

        char buf[512];
        serializeJson(doc, buf, sizeof(buf));
        mqttClient.publish(TOPIC_HA_BEACON, buf, /*retain=*/true);
        Serial.println("[mqtt] HA discovery: binary_sensor publicado");
    }

    // Switch (auto-close)
    {
        JsonDocument doc;
        doc["name"]               = "Fechamento automático";
        doc["unique_id"]          = "garage_door_autoclose";
        doc["availability_topic"] = TOPIC_AVAILABILITY;
        doc["command_topic"]      = TOPIC_AUTOCLOSE_CMD;
        doc["state_topic"]        = TOPIC_AUTOCLOSE_STATE;
        doc["payload_on"]         = "ON";
        doc["payload_off"]        = "OFF";
        doc["retain"]             = true;
        fillDevice(doc);

        char buf[512];
        serializeJson(doc, buf, sizeof(buf));
        mqttClient.publish(TOPIC_HA_AUTOCLOSE, buf, /*retain=*/true);
        Serial.println("[mqtt] HA discovery: switch auto-close publicado");
    }
}

// ===================================================================
// MQTT: reconecta e resubscreve se necessário
// ===================================================================
void reconnectMQTT() {
    if (mqttClient.connected()) return;
    if ((millis() - lastReconnectAt) < MQTT_RECONNECT_MS) return;

    lastReconnectAt = millis();
    Serial.print("[mqtt] conectando... ");

    // LWT: broker publica "offline" automaticamente se a conexão cair
    bool ok = (strlen(MQTT_USER) > 0)
        ? mqttClient.connect(MQTT_CLIENT, MQTT_USER, MQTT_PASS,
                             TOPIC_AVAILABILITY, 0, true, "offline")
        : mqttClient.connect(MQTT_CLIENT,
                             TOPIC_AVAILABILITY, 0, true, "offline");

    if (!ok) {
        Serial.printf("falha (rc=%d)\n", mqttClient.state());
        return;
    }

    Serial.println("ok");
    mqttClient.publish(TOPIC_AVAILABILITY, "online", /*retain=*/true);
    // Apaga qualquer retained em TOPIC_DESIRED antes de subscrever.
    // No protocolo MQTT, payload vazio + retain=true remove a mensagem retida do broker.
    mqttClient.publish(TOPIC_DESIRED, "", /*retain=*/true);
    mqttJustConnected = true;
    mqttClient.subscribe(TOPIC_DESIRED);
    mqttClient.subscribe(TOPIC_AUTOCLOSE_CMD);
    publishHADiscovery();
    publishShadowReported();
    mqttClient.publish(TOPIC_AUTOCLOSE_STATE,
                       autoCloseEnabled ? "ON" : "OFF", /*retain=*/true);
}

// ===================================================================
// MQTT: mantém conexão e processa mensagens recebidas
// ===================================================================
void handleMQTT() {
    reconnectMQTT();
    mqttClient.loop();
    mqttJustConnected = false;
}

// ===================================================================
// WiFi
// ===================================================================
void setupWiFi() {
    Serial.printf("[wifi] conectando a %s", WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASS);

    unsigned long t0 = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - t0) < 15000) {
        delay(500);
        Serial.print(".");
    }

    if (WiFi.status() == WL_CONNECTED) {
        Serial.printf("\n[wifi] conectado — IP: %s\n",
                      WiFi.localIP().toString().c_str());
    } else {
        Serial.println("\n[wifi] timeout — continuando sem WiFi");
    }
}


void setup() {
    pinMode(GATE_RELAY_PIN, OUTPUT);
    digitalWrite(GATE_RELAY_PIN, LOW);
    pinMode(STATUS_LED_PIN, OUTPUT);
    digitalWrite(STATUS_LED_PIN, LOW);

    Serial.begin(115200);

    pinMode(GATE_SENSOR_PIN, INPUT_PULLUP);
    pinMode(GATE_RELAY_PIN, OUTPUT);
    digitalWrite(GATE_RELAY_PIN, LOW);
    pinMode(STATUS_LED_PIN, OUTPUT);
    digitalWrite(STATUS_LED_PIN, LOW);
    pinMode(BEACON_LED_PIN, OUTPUT);
    digitalWrite(BEACON_LED_PIN, LOW);

    lastGateClosed = isGateClosed();

    Serial.printf("Iniciando receptor %s\n", BLE_DEVICE_NAME);

    setupWiFi();

    mqttClient.setServer(MQTT_BROKER, MQTT_PORT);
    mqttClient.setCallback(onMQTTMessage);
    mqttClient.setBufferSize(1024);
    reconnectMQTT();

    std::string deviceName = std::string(BLE_DEVICE_NAME) + "-Receptor";
    NimBLEDevice::init(deviceName);
    NimBLEDevice::init(deviceName);

    NimBLEScan* pScan = NimBLEDevice::getScan();
    pScan->setAdvertisedDeviceCallbacks(&scanCallbacks);
    pScan->setActiveScan(true);
    pScan->setInterval(100);
    pScan->setWindow(99);
}

void loop() {
    handleMQTT();
    checkGateStatusChange();
    handleAutoClose();

    bool deviceFound = scanForBeacon();

    if (!deviceFound) {
        handleBeaconAbsent();
        delay(1000);
        return;
    }

    beaconLostAt = 0;
    handleAuthentication();
}
