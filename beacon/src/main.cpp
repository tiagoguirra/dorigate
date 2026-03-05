#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <esp_bt.h>
#include <mbedtls/md.h>
#include "secrets.h"

#define NONCE_SIZE 16
#define HMAC_SIZE  32

const uint8_t SECRET[] = SECRET_KEY;

BLEServer*         pServer       = nullptr;
BLECharacteristic* pCharResponse = nullptr;

// -------------------------------------------------------------------
// Calcula HMAC-SHA256(SECRET, nonce) → 32 bytes em `out`
// -------------------------------------------------------------------
void computeHMAC(const uint8_t* nonce, uint8_t* out) {
    mbedtls_md_hmac(
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
        SECRET, sizeof(SECRET) - 1,
        nonce, NONCE_SIZE,
        out
    );
}

// -------------------------------------------------------------------
// Callback da characteristic CHALLENGE:
// acionado quando o receptor escreve o nonce
// -------------------------------------------------------------------
class ChallengeCallback : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic* pChar) override {
        std::string val = pChar->getValue();

        if (val.length() != NONCE_SIZE) {
            Serial.printf("[!] nonce inválido: %d bytes (esperado %d)\n",
                          val.length(), NONCE_SIZE);
            return;
        }

        uint8_t nonce[NONCE_SIZE];
        memcpy(nonce, val.data(), NONCE_SIZE);

        Serial.print("[challenge] nonce: ");
        for (int i = 0; i < NONCE_SIZE; i++) Serial.printf("%02X", nonce[i]);
        Serial.println();

        uint8_t hmac[HMAC_SIZE];
        computeHMAC(nonce, hmac);

        Serial.print("[response]  hmac: ");
        for (int i = 0; i < HMAC_SIZE; i++) Serial.printf("%02X", hmac[i]);
        Serial.println();

        pCharResponse->setValue(hmac, HMAC_SIZE);
    }
};

// -------------------------------------------------------------------
// Callbacks do servidor BLE:
// reinicia advertising após cada desconexão
// -------------------------------------------------------------------
class ServerCallbacks : public BLEServerCallbacks {
    void onConnect(BLEServer*) override {
        Serial.println("[+] receptor conectado");
    }

    void onDisconnect(BLEServer*) override {
        Serial.println("[-] receptor desconectado — reiniciando advertising");
        BLEDevice::getAdvertising()->start();
    }
};

// -------------------------------------------------------------------

void setup() {
    Serial.begin(115200);
    Serial.println("Iniciando beacon Challenge-Response...");

    BLEDevice::init(DEVICE_NAME);
    esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_DEFAULT, ESP_PWR_LVL_N12);
    esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_ADV,     ESP_PWR_LVL_N12);

    pServer = BLEDevice::createServer();
    pServer->setCallbacks(new ServerCallbacks());

    BLEService* pService = pServer->createService(SERVICE_UUID);

    // Characteristic CHALLENGE: receptor escreve o nonce aqui
    BLECharacteristic* pCharChallenge = pService->createCharacteristic(
        CHAR_CHALLENGE_UUID,
        BLECharacteristic::PROPERTY_WRITE
    );
    pCharChallenge->setCallbacks(new ChallengeCallback());

    // Characteristic RESPONSE: beacon escreve o HMAC (receptor lê via polling)
    pCharResponse = pService->createCharacteristic(
        CHAR_RESPONSE_UUID,
        BLECharacteristic::PROPERTY_READ
    );

    pService->start();

    BLEAdvertising* pAdvertising = BLEDevice::getAdvertising();
    pAdvertising->addServiceUUID(SERVICE_UUID);
    pAdvertising->setScanResponse(true);
    pAdvertising->setMinPreferred(0x06);
    pAdvertising->start();

    Serial.println("Pronto. Aguardando conexão do receptor...");
}

void loop() {
    delay(1000);
    // TODO: implementar leitura do CANBUS para identificar se o carro está ligado
    // TODO: implementar sleep para economizar bateria do carro
}
