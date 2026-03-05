# Dorigate

Sistema de automação de portão/garagem com autenticação BLE (Bluetooth Low Energy) e controle via MQTT integrado ao Home Assistant.

## Visão Geral

O projeto é composto por dois firmwares independentes para ESP32:

- **Beacon** — dispositivo portátil (ex.: no carro) que anuncia presença e responde desafios criptográficos via BLE.
- **Receptor** — controlador fixo instalado no portão que autentica o beacon, aciona o relé e publica o estado via MQTT.

### Fluxo de funcionamento

```
Beacon (no carro)                    Receptor (no portão)
      |                                      |
      |<--- BLE scan detecta beacon ---------|
      |                                      |
      |---- CHALLENGE (nonce 16 bytes) ----->|  (receptor gera nonce aleatório)
      |                                      |
      |<--- RESPONSE (HMAC-SHA256) ----------|  (beacon calcula HMAC)
      |                                      |
      |          receptor verifica HMAC      |
      |          acionamento do relé         |
      |          publica estado via MQTT     |
```

A autenticação usa HMAC-SHA256 com comparação em tempo constante para evitar timing attacks. A chave secreta de 32 bytes é compartilhada entre os dois dispositivos e nunca trafega pela rede.

---

## Hardware

| Componente | Modelo | Observações |
|---|---|---|
| Beacon | ESP32 DoIt DevKit v1 | Qualquer ESP32 com BLE |
| Receptor | ESP32 DoIt DevKit v1 | Qualquer ESP32 com BLE + WiFi |
| Sensor de porta | Reed switch | GPIO 27 do receptor |
| Atuador | Módulo relé | GPIO 26 do receptor |
| LED status | LED + resistor | GPIO 4 (status), GPIO 2 (beacon) |

### Pinagem do Receptor

| GPIO | Função |
|---|---|
| 26 | Relé (pulso de 300 ms para acionar portão) |
| 27 | Reed switch (LOW = porta fechada) |
| 4 | LED de status geral |
| 2 | LED indicador de beacon presente |

---

## Pré-requisitos

- [PlatformIO](https://platformio.org/) (CLI ou extensão VSCode)
- ESP32 toolchain (instalado automaticamente pelo PlatformIO)
- Broker MQTT acessível (ex.: Mosquitto, EMQX, ou via Home Assistant Add-on)

---

## Configuração

Ambos os projetos utilizam um arquivo `secrets.h` que **não é versionado**. Copie o arquivo de exemplo e preencha os valores.

### Beacon

```bash
cp beacon/include/secrets.h.example beacon/include/secrets.h
```

Edite `beacon/include/secrets.h`:

```cpp
#define DEVICE_NAME         "NomeDoBeacon"        // nome BLE anunciado
#define SERVICE_UUID        "xxxxxxxx-..."         // gere em uuidgenerator.net
#define CHAR_CHALLENGE_UUID "xxxxxxxx-..."         // UUID da characteristic de desafio
#define CHAR_RESPONSE_UUID  "xxxxxxxx-..."         // UUID da characteristic de resposta
#define SECRET_KEY          "sua_chave_32_bytes!!" // exatamente 32 bytes
```

### Receptor

```bash
cp receptor/include/secrets.h.example receptor/include/secrets.h
```

Edite `receptor/include/secrets.h`:

```cpp
#define BLE_DEVICE_NAME         "NomeDoBeacon"        // igual ao beacon
#define BLE_SERVICE_UUID        "xxxxxxxx-..."         // igual ao beacon
#define BLE_CHAR_CHALLENGE_UUID "xxxxxxxx-..."         // igual ao beacon
#define BLE_CHAR_RESPONSE_UUID  "xxxxxxxx-..."         // igual ao beacon
#define SECRET_KEY              "sua_chave_32_bytes!!" // igual ao beacon

#define WIFI_SSID  "sua-rede"
#define WIFI_PASS  "senha-rede"

#define MQTT_BROKER  "192.168.x.x"
#define MQTT_PORT    1883
#define MQTT_USER    "usuario"   // "" se sem autenticação
#define MQTT_PASS    "senha"     // "" se sem autenticação
```

> **Atenção:** `SECRET_KEY` deve ter **exatamente 32 bytes** e ser idêntica nos dois dispositivos.

---

## Build e Flash

### Beacon

```bash
cd beacon
pio run --target upload
```

### Receptor

```bash
cd receptor
pio run --target upload
```

Para monitorar a saída serial:

```bash
pio device monitor --baud 115200
```

---

## Integração com Home Assistant

O receptor publica descoberta automática (MQTT Discovery) para o Home Assistant. Assim que o broker estiver configurado, as entidades aparecem automaticamente em **Configurações → Dispositivos e Serviços → MQTT**.

### Entidades criadas

| Entidade | Tipo | Descrição |
|---|---|---|
| `lock.gate` | Lock | Trava/destrava o portão |
| `binary_sensor.doridrive_beacon` | Binary Sensor | Presença do beacon |
| `switch.gate_autoclose` | Switch | Liga/desliga fechamento automático |

### Tópicos MQTT

| Tópico | Direção | Descrição |
|---|---|---|
| `gate/shadow/desired` | → receptor | Comando: `{"state":"OPEN"}` ou `{"state":"CLOSED"}` |
| `gate/shadow/reported` | ← receptor | Estado atual da porta e do beacon |
| `gate/autoclose/set` | → receptor | `ON` ou `OFF` |
| `gate/autoclose/state` | ← receptor | Estado atual do auto-fechamento |
| `gate/status` | ← receptor | `online` / `offline` (LWT) |

---

## Parâmetros de tempo (receptor)

| Parâmetro | Valor padrão | Descrição |
|---|---|---|
| `SCAN_DURATION` | 1 s | Duração de cada ciclo de scan BLE |
| `REAUTH_INTERVAL` | 30 s | Intervalo entre re-autenticações do beacon |
| `RELAY_PULSE_MS` | 300 ms | Duração do pulso no relé |
| `BEACON_LOST_GRACE` | 5 s | Tempo sem beacon antes de fechar o portão |
| `AUTO_CLOSE_MS` | 5 min | Tempo para fechamento automático após abertura |
| `READ_TIMEOUT` | 2000 ms | Timeout aguardando resposta HMAC do beacon |

---

## Segurança

- Autenticação por **HMAC-SHA256** com nonce aleatório a cada ciclo — evita replay attacks.
- Comparação de resposta em **tempo constante** — evita timing attacks.
- Chave secreta **nunca trafega** pela rede; apenas o resultado do HMAC é transmitido via BLE.
- Arquivos `secrets.h` estão no `.gitignore` de cada subprojeto.

---

## Dependências

### Receptor (`receptor/platformio.ini`)

| Biblioteca | Versão | Uso |
|---|---|---|
| [NimBLE-Arduino](https://github.com/h2zero/NimBLE-Arduino) | ^1.4.2 | Stack BLE otimizada para ESP32 |
| [PubSubClient](https://github.com/knolleary/pubsubclient) | ^2.8 | Cliente MQTT |
| [ArduinoJson](https://arduinojson.org/) | ^7.0 | Serialização JSON para MQTT |

### Beacon

Utiliza apenas bibliotecas nativas do Arduino/ESP-IDF (`BLEDevice`, `mbedtls`).

---

## Referências

- [ESP32 BLE Arduino](https://github.com/espressif/arduino-esp32/tree/master/libraries/BLE) — biblioteca BLE nativa do Arduino para ESP32
- [NimBLE-Arduino](https://github.com/h2zero/NimBLE-Arduino) — alternativa leve ao BLE nativo, usada no receptor
- [PubSubClient](https://github.com/knolleary/pubsubclient) — cliente MQTT para Arduino
- [ArduinoJson](https://arduinojson.org/) — biblioteca JSON para microcontroladores
- [MQTT Discovery — Home Assistant](https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery) — protocolo de descoberta automática de dispositivos
- [HMAC-SHA256 (RFC 2104)](https://datatracker.ietf.org/doc/html/rfc2104) — especificação do mecanismo de autenticação
- [UUID Generator](https://www.uuidgenerator.net/) — gerador de UUIDs para os serviços GATT
- [PlatformIO Docs](https://docs.platformio.org/) — documentação do ambiente de build
