#include <ArduinoJson.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <HTTPClient.h>
#include <WiFi.h>
#include <mbedtls/md.h>
#include <stdlib.h>
#include <string.h>

#ifndef WIFI_SSID
#error Define WIFI_SSID in the local build configuration
#endif
#ifndef WIFI_PASSWORD
#error Define WIFI_PASSWORD in the local build configuration
#endif
#ifndef API_BASE_URL
#error Define API_BASE_URL in the local build configuration
#endif
#ifndef CLASSROOM_ID
#error Define CLASSROOM_ID in the local build configuration
#endif
#ifndef BEACON_SECRET
#error Define BEACON_SECRET in the local build configuration
#endif
#ifndef BEACON_SERVICE_UUID
#define BEACON_SERVICE_UUID "a8f4c631-5b28-4a2e-b6e5-5a6c1b34d901"
#endif

static const char *serviceUuid = BEACON_SERVICE_UUID;
static BLEAdvertising *advertising;
static String advertisedToken;
static unsigned long nextRefresh = 0;

String hmacSha256Hex(const String &message) {
  unsigned char digest[32];
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(
      info,
      reinterpret_cast<const unsigned char *>(BEACON_SECRET),
      strlen(BEACON_SECRET),
      reinterpret_cast<const unsigned char *>(message.c_str()),
      message.length(),
      digest);
  char encoded[65];
  for (size_t i = 0; i < sizeof(digest); ++i) {
    snprintf(encoded + (i * 2), 3, "%02x", digest[i]);
  }
  encoded[64] = '\0';
  return String(encoded);
}

void advertiseToken(const String &token) {
  BLEAdvertisementData data;
  data.setFlags(0x06);
  std::string serviceData;
  for (size_t i = 0; i < token.length(); i += 2) {
    const unsigned long byte = strtoul(token.substring(i, i + 2).c_str(), nullptr, 16);
    serviceData.push_back(static_cast<char>(byte));
  }
  data.setServiceData(BLEUUID(serviceUuid), serviceData);
  advertising->stop();
  advertising->setAdvertisementData(data);
  advertising->start();
  advertisedToken = token;
}

bool refreshToken() {
  HTTPClient http;
  const String root = String(API_BASE_URL);
  if (!http.begin(root + "/api/beacon/" + CLASSROOM_ID + "/challenge")) return false;
  int status = http.GET();
  if (status != HTTP_CODE_OK) {
    http.end();
    return false;
  }

  JsonDocument challenge;
  if (deserializeJson(challenge, http.getString())) {
    http.end();
    return false;
  }
  const long timestamp = challenge["timestamp"] | 0L;
  http.end();
  if (timestamp <= 0) return false;

  JsonDocument requestBody;
  requestBody["roomId"] = CLASSROOM_ID;
  requestBody["timestamp"] = timestamp;
  requestBody["signature"] = hmacSha256Hex(String(CLASSROOM_ID) + ":" + String(timestamp));
  String body;
  serializeJson(requestBody, body);

  if (!http.begin(root + "/api/beacon/rotate")) return false;
  http.addHeader("Content-Type", "application/json");
  status = http.POST(body);
  if (status != HTTP_CODE_OK) {
    http.end();
    return false;
  }

  JsonDocument response;
  if (deserializeJson(response, http.getString())) {
    http.end();
    return false;
  }
  const String returnedUuid = response["serviceUuid"] | "";
  const String token = response["token"] | "";
  http.end();
  if (returnedUuid != serviceUuid || token.length() != 24) return false;
  advertiseToken(token);
  return true;
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(500);

  BLEDevice::init("Classroom Attendance Beacon");
  advertising = BLEDevice::getAdvertising();
  refreshToken();
  nextRefresh = millis() + 10_000;
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    advertising->stop();
    WiFi.reconnect();
    delay(1000);
    return;
  }
  if (static_cast<long>(millis() - nextRefresh) >= 0) {
    if (!refreshToken()) advertising->stop();
    nextRefresh = millis() + 10_000;
  }
  delay(100);
}
