/* WiFi AP config, NVS helpers, and set_ap.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

extern char* static_ip;
extern char* subnet_mask;
extern char* gateway_addr;
extern char* ap_ssid;
extern char* ap_passwd;
extern char* hostname;

// DHCP server configuration
extern bool     dhcps_enabled;
extern char    *dhcps_start_ip;
extern char    *dhcps_end_ip;
extern uint32_t dhcps_lease_min;
extern char    *dhcps_dns_ip;

// WiFi regulatory country code (2-char + NUL, e.g. "US", "DE", "01" = world-safe)
extern char wifi_country_code[3];

extern uint16_t connect_count;
extern bool ap_connect;

extern uint32_t my_ip;

// AP SSID hidden (0 = visible, 1 = hidden)
extern uint8_t ap_ssid_hidden;

// AP auth mode (0 = WPA2/WPA3, 1 = WPA2 only, 2 = WPA3 only)
extern uint8_t ap_authmode;

// AP WiFi channel (0 = auto/1, 1-13 = fixed channel)
extern uint8_t ap_channel;

void preprocess_string(char* str);
int set_mgmt_ip(int argc, char **argv);
int set_ap(int argc, char **argv);
int set_ap_mac(int argc, char **argv);

// WiFi operating mode: false = AP (default), true = STA uplink bridged to Ethernet
// via MAC-NAT (NVS key "wifi_mode": 0 = AP, 1 = STA).
extern bool     wifi_sta_mode;
extern char    *sta_ssid;               // NVS "sta_ssid"
extern char    *sta_passwd;             // NVS "sta_passwd"

// STA-mode MAC-NAT table (netif_hooks.c)
void sta_nat_print(void);

// AP disable flag (persisted in NVS as "ap_disabled")
extern bool ap_disabled;

// Dynamically enable or disable the AP interface (persists to NVS)
void ap_set_enabled(bool enabled);

esp_err_t get_config_param_blob(char* name, uint8_t** blob, size_t blob_len);
esp_err_t get_config_param_int(char* name, int* param);
esp_err_t get_config_param_str(char* name, char** param);

esp_err_t set_config_param_str(const char* name, const char* value);
esp_err_t set_config_param_int(const char* name, int32_t value);
esp_err_t set_config_param_blob(const char* name, const void* data, size_t len);

// Erase all settings (NVS namespace PARAM_NAMESPACE). Does not touch the
// network and does not restart. Callers must then call esp_wifi_restore()
// (clears the WiFi driver's stored config) right before esp_restart():
// esp_wifi_restore() stops WiFi, which breaks the bridge's TX path, so any
// reply to the requester has to be sent before it.
esp_err_t factory_reset_settings(void);

#ifdef __cplusplus
}
#endif
