/* Network interface hooks: byte counting and PCAP capture.
 *
 * Hooks into the lwIP netif input/linkoutput chains for both ETH
 * and AP bridge port interfaces to intercept packets for monitoring.
 */

#include <inttypes.h>
#include <string.h>
#include <time.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_eth.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/pbuf.h"
#include "driver/gpio.h"
#include "lwip/netif.h"
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"
#include "client_stats.h"
#include "pcap_capture.h"
#include "router_config.h"
#include "wifi_config.h"

extern esp_netif_t *eth_port_netif;
extern esp_netif_t *wifi_port_netif;
extern esp_netif_t *br_netif;

static const char *TAG = "netif_hooks";

// Original netif input and linkoutput function pointers (ETH port)
static netif_input_fn original_netif_input = NULL;
static netif_linkoutput_fn original_netif_linkoutput = NULL;
static struct netif *sta_netif = NULL;

// Original AP netif function pointers (WiFi AP port)
static netif_input_fn original_ap_netif_input = NULL;
static netif_linkoutput_fn original_ap_netif_linkoutput = NULL;
static struct netif *ap_netif = NULL;

// Cached local MAC addresses — unicast frames to these are consumed, not forwarded
static uint8_t bridge_mac[6];
static uint8_t ap_mac_cached[6];
static bool bridge_mac_valid = false;
static bool ap_mac_cached_valid = false;

// Check if a unicast destination MAC belongs to the bridge itself
static IRAM_ATTR bool is_local_unicast(const uint8_t *dst) {
    if (dst[0] & 1) return false;  // broadcast/multicast — must be forwarded
    if (bridge_mac_valid && memcmp(dst, bridge_mac, 6) == 0) return true;
    if (ap_mac_cached_valid && memcmp(dst, ap_mac_cached, 6) == 0) return true;
    return false;
}

// ---- STA mode: MAC-NAT between wired clients and the upstream WiFi -----------
// An 802.11 station can only talk to its AP using its own MAC. To keep the
// ETH <-> WiFi bridge transparent at IPv4/ARP level we do what relayd-style
// "MAC NAT" does:
//   wired -> WiFi : Ethernet source MAC := STA MAC (also ARP sender MAC), and the
//                   client's IP -> MAC is remembered. DHCP requests get the
//                   broadcast flag so replies are not unicast to the client MAC.
//   WiFi -> wired : unicast frames to the STA MAC whose destination IP (or ARP
//                   target IP) is a known client get their destination MAC
//                   (and ARP target MAC) rewritten to the client's real MAC.
//                   Anything else addressed to the STA MAC is for the bridge itself.
// The bridge netif uses the STA MAC too, so its own management IP works upstream.
// Limitations: IPv4/ARP only (IPv6 neighbour discovery carries MACs in options).
#define STA_NAT_MAX 16

typedef struct {
    bool     used;
    uint32_t ip;          // network byte order
    uint8_t  mac[6];
    TickType_t seen;
} sta_nat_entry_t;

static sta_nat_entry_t sta_nat_tbl[STA_NAT_MAX];
static portMUX_TYPE sta_nat_lock = portMUX_INITIALIZER_UNLOCKED;
static uint8_t sta_hw_mac[6];
static bool sta_hw_mac_valid = false;

static IRAM_ATTR void sta_nat_learn(uint32_t ip, const uint8_t *mac) {
    if (ip == 0 || ip == 0xffffffffU || (mac[0] & 1)) return;
    taskENTER_CRITICAL(&sta_nat_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < STA_NAT_MAX; i++) {
        if (sta_nat_tbl[i].used && sta_nat_tbl[i].ip == ip) { slot = i; break; }
        if (!sta_nat_tbl[i].used) { if (slot < 0) slot = i; }
        else if (sta_nat_tbl[i].seen < sta_nat_tbl[oldest].seen) oldest = i;
    }
    if (slot < 0) slot = oldest;   // table full: evict least recently seen
    sta_nat_tbl[slot].used = true;
    sta_nat_tbl[slot].ip = ip;
    memcpy(sta_nat_tbl[slot].mac, mac, 6);
    sta_nat_tbl[slot].seen = xTaskGetTickCount();
    taskEXIT_CRITICAL(&sta_nat_lock);
}

static IRAM_ATTR bool sta_nat_lookup(uint32_t ip, uint8_t *mac_out) {
    bool found = false;
    taskENTER_CRITICAL(&sta_nat_lock);
    for (int i = 0; i < STA_NAT_MAX; i++) {
        if (sta_nat_tbl[i].used && sta_nat_tbl[i].ip == ip) {
            memcpy(mac_out, sta_nat_tbl[i].mac, 6);
            found = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&sta_nat_lock);
    return found;
}

void sta_nat_print(void) {
    printf("STA MAC-NAT (STA MAC %02x:%02x:%02x:%02x:%02x:%02x):\n",
           sta_hw_mac[0], sta_hw_mac[1], sta_hw_mac[2], sta_hw_mac[3], sta_hw_mac[4], sta_hw_mac[5]);
    int n = 0;
    for (int i = 0; i < STA_NAT_MAX; i++) {
        if (!sta_nat_tbl[i].used) continue;
        const uint8_t *m = sta_nat_tbl[i].mac;
        const uint8_t *a = (const uint8_t *)&sta_nat_tbl[i].ip;
        printf("  %u.%u.%u.%u -> %02x:%02x:%02x:%02x:%02x:%02x\n", a[0], a[1], a[2], a[3],
               m[0], m[1], m[2], m[3], m[4], m[5]);
        n++;
    }
    if (n == 0) printf("  (no wired clients seen yet)\n");
}

// WiFi -> bridge: rewrite destination MAC in place (the pbuf is ours on the RX path)
static IRAM_ATTR void sta_nat_rx(struct pbuf *p) {
    if (!sta_hw_mac_valid || p == NULL || p->len < 14) return;
    uint8_t *f = (uint8_t *)p->payload;
    if (memcmp(f, sta_hw_mac, 6) != 0) return;          // broadcast/multicast/other: untouched
    uint16_t et = ((uint16_t)f[12] << 8) | f[13];
    uint32_t ip;
    if (et == 0x0800 && p->len >= 34) {
        memcpy(&ip, f + 14 + 16, 4);                    // IPv4 destination
    } else if (et == 0x0806 && p->len >= 42 && f[18] == 6 && f[19] == 4) {
        memcpy(&ip, f + 14 + 24, 4);                    // ARP target IP
    } else {
        return;
    }
    uint8_t mac[6];
    if (!sta_nat_lookup(ip, mac)) return;               // not a wired client: for the bridge itself
    memcpy(f, mac, 6);
    if (et == 0x0806) memcpy(f + 14 + 18, mac, 6);      // ARP target hardware address
}

// bridge -> WiFi: rewrite a COPY of frames originating from wired clients
static IRAM_ATTR void sta_nat_tx_rewrite(struct pbuf *q) {
    uint8_t *f = (uint8_t *)q->payload;
    uint8_t client[6];
    memcpy(client, f + 6, 6);
    memcpy(f + 6, sta_hw_mac, 6);
    uint16_t et = ((uint16_t)f[12] << 8) | f[13];

    if (et == 0x0806 && q->len >= 42 && f[18] == 6 && f[19] == 4) {
        uint32_t spa;
        memcpy(&spa, f + 14 + 14, 4);
        sta_nat_learn(spa, client);
        if (memcmp(f + 14 + 8, client, 6) == 0) memcpy(f + 14 + 8, sta_hw_mac, 6);  // ARP sender MAC
    } else if (et == 0x0800 && q->len >= 34) {
        uint32_t src;
        memcpy(&src, f + 14 + 12, 4);
        sta_nat_learn(src, client);
        // DHCP client -> server: set BOOTP broadcast flag so replies are broadcast
        size_t ihl = (size_t)(f[14] & 0x0f) * 4;
        size_t udp = 14 + ihl;
        if (f[14 + 9] == 17 && q->len >= udp + 8 + 12) {
            uint16_t sport = ((uint16_t)f[udp] << 8) | f[udp + 1];
            uint16_t dport = ((uint16_t)f[udp + 2] << 8) | f[udp + 3];
            size_t bootp = udp + 8;
            if (sport == 68 && dport == 67 && f[bootp] == 1) {
                f[bootp + 10] |= 0x80;          // flags: broadcast
                f[udp + 6] = 0; f[udp + 7] = 0; // UDP checksum not used
            }
        }
    }
}

static IRAM_ATTR err_t sta_nat_linkoutput(netif_linkoutput_fn orig, struct netif *netif, struct pbuf *p) {
    if (sta_hw_mac_valid && p != NULL && p->tot_len >= 14) {
        uint8_t src[6];
        pbuf_copy_partial(p, src, 6, 6);
        // Frames sourced by the bridge itself already carry the STA MAC; everything
        // else comes from a wired client. Never modify the shared pbuf (it is also
        // being sent out of the Ethernet port): rewrite a private copy.
        if (memcmp(src, sta_hw_mac, 6) != 0 && !(src[0] & 1)) {
            struct pbuf *q = pbuf_alloc(PBUF_RAW, p->tot_len, PBUF_RAM);
            if (q != NULL) {
                if (q->len == q->tot_len && pbuf_copy(q, p) == ERR_OK) {
                    sta_nat_tx_rewrite(q);
                    err_t r = orig(netif, q);
                    pbuf_free(q);
                    return r;
                }
                pbuf_free(q);
            }
        }
    }
    return orig(netif, p);
}

// Per-client traffic statistics for AP clients
static client_stats_entry_t client_stats[CLIENT_STATS_MAX];

static IRAM_ATTR client_stats_entry_t* find_client_stats(const uint8_t *mac) {
    for (int i = 0; i < CLIENT_STATS_MAX; i++) {
        if (client_stats[i].active && memcmp(client_stats[i].mac, mac, 6) == 0) {
            return &client_stats[i];
        }
    }
    return NULL;
}

void client_stats_on_connect(const uint8_t *mac) {
    client_stats_entry_t *existing = find_client_stats(mac);
    if (existing) {
        existing->connected = 1;
        return;
    }
    int free_slot = -1;
    int disconnected_slot = -1;
    for (int i = 0; i < CLIENT_STATS_MAX; i++) {
        if (!client_stats[i].active) {
            free_slot = i;
            break;
        } else if (!client_stats[i].connected && disconnected_slot < 0) {
            disconnected_slot = i;
        }
    }
    int slot = (free_slot >= 0) ? free_slot : disconnected_slot;
    if (slot >= 0) {
        memcpy(client_stats[slot].mac, mac, 6);
        client_stats[slot].bytes_sent = 0;
        client_stats[slot].bytes_received = 0;
        client_stats[slot].packets_sent = 0;
        client_stats[slot].packets_received = 0;
        client_stats[slot].active = 1;
        client_stats[slot].connected = 1;
    }
}

void client_stats_on_disconnect(const uint8_t *mac) {
    client_stats_entry_t *entry = find_client_stats(mac);
    if (entry) {
        entry->connected = 0;
    }
}

int client_stats_get_all(client_stats_entry_t *out, int max_entries) {
    int count = 0;
    for (int i = 0; i < CLIENT_STATS_MAX && count < max_entries; i++) {
        if (client_stats[i].active) {
            memcpy(&out[count], &client_stats[i], sizeof(client_stats_entry_t));
            count++;
        }
    }
    return count;
}

void client_stats_reset_all(void) {
    for (int i = 0; i < CLIENT_STATS_MAX; i++) {
        if (client_stats[i].active) {
            client_stats[i].bytes_sent = 0;
            client_stats[i].bytes_received = 0;
            client_stats[i].packets_sent = 0;
            client_stats[i].packets_received = 0;
        }
    }
}

void format_bytes_human(uint64_t bytes, char *buf, size_t len) {
    if (bytes >= 1073741824ULL)
        snprintf(buf, len, "%.1f GB", (double)bytes / 1073741824.0);
    else if (bytes >= 1048576ULL)
        snprintf(buf, len, "%.1f MB", (double)bytes / 1048576.0);
    else if (bytes >= 1024ULL)
        snprintf(buf, len, "%.1f KB", (double)bytes / 1024.0);
    else
        snprintf(buf, len, "%" PRIu64 " B", bytes);
}

// ETH port input hook: count received bytes, PCAP capture
static IRAM_ATTR err_t netif_input_hook(struct pbuf *p, struct netif *netif) {
    // PCAP capture (ETH interface)
    if (pcap_should_capture(false, false)) {
        pcap_capture_packet(p);
    }

    // Count received bytes and toggle LED
    if (netif == sta_netif && p != NULL) {
        sta_bytes_received += p->tot_len;
        if (led_gpio >= 0 && ap_connect) {
            led_toggle ^= 1;
            gpio_set_level(led_gpio, led_toggle ^ led_lowactive);
        }
    }

    if (original_netif_input != NULL) {
        return original_netif_input(p, netif);
    }
    return ERR_VAL;
}

// ETH port output hook: count sent bytes, PCAP capture, filter local-destined frames
static IRAM_ATTR err_t netif_linkoutput_hook(struct netif *netif, struct pbuf *p) {
    // Drop unicast frames destined for the bridge itself — these should not
    // be forwarded out the ETH port (the bridge consumes them locally).
    if (p != NULL && p->len >= 14 && is_local_unicast((const uint8_t *)p->payload)) {
        return ERR_OK;
    }

    // PCAP capture (ETH interface)
    if (pcap_should_capture(false, false)) {
        pcap_capture_packet(p);
    }

    // Count sent bytes and toggle LED
    if (netif == sta_netif && p != NULL) {
        sta_bytes_sent += p->tot_len;
        if (led_gpio >= 0 && ap_connect) {
            led_toggle ^= 1;
            gpio_set_level(led_gpio, led_toggle ^ led_lowactive);
        }
    }

    if (original_netif_linkoutput != NULL) {
        return original_netif_linkoutput(netif, p);
    }
    return ERR_IF;
}

void init_byte_counter(void) {
    if (eth_port_netif != NULL && original_netif_input == NULL) {
        extern struct netif *esp_netif_get_netif_impl(esp_netif_t *esp_netif);
        sta_netif = esp_netif_get_netif_impl(eth_port_netif);
        if (sta_netif != NULL) {
            original_netif_input = sta_netif->input;
            sta_netif->input = netif_input_hook;
            original_netif_linkoutput = sta_netif->linkoutput;
            sta_netif->linkoutput = netif_linkoutput_hook;
            ESP_LOGI(TAG, "Byte counter initialized for ETH interface");
        }
    }
    // Cache bridge MAC for local-destination filtering
    if (br_netif != NULL && !bridge_mac_valid) {
        if (esp_netif_get_mac(br_netif, bridge_mac) == ESP_OK) {
            bridge_mac_valid = true;
            ESP_LOGI(TAG, "Bridge MAC cached: %02x:%02x:%02x:%02x:%02x:%02x",
                     bridge_mac[0], bridge_mac[1], bridge_mac[2],
                     bridge_mac[3], bridge_mac[4], bridge_mac[5]);
        }
    }
}

uint64_t get_sta_bytes_sent(void) {
    return sta_bytes_sent;
}

uint64_t get_sta_bytes_received(void) {
    return sta_bytes_received;
}

void reset_sta_byte_counts(void) {
    sta_bytes_sent = 0;
    sta_bytes_received = 0;
}

void resync_connect_count(void) {
    wifi_sta_list_t sta_list;
    if (esp_wifi_ap_get_sta_list(&sta_list) == ESP_OK) {
        connect_count = sta_list.num;
    }
}

// Uptime functions
uint32_t get_uptime_seconds(void) {
    return (uint32_t)(esp_timer_get_time() / 1000000ULL);
}

void format_uptime(uint32_t seconds, char *buf, size_t buf_len) {
    uint32_t days = seconds / 86400;
    uint32_t hours = (seconds % 86400) / 3600;
    uint32_t mins = (seconds % 3600) / 60;
    uint32_t secs = seconds % 60;

    if (days > 0) {
        snprintf(buf, buf_len, "%lud %02lu:%02lu:%02lu",
                 (unsigned long)days, (unsigned long)hours,
                 (unsigned long)mins, (unsigned long)secs);
    } else {
        snprintf(buf, buf_len, "%02lu:%02lu:%02lu",
                 (unsigned long)hours, (unsigned long)mins, (unsigned long)secs);
    }
}

void format_boot_time(char *buf, size_t buf_len) {
    time_t now;
    time(&now);
    if (now < 100000) {
        snprintf(buf, buf_len, "unknown");
        return;
    }
    time_t boot_time = now - (time_t)get_uptime_seconds();
    struct tm timeinfo;
    localtime_r(&boot_time, &timeinfo);
    snprintf(buf, buf_len, "%04d-%02d-%02d %02d:%02d:%02d",
             timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
             timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec);
}

// AP port input hook: per-client stats, PCAP capture
static IRAM_ATTR err_t ap_netif_input_hook(struct pbuf *p, struct netif *netif) {
    if (wifi_sta_mode) {
        sta_nat_rx(p);
    }

    // Per-client byte counting: source MAC = client
    if (p != NULL && p->len >= 14) {
        const uint8_t *src_mac = ((const uint8_t *)p->payload) + 6;
        client_stats_entry_t *entry = find_client_stats(src_mac);
        if (entry) {
            entry->bytes_received += p->tot_len;
            entry->packets_received++;
        }
    }

    // PCAP capture (AP interface)
    if (pcap_should_capture(false, true)) {
        pcap_capture_packet(p);
    }

    if (original_ap_netif_input != NULL) {
        return original_ap_netif_input(p, netif);
    }
    return ERR_VAL;
}

// AP port output hook: per-client stats, PCAP capture, filter local-destined frames
static IRAM_ATTR err_t ap_netif_linkoutput_hook(struct netif *netif, struct pbuf *p) {
    // Drop unicast frames destined for the bridge itself — these should not
    // be forwarded out the AP port (the bridge consumes them locally).
    if (p != NULL && p->len >= 14 && is_local_unicast((const uint8_t *)p->payload)) {
        return ERR_OK;
    }

    // Per-client byte counting: dest MAC = client
    if (p != NULL && p->len >= 14) {
        const uint8_t *dst_mac = (const uint8_t *)p->payload;
        client_stats_entry_t *entry = find_client_stats(dst_mac);
        if (entry) {
            entry->bytes_sent += p->tot_len;
            entry->packets_sent++;
        }
    }

    // PCAP capture (AP interface)
    if (pcap_should_capture(false, true)) {
        pcap_capture_packet(p);
    }

    if (original_ap_netif_linkoutput != NULL) {
        if (wifi_sta_mode) {
            return sta_nat_linkoutput(original_ap_netif_linkoutput, netif, p);
        }
        return original_ap_netif_linkoutput(netif, p);
    }
    return ERR_IF;
}

void init_ap_netif_hooks(void) {
    if (wifi_sta_mode && !sta_hw_mac_valid) {
        if (esp_read_mac(sta_hw_mac, ESP_MAC_WIFI_STA) == ESP_OK) {
            sta_hw_mac_valid = true;
        }
    }
    if (wifi_port_netif != NULL && original_ap_netif_input == NULL) {
        extern struct netif *esp_netif_get_netif_impl(esp_netif_t *esp_netif);
        ap_netif = esp_netif_get_netif_impl(wifi_port_netif);

        if (ap_netif != NULL) {
            original_ap_netif_input = ap_netif->input;
            ap_netif->input = ap_netif_input_hook;

            original_ap_netif_linkoutput = ap_netif->linkoutput;
            ap_netif->linkoutput = ap_netif_linkoutput_hook;

            ESP_LOGI(TAG, "AP netif hooks initialized");
        }
    }
    // Cache AP MAC for local-destination filtering
    if (wifi_port_netif != NULL && !ap_mac_cached_valid) {
        if (esp_netif_get_mac(wifi_port_netif, ap_mac_cached) == ESP_OK) {
            ap_mac_cached_valid = true;
            ESP_LOGI(TAG, "AP MAC cached: %02x:%02x:%02x:%02x:%02x:%02x",
                     ap_mac_cached[0], ap_mac_cached[1], ap_mac_cached[2],
                     ap_mac_cached[3], ap_mac_cached[4], ap_mac_cached[5]);
        }
    }
}
