/* ESP32 Ethernet-WiFi L2 Bridge - Main application
 *
 * Entry point, global variable definitions, Ethernet/WiFi initialization,
 * bridge setup, event handlers, LED status thread, and console REPL.
 *
 * Modular source files:
 *   netif_hooks.c   - Network interface hooks (byte counting, PCAP)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>
#include <pthread.h>
#include "esp_system.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_console.h"
#include "esp_vfs_dev.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "linenoise/linenoise.h"
#include "argtable3/argtable3.h"
#include "esp_vfs_fat.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_ota_ops.h"

#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_eth.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_br_glue.h"

#if defined(CONFIG_ETH_UPLINK_W5500)
#include "driver/spi_master.h"
#include "esp_eth_mac_spi.h"
#include "w5500_spi_driver.h"
#endif

#include "lwip/opt.h"
#include "lwip/err.h"
#include "lwip/sys.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include "freertos/semphr.h"
#include "dhcpserver/dhcpserver.h"

#include "cmd_system.h"
#include "cmd_router.h"
#include <esp_http_server.h>

#include "router_globals.h"
#include "lwip/ip_addr.h"
#include "esp_sntp.h"
#include "pcap_capture.h"
#include "mdns_responder.h"
#include "remote_console.h"
#include "syslog_client.h"

#include "power_cycle_reset.h"

// Byte counting variables
uint64_t sta_bytes_sent = 0;
uint64_t sta_bytes_received = 0;

// AP SSID hidden (0 = visible, 1 = hidden)
uint8_t ap_ssid_hidden = 0;

// AP auth mode (0 = WPA2/WPA3, 1 = WPA2 only, 2 = WPA3 only)
uint8_t ap_authmode = 0;

// AP WiFi channel (0 = auto/1, 1-13 = fixed channel)
uint8_t ap_channel = 0;

// WiFi regulatory country code ("01" = world-safe default)
char wifi_country_code[3] = "01";  // overwritten from NVS / DEFAULT_WIFI_COUNTRY in app_main

/* FreeRTOS event group to signal when we are connected */
static EventGroupHandle_t wifi_event_group;
const int WIFI_CONNECTED_BIT = BIT0;

/* Global vars */
uint16_t connect_count = 0;
bool ap_connect = false;
bool has_static_ip = false;
int led_gpio = -1;
uint8_t led_lowactive = 0;
uint8_t led_toggle = 0;

uint32_t my_ip;

esp_netif_t *br_netif = NULL;       // Bridge virtual interface (management IP)
esp_netif_t *eth_port_netif = NULL;  // ETH physical port (no IP)
esp_netif_t *wifi_port_netif = NULL; // WiFi AP physical port (no IP)
esp_eth_handle_t eth_handle = NULL;
bool ap_disabled = false;

// STA mode (ETH <-> upstream WiFi bridged via MAC-NAT, see netif_hooks.c)
bool  wifi_sta_mode = false;
char *sta_ssid = NULL;
char *sta_passwd = NULL;
static bool eth_link_up = false;
static bool sta_assoc = false;

#include "http_server.h"

static const char *TAG = "ESP32 Bridge";

/* Console command history on FATFS */
#if CONFIG_STORE_HISTORY

#define MOUNT_PATH "/data"
#define HISTORY_PATH MOUNT_PATH "/history.txt"

static void initialize_filesystem(void)
{
    static wl_handle_t wl_handle;
    const esp_vfs_fat_mount_config_t mount_config = {
            .max_files = 4,
            .format_if_mount_failed = true
    };
    esp_err_t err = esp_vfs_fat_spiflash_mount_rw_wl(MOUNT_PATH, "storage", &mount_config, &wl_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount FATFS (%s)", esp_err_to_name(err));
        return;
    }
}
#endif // CONFIG_STORE_HISTORY

static void initialize_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK( nvs_flash_erase() );
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void initialize_console(void)
{
    /* Disable buffering on stdin */
    setvbuf(stdin, NULL, _IONBF, 0);

#if CONFIG_ESP_CONSOLE_UART_DEFAULT || CONFIG_ESP_CONSOLE_UART_CUSTOM
    fflush(stdout);
    fsync(fileno(stdout));

    uart_vfs_dev_port_set_rx_line_endings(0, ESP_LINE_ENDINGS_CR);
    uart_vfs_dev_port_set_tx_line_endings(0, ESP_LINE_ENDINGS_CRLF);

    const uart_config_t uart_config = {
            .baud_rate = CONFIG_ESP_CONSOLE_UART_BAUDRATE,
            .data_bits = UART_DATA_8_BITS,
            .parity = UART_PARITY_DISABLE,
            .stop_bits = UART_STOP_BITS_1,
            .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_ERROR_CHECK( uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM,
            256, 0, 0, NULL, 0) );
    ESP_ERROR_CHECK( uart_param_config(CONFIG_ESP_CONSOLE_UART_NUM, &uart_config) );

    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
#endif

#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    fcntl(fileno(stdout), F_SETFL, O_NONBLOCK);
    fcntl(fileno(stdin), F_SETFL, O_NONBLOCK);

    usb_serial_jtag_vfs_set_rx_line_endings(ESP_LINE_ENDINGS_CR);
    usb_serial_jtag_vfs_set_tx_line_endings(ESP_LINE_ENDINGS_CRLF);
    usb_serial_jtag_driver_config_t usb_serial_jtag_config = {
        .tx_buffer_size = 256,
        .rx_buffer_size = 256,
    };
    usb_serial_jtag_driver_install(&usb_serial_jtag_config);
    usb_serial_jtag_vfs_use_driver();
#endif

    esp_console_config_t console_config = {
            .max_cmdline_args = 32,
            .max_cmdline_length = 256,
#if CONFIG_LOG_COLORS
            .hint_color = atoi(LOG_COLOR_CYAN)
#endif
    };
    ESP_ERROR_CHECK( esp_console_init(&console_config) );

    linenoiseSetMultiLine(1);
    linenoiseSetCompletionCallback(&esp_console_get_completion);
    linenoiseSetHintsCallback((linenoiseHintsCallback*) &esp_console_get_hint);
    linenoiseHistorySetMaxLen(100);

#if CONFIG_STORE_HISTORY
    linenoiseHistoryLoad(HISTORY_PATH);
#endif
}

void * led_status_thread(void * p)
{
    bool led_enabled = (led_gpio >= 0);
    if (led_enabled) {
        ESP_LOGI(TAG, "LED status on GPIO %d%s", led_gpio, led_lowactive ? " (low-active)" : "");
        gpio_reset_pin(led_gpio);
        gpio_set_direction(led_gpio, GPIO_MODE_OUTPUT);
    } else {
        ESP_LOGI(TAG, "LED status disabled (no GPIO configured)");
    }

    while (true)
    {
        // LED status: OFF=disconnected, ON=connected (packet hooks flicker it off)
        if (led_enabled) {
            gpio_set_level(led_gpio, ap_connect ^ led_lowactive);
        }

        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

/* esp_netif_br_glue_add_wifi_port() only accepts a WiFi *AP* netif ("interface is not
 * WiFi AP"), so in STA mode the STA port is added to the lwIP bridge directly. */
extern struct netif *esp_netif_get_netif_impl(esp_netif_t *esp_netif);
// lwIP bridgeif API (netif/bridgeif.h is not reachable from this component's include path)
extern err_t bridgeif_add_port(struct netif *bridgeif, struct netif *portif);

typedef struct {
    struct netif *bridge;
    struct netif *port;
    err_t err;
    SemaphoreHandle_t done;
} br_add_port_ctx_t;

static br_add_port_ctx_t br_ctx;   // static: a timed-out callback may still run later

static void br_add_port_cb(void *arg)   // runs on the tcpip thread
{
    br_add_port_ctx_t *ctx = (br_add_port_ctx_t *)arg;
    // The lwIP bridge netif is only initialised (bridgeif_init) when the glue starts
    // it, i.e. at the first Ethernet link-up; bridgeif_add_port() asserts before that.
    ctx->err = (ctx->bridge->state == NULL) ? ERR_INPROGRESS
                                            : bridgeif_add_port(ctx->bridge, ctx->port);
    xSemaphoreGive(ctx->done);
}

/* Boot-loop guard: "sta_pending" is set before the STA is started and cleared once the
 * STA port is in the bridge (or after 60 s of uptime). If the flag is still set at the
 * next boot, the previous STA start crashed and the device reverts to AP mode. */
static void sta_pending_clear(void)
{
    set_config_param_int("sta_pending", 0);
}

static void sta_pending_timer_cb(void *arg)
{
    sta_pending_clear();
}

static void revert_to_ap_and_restart(const char *why)
{
    ESP_LOGE(TAG, "STA mode failed (%s) - reverting to AP mode and restarting", why);
    set_config_param_int("wifi_mode", 0);
    sta_pending_clear();
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_restart();
}

static void bridge_sta_port_task(void *arg)
{
    br_ctx.bridge = esp_netif_get_netif_impl(br_netif);
    br_ctx.port   = esp_netif_get_netif_impl(wifi_port_netif);
    br_ctx.done   = xSemaphoreCreateBinary();
    if (br_ctx.bridge == NULL || br_ctx.port == NULL || br_ctx.done == NULL) {
        revert_to_ap_and_restart("missing lwIP netif for bridge or STA");
    }

    bool waiting_logged = false;
    for (;;) {
        br_ctx.err = ERR_VAL;
        if (tcpip_callback(br_add_port_cb, &br_ctx) != ERR_OK ||
            xSemaphoreTake(br_ctx.done, pdMS_TO_TICKS(3000)) != pdTRUE) {
            ESP_LOGW(TAG, "STA bridge port: tcpip callback not completed, retrying");
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }
        if (br_ctx.err == ERR_OK) {
            ESP_LOGI(TAG, "WiFi STA added to the bridge");
            sta_pending_clear();
            // Install hooks only now: bridgeif_add_port() replaced the port's input
            // function, and the MAC-NAT hook must wrap the bridge's input.
            init_ap_netif_hooks();
            break;
        }
        if (br_ctx.err == ERR_INPROGRESS) {
            if (!waiting_logged) {
                ESP_LOGI(TAG, "STA bridge port: waiting for the bridge to start (Ethernet link-up)");
                waiting_logged = true;
            }
            vTaskDelay(pdMS_TO_TICKS(250));
            continue;
        }
        ESP_LOGE(TAG, "bridgeif_add_port(STA) failed: err %d", (int)br_ctx.err);
        revert_to_ap_and_restart("bridgeif_add_port failed");
    }
    vTaskDelete(NULL);
}

/* In STA mode "connected" needs both the wired link and the upstream association */
static void update_connect_state(void)
{
    if (!wifi_sta_mode) return;
    ap_connect = eth_link_up && sta_assoc;
    if (ap_connect) xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
    else            xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
}

/* Event handlers */

static void eth_event_handler(void* arg, esp_event_base_t event_base,
                               int32_t event_id, void* event_data)
{
    if (event_base == ETH_EVENT) {
        if (event_id == ETHERNET_EVENT_CONNECTED) {
            ESP_LOGI(TAG, "Ethernet link up");
            eth_link_up = true;
            update_connect_state();
            // bridgeif_init() in lwIP hardcodes netif->hostname = "lwip"; override it here
            // after the bridge netif is fully initialized, before DHCP sends DISCOVER
            esp_netif_set_hostname(br_netif, hostname);
            // For static IP (including DHCP server mode), no IP_EVENT_ETH_GOT_IP fires
            if (has_static_ip) {
                mdns_responder_set_ip(esp_ip4addr_aton(static_ip));
                if (dhcps_enabled) {
                    // BR_DHCPS preset has get_ip_event=0 so no IP_EVENT fires — activate here
                    ap_connect = true;
                    init_byte_counter();
                    syslog_notify_connected();
                    xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
                    ESP_LOGI(TAG, "Bridge DHCP server active at %s", static_ip);
                }
            }
        } else if (event_id == ETHERNET_EVENT_DISCONNECTED) {
            ESP_LOGI(TAG, "Ethernet link down");
            eth_link_up = false;
            ap_connect = false;
            xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
        } else if (event_id == ETHERNET_EVENT_START) {
            ESP_LOGI(TAG, "Ethernet started");
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_ETH_GOT_IP) {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*) event_data;
        ESP_LOGI(TAG, "Bridge got ip:" IPSTR, IP2STR(&event->ip_info.ip));
        ap_connect = true;
        my_ip = event->ip_info.ip.addr;

        init_byte_counter();
        syslog_notify_connected();
        mdns_responder_set_ip(event->ip_info.ip.addr);

        /* Start SNTP if not already running */
        if (esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_RESET) {
            esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
            esp_sntp_setservername(0, "pool.ntp.org");
            esp_sntp_init();
            ESP_LOGI(TAG, "SNTP started");
        }

        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_ap_event_handler(void* arg, esp_event_base_t event_base,
                                   int32_t event_id, void* event_data)
{
    if (event_id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "AP started");
        init_ap_netif_hooks();
    } else if (event_id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t* event = (wifi_event_ap_staconnected_t*) event_data;
        connect_count++;
        client_stats_on_connect(event->mac);
        ESP_LOGI(TAG, "Client connected: %02X:%02X:%02X:%02X:%02X:%02X - %d total",
                 event->mac[0], event->mac[1], event->mac[2],
                 event->mac[3], event->mac[4], event->mac[5],
                 connect_count);
    } else if (event_id == WIFI_EVENT_STA_START) {
        ESP_LOGI(TAG, "STA started");
        // STA mode: hooks (PCAP + MAC-NAT) are installed by bridge_sta_port_task once the
        // STA is a bridge port; installing them now would be overwritten by bridgeif_add_port().
        if (sta_ssid && sta_ssid[0]) esp_wifi_connect();
    } else if (event_id == WIFI_EVENT_STA_CONNECTED) {
        ESP_LOGI(TAG, "STA associated with upstream AP");
        sta_assoc = true;
        update_connect_state();
    } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "STA disconnected from upstream AP, retrying");
        sta_assoc = false;
        update_connect_state();
        if (sta_ssid && sta_ssid[0]) esp_wifi_connect();
    } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
        wifi_event_ap_stadisconnected_t* event = (wifi_event_ap_stadisconnected_t*) event_data;
        connect_count--;
        client_stats_on_disconnect(event->mac);
        ESP_LOGI(TAG, "Client disconnected: %02X:%02X:%02X:%02X:%02X:%02X - %d remain",
                 event->mac[0], event->mac[1], event->mac[2],
                 event->mac[3], event->mac[4], event->mac[5],
                 connect_count);
    }
}

const int CONNECTED_BIT = BIT0;

void ap_set_enabled(bool enabled)
{
    if (wifi_sta_mode) {
        ESP_LOGW(TAG, "AP enable/disable is not available in STA mode");
        return;
    }
    if (enabled) {
        esp_wifi_start();
    } else {
        connect_count = 0;
        esp_wifi_stop();
    }
    ap_disabled = !enabled;
    set_config_param_int("ap_disabled", ap_disabled ? 1 : 0);
    ESP_LOGI(TAG, "AP interface %s", enabled ? "enabled" : "disabled");
}

static wifi_auth_mode_t get_ap_authmode(void)
{
    switch (ap_authmode) {
        case 1: return WIFI_AUTH_WPA2_PSK;
        case 2: return WIFI_AUTH_WPA3_PSK;
        default: return WIFI_AUTH_WPA2_WPA3_PSK;
    }
}

static void dhcps_configure(esp_netif_t *netif, const esp_netif_ip_info_t *ip_info)
{
    // Lease time in LWIP units (CONFIG_LWIP_DHCPS_LEASE_UNIT seconds each)
    uint32_t lease_raw = (dhcps_lease_min * 60) / CONFIG_LWIP_DHCPS_LEASE_UNIT;
    if (lease_raw == 0) lease_raw = 120;
    esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET,
                           ESP_NETIF_IP_ADDRESS_LEASE_TIME,
                           &lease_raw, sizeof(lease_raw));

    if (dhcps_start_ip && *dhcps_start_ip && dhcps_end_ip && *dhcps_end_ip) {
        dhcps_lease_t lease = {
            .enable   = true,
            .start_ip = { .addr = esp_ip4addr_aton(dhcps_start_ip) },
            .end_ip   = { .addr = esp_ip4addr_aton(dhcps_end_ip)   },
        };
        esp_err_t err = esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET,
                                               ESP_NETIF_REQUESTED_IP_ADDRESS,
                                               &lease, sizeof(lease));
        if (err != ESP_OK)
            ESP_LOGW(TAG, "DHCP pool range rejected (%s), using defaults", esp_err_to_name(err));
    }

    esp_netif_dns_info_t dns_info = {};
    dns_info.ip.type = ESP_IPADDR_TYPE_V4;
    dns_info.ip.u_addr.ip4.addr = (dhcps_dns_ip && *dhcps_dns_ip)
                                    ? esp_ip4addr_aton(dhcps_dns_ip)
                                    : ip_info->ip.addr;
    esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns_info);
}

void bridge_init(const char* static_ip, const char* subnet_mask, const char* gateway_addr,
                 const uint8_t* ap_mac, const char* ap_ssid, const char* ap_passwd)
{
    wifi_event_group = xEventGroupCreate();

    if (wifi_sta_mode && dhcps_enabled) {
        ESP_LOGW(TAG, "DHCP server is not supported in STA mode - disabled");
        dhcps_enabled = false;
    }

    esp_netif_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    // --- Ethernet driver ---
#if defined(CONFIG_ETH_UPLINK_W5500)
    // W5500 SPI Ethernet (ESP32-C3)
    gpio_install_isr_service(0);

    spi_bus_config_t buscfg = {
        .miso_io_num   = CONFIG_ETH_SPI_MISO_GPIO,
        .mosi_io_num   = CONFIG_ETH_SPI_MOSI_GPIO,
        .sclk_io_num   = CONFIG_ETH_SPI_SCLK_GPIO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(CONFIG_ETH_SPI_HOST, &buscfg, SPI_DMA_CH_AUTO));

    spi_device_interface_config_t devcfg = {
        .command_bits  = 16,
        .address_bits  = 8,
        .mode          = 0,
        .spics_io_num  = CONFIG_ETH_SPI_CS_GPIO,
        .queue_size    = 4,
    };

    int spi_mhz = CONFIG_ETH_SPI_CLOCK_MHZ;
    get_config_param_int("spi_clk_mhz", &spi_mhz);
    if (spi_mhz < 1 || spi_mhz > 80) spi_mhz = CONFIG_ETH_SPI_CLOCK_MHZ;
    devcfg.clock_speed_hz = spi_mhz * 1000 * 1000;
    ESP_LOGI(TAG, "W5500 SPI clock %d MHz", spi_mhz);

    eth_w5500_config_t w5500_config = ETH_W5500_DEFAULT_CONFIG(CONFIG_ETH_SPI_HOST, &devcfg);
    w5500_config.int_gpio_num = CONFIG_ETH_SPI_INT_GPIO;
#if CONFIG_ETH_SPI_INT_GPIO < 0
    // No INT line wired: the driver requires poll_period_ms > 0 in this case
    w5500_config.poll_period_ms = CONFIG_ETH_SPI_POLL_MS;
#endif
    w5500_spi_driver_config(&w5500_config.custom_spi_driver, &w5500_config);

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    // Run above lwIP (18) so W5500 INT wakeup preempts tcpip_thread immediately
    mac_config.rx_task_prio = 19;
    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&w5500_config, &mac_config);

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.reset_gpio_num = CONFIG_ETH_SPI_RST_GPIO;   // W5500 RST line (-1: software reset only)
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_config);

#elif defined(CONFIG_ETH_UPLINK_EMAC)
    // Internal EMAC + LAN8720 (WT32-ETH01)
#if CONFIG_ETH_PHY_POWER_GPIO >= 0
    gpio_config_t phy_power_cfg = {
        .pin_bit_mask = (1ULL << CONFIG_ETH_PHY_POWER_GPIO),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&phy_power_cfg);
    gpio_set_level(CONFIG_ETH_PHY_POWER_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(20));
#endif

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_config.smi_gpio.mdc_num = CONFIG_ETH_MDC_GPIO;
    emac_config.smi_gpio.mdio_num = CONFIG_ETH_MDIO_GPIO;
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = CONFIG_ETH_PHY_ADDR;
    phy_config.reset_gpio_num = -1;
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_config);
#else
#error "No Ethernet driver selected. Set CONFIG_ETH_UPLINK_W5500 or CONFIG_ETH_UPLINK_EMAC in sdkconfig."
#endif  // ETH_UPLINK_TYPE

    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &eth_handle));

#if defined(CONFIG_ETH_UPLINK_W5500)
    // W5500 lacks a factory MAC — derive one from the chip's base MAC
    {
        uint8_t w5500_mac[6];
        ESP_ERROR_CHECK(esp_read_mac(w5500_mac, ESP_MAC_ETH));
        ESP_ERROR_CHECK(esp_eth_ioctl(eth_handle, ETH_CMD_S_MAC_ADDR, w5500_mac));
        ESP_LOGI(TAG, "W5500 MAC: %02x:%02x:%02x:%02x:%02x:%02x",
                 w5500_mac[0], w5500_mac[1], w5500_mac[2],
                 w5500_mac[3], w5500_mac[4], w5500_mac[5]);
    }
#endif

    // --- ETH port netif (no IP, bridge port) ---
    esp_netif_inherent_config_t eth_netif_config = ESP_NETIF_INHERENT_DEFAULT_ETH();
    eth_netif_config.flags = 0;  // Must be zero for bridge port
    eth_netif_config.if_key = "ETH_0";
    eth_netif_config.if_desc = "eth0";
    eth_netif_config.route_prio = 50;
    esp_netif_config_t netif_cfg = {
        .base = &eth_netif_config,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_ETH
    };
    eth_port_netif = esp_netif_new(&netif_cfg);
    ESP_ERROR_CHECK(esp_netif_attach(eth_port_netif, esp_eth_new_netif_glue(eth_handle)));

    // --- WiFi AP init ---
    wifi_init_config_t wifi_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wifi_cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));

    if (wifi_sta_mode) {
        // --- WiFi STA uplink: bridge port; MAC-NAT is done in netif_hooks.c ---
        wifi_config_t sta_config = { 0 };
        strlcpy((char*)sta_config.sta.ssid, sta_ssid ? sta_ssid : "", sizeof(sta_config.sta.ssid));
        strlcpy((char*)sta_config.sta.password, sta_passwd ? sta_passwd : "", sizeof(sta_config.sta.password));
        sta_config.sta.threshold.authmode = (sta_passwd && sta_passwd[0]) ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;
        sta_config.sta.pmf_cfg.capable = true;
        sta_config.sta.pmf_cfg.required = false;

        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));

        esp_netif_inherent_config_t wifi_netif_config = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
        wifi_netif_config.flags = ESP_NETIF_FLAG_AUTOUP;
        wifi_netif_config.ip_info = NULL;  // No IP on physical port
        wifi_port_netif = esp_netif_create_wifi(WIFI_IF_STA, &wifi_netif_config);
        ESP_ERROR_CHECK(esp_wifi_set_default_wifi_sta_handlers());
    } else {
        wifi_config_t ap_config = {
            .ap = {
                .channel = ap_channel ? ap_channel : 1,
                .authmode = get_ap_authmode(),
                .ssid_hidden = ap_ssid_hidden,
                .max_connection = AP_MAX_CONNECTIONS,
                .beacon_interval = 100,
            }
        };
        strlcpy((char*)ap_config.ap.ssid, ap_ssid, sizeof(ap_config.ap.ssid));
        if (strlen(ap_passwd) < 8) {
            ap_config.ap.authmode = WIFI_AUTH_OPEN;
        } else {
            strlcpy((char*)ap_config.ap.password, ap_passwd, sizeof(ap_config.ap.password));
        }

        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
        ESP_ERROR_CHECK(esp_wifi_set_config(ESP_IF_WIFI_AP, &ap_config));
        if (ap_mac != NULL) {
            ESP_ERROR_CHECK(esp_wifi_set_mac(ESP_IF_WIFI_AP, ap_mac));
        }

        // --- WiFi AP port netif (no IP, bridge port) ---
        esp_netif_inherent_config_t wifi_netif_config = ESP_NETIF_INHERENT_DEFAULT_WIFI_AP();
        wifi_netif_config.flags = ESP_NETIF_FLAG_AUTOUP;
        wifi_netif_config.ip_info = NULL;  // No IP on physical port
        wifi_port_netif = esp_netif_create_wifi(WIFI_IF_AP, &wifi_netif_config);
        ESP_ERROR_CHECK(esp_wifi_set_default_wifi_ap_handlers());
    }

    // --- Bridge netif (management IP via DHCP client, static, or DHCP server) ---
    bool use_dhcps = (dhcps_enabled && strlen(static_ip) > 0 && strlen(subnet_mask) > 0);
    if (dhcps_enabled && !use_dhcps)
        ESP_LOGW(TAG, "DHCP server disabled: requires static IP and subnet mask");

    // DHCP server handle is only allocated when ESP_NETIF_DHCP_SERVER flag is set at creation
    esp_netif_inherent_config_t br_config = use_dhcps
        ? (esp_netif_inherent_config_t)ESP_NETIF_INHERENT_DEFAULT_BR_DHCPS()
        : (esp_netif_inherent_config_t)ESP_NETIF_INHERENT_DEFAULT_BR();
    br_config.ip_info = NULL;  // override preset default; IP set explicitly below

    bridgeif_config_t bridgeif_config = {
        .max_fdb_dyn_entries = CONFIG_BRIDGE_FDB_MAX_ENTRIES,
        .max_fdb_sta_entries = 2,
        .max_ports = 2  // ETH + WiFi AP
    };
    br_config.bridge_info = &bridgeif_config;

    // Set bridge MAC to ETH MAC (STA mode: the WiFi STA MAC, so the bridge and the
    // MAC-NAT present one identity to the upstream network)
    uint8_t eth_mac_addr[6];
    ESP_ERROR_CHECK(esp_read_mac(eth_mac_addr, wifi_sta_mode ? ESP_MAC_WIFI_STA : ESP_MAC_ETH));
    memcpy(br_config.mac, eth_mac_addr, 6);

    esp_netif_config_t br_netif_cfg = {
        .base = &br_config,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_BR,
    };
    br_netif = esp_netif_new(&br_netif_cfg);

    // Stop whichever DHCP service is default-active before attach / IP config
    if (use_dhcps) esp_netif_dhcps_stop(br_netif);
    else           esp_netif_dhcpc_stop(br_netif);

    // Bridge glue: attach ports (this creates the lwIP bridge netif internally)
    esp_netif_br_glue_handle_t br_glue = esp_netif_br_glue_new();
    ESP_ERROR_CHECK(esp_netif_br_glue_add_port(br_glue, eth_port_netif));
    if (!wifi_sta_mode) {
        ESP_ERROR_CHECK(esp_netif_br_glue_add_wifi_port(br_glue, wifi_port_netif));
    }
    ESP_ERROR_CHECK(esp_netif_attach(br_netif, br_glue));

    if (wifi_sta_mode) {
        // The STA port is added from a task once the bridge netif has been started
        xTaskCreate(bridge_sta_port_task, "br_sta_port", 4096, NULL, 5, NULL);
    }

    // Set hostname after attach — lwip_netif is now valid
    esp_netif_set_hostname(br_netif, hostname);
    esp_netif_set_hostname(eth_port_netif, hostname);

    // Configure IP and start appropriate DHCP mode
    uint32_t initial_ip = 0;
    if (use_dhcps) {
        has_static_ip = true;
        esp_netif_ip_info_t ipInfo = {
            .ip      = { .addr = esp_ip4addr_aton(static_ip) },
            .gw      = { .addr = esp_ip4addr_aton(strlen(gateway_addr) > 0 ? gateway_addr : static_ip) },
            .netmask = { .addr = esp_ip4addr_aton(subnet_mask) },
        };
        ESP_ERROR_CHECK(esp_netif_set_ip_info(br_netif, &ipInfo));
        initial_ip = ipInfo.ip.addr;
        my_ip      = ipInfo.ip.addr;
        dhcps_configure(br_netif, &ipInfo);
        ESP_LOGI(TAG, "Starting DHCP server on " IPSTR, IP2STR(&ipInfo.ip));
        ESP_ERROR_CHECK(esp_netif_dhcps_start(br_netif));
    } else if (strlen(static_ip) > 0 && strlen(subnet_mask) > 0 && strlen(gateway_addr) > 0) {
        has_static_ip = true;
        esp_netif_ip_info_t ipInfo;
        ipInfo.ip.addr = esp_ip4addr_aton(static_ip);
        ipInfo.gw.addr = esp_ip4addr_aton(gateway_addr);
        ipInfo.netmask.addr = esp_ip4addr_aton(subnet_mask);
        esp_netif_set_ip_info(br_netif, &ipInfo);
        initial_ip = ipInfo.ip.addr;
    } else {
        // Start DHCP now that hostname is set
        esp_netif_dhcpc_start(br_netif);
    }

    // Start mDNS responder (IP=0 for DHCP; updated in GOT_IP handler)
    mdns_responder_start(hostname, initial_ip);

    // Register event handlers
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, &eth_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, &eth_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_ap_event_handler, NULL));

    // Start interfaces
    ESP_ERROR_CHECK(esp_eth_start(eth_handle));

    // Enable promiscuous mode on ETH (required for bridge MAC forwarding).
    // Must be called after esp_eth_start() so the MACRAW socket is open; the
    // driver stores the flag and re-applies it on every socket reopen (link-down recovery).
    bool promiscuous = true;
    esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, &promiscuous);
    if (wifi_sta_mode) {
        if (!sta_ssid || !sta_ssid[0]) {
            ESP_LOGW(TAG, "STA mode but no SSID configured (use set_sta); WiFi not started");
        } else {
            ESP_ERROR_CHECK(esp_wifi_start());
        }
    } else if (!ap_disabled) {
        ESP_ERROR_CHECK(esp_wifi_start());
    } else {
        ESP_LOGI(TAG, "AP interface disabled at boot");
    }

    ESP_LOGI(TAG, "Ethernet-WiFi L2 Bridge initialized");
}

char* static_ip = NULL;
char* subnet_mask = NULL;
char* gateway_addr = NULL;
uint8_t* ap_mac = NULL;
char* ap_ssid = NULL;
char* ap_passwd = NULL;
char* hostname = NULL;

bool     dhcps_enabled   = DEFAULT_DHCPS_ENABLED;
char    *dhcps_start_ip  = NULL;
char    *dhcps_end_ip    = NULL;
uint32_t dhcps_lease_min = DEFAULT_DHCPS_LEASE_MIN;
char    *dhcps_dns_ip    = NULL;

char* param_set_default(const char* def_val) {
    char * retval = malloc(strlen(def_val)+1);
    if (retval == NULL) {
        ESP_LOGE(TAG, "Failed to allocate memory for default parameter");
        return NULL;
    }
    strcpy(retval, def_val);
    return retval;
}

void app_main(void)
{
    initialize_nvs();
    load_log_level();
    check_power_cycle_factory_reset(); // Check for power-cycle factory reset request

    /* Restore timezone from NVS */
    {
        char *tz = NULL;
        if (get_config_param_str("tz", &tz) == ESP_OK && tz[0] != '\0') {
            setenv("TZ", tz, 1);
            tzset();
            ESP_LOGI(TAG, "Timezone set to: %s", tz);
        }
        free(tz);
    }

    /* OTA rollback support */
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
            ESP_LOGI(TAG, "OTA: confirming new firmware on partition '%s'", running->label);
            esp_ota_mark_app_valid_cancel_rollback();
        }
    }

#if CONFIG_STORE_HISTORY
    initialize_filesystem();
    ESP_LOGI(TAG, "Command history enabled");
#else
    ESP_LOGI(TAG, "Command history disabled");
#endif

    // Load config from NVS
    get_config_param_str("static_ip", &static_ip);
    if (static_ip == NULL) static_ip = param_set_default(DEFAULT_STATIC_IP);
    get_config_param_str("subnet_mask", &subnet_mask);
    if (subnet_mask == NULL) subnet_mask = param_set_default(DEFAULT_SUBNET_MASK);
    get_config_param_str("gateway_addr", &gateway_addr);
    if (gateway_addr == NULL) gateway_addr = param_set_default(DEFAULT_GATEWAY);

    get_config_param_blob("ap_mac", &ap_mac, 6);
    get_config_param_str("ap_ssid", &ap_ssid);
    if (ap_ssid == NULL) ap_ssid = param_set_default(DEFAULT_AP_SSID);
    get_config_param_str("ap_passwd", &ap_passwd);
    if (ap_passwd == NULL) ap_passwd = param_set_default(DEFAULT_AP_PASSWORD);
    get_config_param_str("hostname", &hostname);
    if (hostname == NULL || hostname[0] == '\0') hostname = param_set_default(DEFAULT_HOSTNAME);

    // Load DHCP server config from NVS
    {
        int dhcps_en = DEFAULT_DHCPS_ENABLED;
        if (get_config_param_int("dhcps_enabled", &dhcps_en) == ESP_OK) dhcps_enabled = (dhcps_en != 0);
        get_config_param_str("dhcps_start_ip", &dhcps_start_ip);
        if (!dhcps_start_ip) dhcps_start_ip = param_set_default(DEFAULT_DHCPS_START_IP);
        get_config_param_str("dhcps_end_ip", &dhcps_end_ip);
        if (!dhcps_end_ip)   dhcps_end_ip   = param_set_default(DEFAULT_DHCPS_END_IP);
        int dhcps_lease = DEFAULT_DHCPS_LEASE_MIN;
        if (get_config_param_int("dhcps_lease", &dhcps_lease) == ESP_OK && dhcps_lease > 0)
            dhcps_lease_min = (uint32_t)dhcps_lease;
        get_config_param_str("dhcps_dns", &dhcps_dns_ip);
        if (!dhcps_dns_ip)   dhcps_dns_ip   = param_set_default(DEFAULT_DHCPS_DNS_IP);
        if (dhcps_enabled)
            ESP_LOGI(TAG, "DHCP server enabled: pool %s-%s, lease %lu min",
                     dhcps_start_ip, dhcps_end_ip, (unsigned long)dhcps_lease_min);
    }

    // Load LED GPIO setting from NVS (default -1 = disabled)
    int led_gpio_setting = -1;
    if (get_config_param_int("led_gpio", &led_gpio_setting) == ESP_OK) {
        led_gpio = led_gpio_setting;
    }

    int led_lowactive_setting = 0;
    if (get_config_param_int("led_low", &led_lowactive_setting) == ESP_OK) {
        led_lowactive = (led_lowactive_setting != 0) ? 1 : 0;
    }

    // Load AP disabled setting
    int ap_disabled_setting = 0;
    if (get_config_param_int("ap_disabled", &ap_disabled_setting) == ESP_OK) {
        ap_disabled = (ap_disabled_setting != 0);
    }
    if (ap_disabled) {
        ESP_LOGI(TAG, "AP interface disabled (NVS)");
    }

    // Load AP SSID hidden setting
    int hidden_setting = 0;
    if (get_config_param_int("ap_hidden", &hidden_setting) == ESP_OK) {
        ap_ssid_hidden = (hidden_setting != 0) ? 1 : 0;
    }

    // Load AP auth mode
    int authmode_setting = 0;
    if (get_config_param_int("ap_authmode", &authmode_setting) == ESP_OK) {
        if (authmode_setting >= 0 && authmode_setting <= 2) {
            ap_authmode = (uint8_t)authmode_setting;
        }
    }

    // Load AP channel
    int channel_setting = 0;
    if (get_config_param_int("ap_channel", &channel_setting) == ESP_OK) {
        if (channel_setting >= 1 && channel_setting <= 13) ap_channel = (uint8_t)channel_setting;
    }

    // Load WiFi country code from NVS (fallback: DEFAULT_WIFI_COUNTRY)
    {
        char *saved_cc = NULL;
        get_config_param_str("wifi_cc", &saved_cc);
        const char *cc = saved_cc ? saved_cc : DEFAULT_WIFI_COUNTRY;
        if (strlen(cc) == 2) {
            wifi_country_code[0] = cc[0];
            wifi_country_code[1] = cc[1];
            wifi_country_code[2] = '\0';
        }
        free(saved_cc);
        ESP_LOGI(TAG, "WiFi country code: %s", wifi_country_code);
    }

    // Load WiFi mode (AP default / STA uplink) and STA settings
    {
        int mode_setting = 0;
        if (get_config_param_int("wifi_mode", &mode_setting) == ESP_OK) wifi_sta_mode = (mode_setting == 1);
        get_config_param_str("sta_ssid", &sta_ssid);
        if (sta_ssid == NULL) sta_ssid = param_set_default("");
        get_config_param_str("sta_passwd", &sta_passwd);
        if (sta_passwd == NULL) sta_passwd = param_set_default("");
        if (wifi_sta_mode) {
            int pending = 0;
            get_config_param_int("sta_pending", &pending);
            if (pending) {
                ESP_LOGE(TAG, "Previous STA start did not complete - reverting to AP mode");
                set_config_param_int("wifi_mode", 0);
                sta_pending_clear();
                wifi_sta_mode = false;
            } else {
                set_config_param_int("sta_pending", 1);
                ESP_LOGI(TAG, "WiFi mode: STA uplink (SSID '%s')", sta_ssid);
            }
        }
    }

    // Initialize bridge
    bridge_init(static_ip, subnet_mask, gateway_addr, ap_mac, ap_ssid, ap_passwd);

    if (wifi_sta_mode) {
        // Clear the boot-loop guard after 60 s if nothing crashed
        esp_timer_handle_t pending_timer;
        const esp_timer_create_args_t pending_args = { .callback = sta_pending_timer_cb, .name = "sta_pending" };
        if (esp_timer_create(&pending_args, &pending_timer) == ESP_OK) {
            esp_timer_start_once(pending_timer, 60ULL * 1000000ULL);
        }
    }

    // Apply TX power setting from NVS (must be after esp_wifi_start)
    int tx_power_dbm = DEFAULT_TX_POWER_DBM;
    get_config_param_int("tx_power", &tx_power_dbm);
    if (tx_power_dbm >= 2 && tx_power_dbm <= 20) {
        int8_t power_qdbm = (int8_t)(tx_power_dbm * 4);
        esp_err_t ret = esp_wifi_set_max_tx_power(power_qdbm);
        if (ret == ESP_OK) {
            int8_t actual = 0;
            esp_wifi_get_max_tx_power(&actual);
            ESP_LOGI(TAG, "TX power set to %.1f dBm", actual * 0.25);
        } else {
            ESP_LOGW(TAG, "Failed to set TX power: %s", esp_err_to_name(ret));
        }
    }

    // Apply WiFi country code (must be after esp_wifi_init inside bridge_init)
    {
        esp_err_t ret = esp_wifi_set_country_code(wifi_country_code, true);
        if (ret == ESP_OK) {
            ESP_LOGI(TAG, "WiFi country code applied: %s", wifi_country_code);
        } else {
            ESP_LOGW(TAG, "Failed to apply WiFi country code %s: %s", wifi_country_code, esp_err_to_name(ret));
        }
    }

    pthread_t t1;
    pthread_create(&t1, NULL, led_status_thread, NULL);

    // Web server
    char* web_disabled = NULL;
    get_config_param_str("web_disabled", &web_disabled);
    if (web_disabled == NULL) web_disabled = param_set_default(DEFAULT_WEB_DISABLED);
    if (strcmp(web_disabled, "0") == 0) {
        int web_port_setting = DEFAULT_WEB_PORT;
        get_config_param_int("web_port", &web_port_setting);
        ESP_LOGI(TAG, "Starting web server on port %d", web_port_setting);
        start_webserver((uint16_t)web_port_setting);
    }
    free(web_disabled);

    // Initialize PCAP capture (TCP server on port 19000)
    pcap_init();

    // Initialize remote console (SSH server, port 22 by default, disabled by default)
    remote_console_init();

    // Initialize syslog client (UDP forwarding, disabled by default)
    syslog_init();

    initialize_console();

    /* Register commands */
    esp_console_register_help_command();
    register_system();
    register_router();

    const char* prompt = LOG_COLOR_I "bridge> " LOG_RESET_COLOR;

    printf("\n"
           "ESP32 Ethernet-WiFi L2 Bridge\n"
           "Type 'help' to get the list of commands.\n"
           "Use UP/DOWN arrows to navigate through command history.\n"
           "Press TAB when typing command name to auto-complete.\n"
           "\nConfigure AP using 'set_ap' and restart.\n");

    int probe_status = linenoiseProbe();
    if (probe_status) {
        printf("\n"
               "Your terminal application does not support escape sequences.\n"
               "Line editing and history features are disabled.\n"
               "On Windows, try using Putty instead.\n");
        linenoiseSetDumbMode(1);
#if CONFIG_LOG_COLORS
        prompt = "bridge> ";
#endif //CONFIG_LOG_COLORS
    }

    /* Main loop */
    while(true) {
        char* line = linenoise(prompt);
        if (line == NULL) {
            continue;
        }
        linenoiseHistoryAdd(line);
#if CONFIG_STORE_HISTORY
        linenoiseHistorySave(HISTORY_PATH);
#endif

        int ret;
        esp_err_t err = esp_console_run(line, &ret);
        if (err == ESP_ERR_NOT_FOUND) {
            printf("Unrecognized command\n");
        } else if (err == ESP_ERR_INVALID_ARG) {
            // command was empty
        } else if (err == ESP_OK && ret != ESP_OK) {
            printf("Command returned non-zero error code: 0x%x (%s)\n", ret, esp_err_to_name(ret));
        } else if (err != ESP_OK) {
            printf("Internal error: %s\n", esp_err_to_name(err));
        }
        linenoiseFree(line);
    }
}
