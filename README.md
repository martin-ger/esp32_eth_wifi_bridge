# ESP32 Ethernet-WiFi Bridge

Firmware that creates a plain transparent Layer 2 bridge between an Ethernet port and a WiFi access point. Devices on both sides appear on the same network — no NAT, no routing, no separate subnet.

**Derived from** [esp32_nat_router](https://github.com/martin-ger/esp32_nat_router). The original project is a WiFi NAT router with lot of additional features. This variant operates as a **pure L2 bridge**: the Ethernet port and WiFi AP share a single broadcast domain, and all frames are forwarded transparently at the MAC layer.

<img src="topology.svg" alt="ESP32 Ethernet-WiFi bridge topology" width="100%">

By default, all clients receive their IP addresses from the upstream network's DHCP server. Optionally, the bridge can run its own DHCP server and hand out leases to devices on **both** sides — Ethernet and WiFi — from a single pool. The bridge itself can obtain a management IP (static or DHCP) for web access and remote administration.

All settings are managed through a browser-based web interface or via the serial console at 115200 bps.

---

## Supported Hardware

Four compile-time variants are provided. All expose the same feature set and CLI.

### WT32-ETH01 (default)

ESP32 module with an integrated LAN8720 Ethernet PHY.

| Parameter | Value |
|-----------|-------|
| SoC | ESP32 (dual-core 240 MHz) |
| Flash | 4 MB |
| Ethernet PHY | LAN8720 (internal EMAC) |
| Ethernet MDC | GPIO 23 |
| Ethernet MDIO | GPIO 18 |
| PHY address | 1 |
| PHY power | GPIO 16 |
| Status LED | none by default; set with `set_led_gpio` (e.g. `set_led_gpio 2`) |
| Serial | 115200 bps (UART0) |

### Olimex ESP32-POE-ISO

ESP32 board with galvanically isolated PoE and an on-board LAN8710A Ethernet PHY (uses the compatible `LAN8720` IDF driver).

| Parameter | Value |
|-----------|-------|
| SoC | ESP32 (dual-core 240 MHz) |
| Flash | 4 MB |
| Ethernet PHY | LAN8710A (internal EMAC) |
| Ethernet MDC | GPIO 23 |
| Ethernet MDIO | GPIO 18 |
| PHY address | 0 |
| PHY power | GPIO 12 (PHY reset disabled: `-1`) |
| RMII 50 MHz clock | Internal output on GPIO 17 |
| Serial | 115200 bps (USB-UART, `/dev/ttyUSB0`) |

> **Hardware note:** Disconnect any active PoE Ethernet cable before connecting USB for flashing or serial monitoring.

### ESP32-C3 SuperMini + W5500

ESP32-C3 module with a W5500 SPI Ethernet chip. Default wiring (all pins configurable via `menuconfig`):

| W5500 pin | GPIO |
|-----------|------|
| MISO | 5 |
| MOSI | 6 |
| SCLK | 4 |
| CS | 7 |
| INT | 3 |
| RST | 2 |

If the W5500 INT and/or RST lines are not connected to the SoC, set `CONFIG_ETH_SPI_INT_GPIO=-1` (the driver then polls the chip every `CONFIG_ETH_SPI_POLL_MS`, default 2 ms) and/or `CONFIG_ETH_SPI_RST_GPIO=-1` (software reset only).

| Parameter | Value |
|-----------|-------|
| SoC | ESP32-C3 (single-core 160 MHz) |
| Flash | 4 MB |
| Ethernet | W5500 via SPI (~26.67 MHz) |
| Serial | 115200 bps (USB Serial/JTAG, `/dev/ttyACM0`) |

More details on this setup can be found in this [repo](https://github.com/martin-ger/esp32_ethernet_router).

### ESP32-S3 + W5500 (YelloByte YB-ESP32-S3-ETH)

ESP32-S3 board with an on-board W5500 ([YB-ESP32-S3-ETH](https://github.com/yellobyte/YB-ESP32-S3-ETH)). The SPI lines are hardwired:

| W5500 pin | GPIO |
|-----------|------|
| MISO | 13 |
| MOSI | 11 |
| SCLK | 12 |
| CS | 14 |
| INT | 18 (solder bridge, open by default) |
| RST | 21 (solder bridge, open by default) |

With the INT/RST solder bridges open (factory state) the defaults use `INT=-1` (driver polling every 2 ms) and `RST=-1` (software reset). After closing the bridges, set `CONFIG_ETH_SPI_INT_GPIO=18` and `CONFIG_ETH_SPI_RST_GPIO=21`.

| Parameter | Value |
|-----------|-------|
| SoC | ESP32-S3 (dual-core 240 MHz) |
| Flash | 4 MB partition layout (larger modules work as is) |
| Ethernet | W5500 via SPI (~26.67 MHz) |
| Serial | 115200 bps (USB-C → CH343 UART) |

---

## Use Cases

- **Wireless extension for a wired network** — add WiFi access to a switch or router that has no wireless capability (classic WiFi AP)
- **Transparent monitoring tap** — capture and inspect all bridged traffic in Wireshark without any client changes
- **Stand-alone Ethernet/WiFi network** — set up a self-contained combined Ethernet/WiFi network segment (using the built-in DHCP server)

---

## Features

- Transparent Layer 2 bridging between Ethernet and WiFi AP
- WiFi AP with configurable SSID, password, channel, and authentication (WPA2/WPA3)
- Optional management IP (static or DHCP) for web and remote access
- Optional built-in DHCP server — serves Ethernet and WiFi clients from a single configurable pool
- Packet capture to Wireshark over TCP (PCAP streaming, promiscuous mode)
- Remote console — CLI over SSH (encrypted, password-protected), port 22 by default
- Syslog forwarding — ship ESP log output to a remote syslog server via UDP
- OTA firmware update through the web interface
- Configurable WiFi TX power, status LED, and timezone
- AP interface can be enabled/disabled at runtime
- All settings persisted in NVS flash; survive firmware updates

---

## LED Behavior

- Solid on: Ethernet link up (idle)
- Solid off: Ethernet link down
- Flickering: network traffic activity

---

## Web Interface

Access the web interface from any device connected to the WiFi AP or the Ethernet network. The default address is `http://<management-ip>` or if the client supports mDNS `http://esp32-bridge.local` (if you use the default hostname for the device).

### Pages

**/ — Status**

Shows current connection state: Ethernet link status, management IP, connected WiFi clients, byte counters, and uptime. When a web password is set, the login form appears here.

<img src="https://github.com/martin-ger/esp32_eth_wifi_bridge/blob/master/UI_index.png">

**Configuration**

Grouped into sections. Changes trigger a reboot to apply.

- *AP Settings* — SSID, password (or open network), channel, WiFi country, authentication mode (WPA2/WPA3), hidden SSID, enable/disable
- *Management IP* — static IP, subnet mask, gateway; leave empty to use DHCP
- *DHCP Server* — enable/disable, pool start/end, lease time, DNS override
- *Hostname* — DHCP/mDNS hostname
- *Remote Console* — enable/disable, port, interface binding (AP/ETH), idle timeout
- *PCAP Packet Capture* — on/off toggle, snaplen
- *Device Management* — OTA firmware upload, reboot
- *Danger Zone* — disable the web interface; **Factory Reset** erases all settings and reboots with defaults (after a confirmation prompt)

After a factory reset the AP returns to the default settings defined at compile time (see [Custom Factory Defaults](#custom-factory-defaults) ). Reconnect to the default AP or look up its new DHCP lease (or try `http://esp32-bridge.local`).

<img src="https://github.com/martin-ger/esp32_eth_wifi_bridge/blob/master/UI_config.png">

### Password Protection

Set a password with `set_router_password <password>` or through the web interface. When set, the Configuration page requires authentication. Sessions last 30 minutes. Clear the password by setting an empty string.

---

## DHCP Server

The bridge can serve IP addresses to devices on both the Ethernet and WiFi AP sides from a single address pool. This is useful when there is no upstream DHCP server, or when you want the bridge to control the IP range.

**Requirements:**
- A static management IP must be configured (`set_mgmt_ip`) before enabling — the DHCP server needs a fixed address to operate from.
- The upstream DHCP server (e.g., on your router) should be disabled or have its scope restricted to avoid address conflicts. The bridge cannot block upstream DHCP offers.
- Changes require a reboot to take effect.

### Setup

```
set_mgmt_ip 192.168.10.1 255.255.255.0 192.168.10.1
dhcps range 192.168.10.50 192.168.10.200
dhcps lease_time 120
dhcps enable
restart
```

After reboot, devices connecting to the WiFi AP or Ethernet port will receive addresses from the configured pool. Clients get the gateway configured with `set_mgmt_ip` as their default route (192.168.10.1 in the example above) and the bridge IP as their DNS server unless overridden:

```
dhcps dns 8.8.8.8
```

### Commands

```
dhcps                           Show status and active leases
dhcps enable                    Enable DHCP server (requires static IP, reboot to apply)
dhcps disable                   Disable DHCP server (reboot to apply)
dhcps range <start_ip> <end_ip> Set pool address range (max 100 addresses)
dhcps lease_time <minutes>      Set lease duration (1–14400 min, default 120)
dhcps dns <ip>                  Set DNS server to advertise (empty = bridge IP)
```

To revert to using the upstream DHCP server, run `set_mgmt_ip dhcp` (this also disables the built-in DHCP server) and reboot.

---

## Packet Capture

Traffic on the bridge can be streamed live to Wireshark over a TCP connection on port 19000. No client software other than netcat and Wireshark is required.

### Usage

```
pcap start
pcap stop
pcap snaplen [<bytes>]
pcap status
```

Connect from a workstation on the network:

```
nc <bridge-ip> 19000 | wireshark -k -i -
```

The connection command is also shown in the PCAP section of the Configuration page. Snaplen limits the captured bytes per packet (64-1600, default 96; 64 on the ESP32-C3).

---

## Remote Console

The CLI is reachable over the network through a built-in minimal SSH server (curve25519 key exchange, `ecdsa-sha2-nistp256` host key, AES-GCM). Login is by password: the same password as the web interface; any user name is accepted. Output from CLI commands is captured and forwarded to the remote session.

```
remote_console enable
remote_console disable
remote_console port <port>
remote_console bind <ap,eth>
remote_console timeout <seconds>
remote_console kick
remote_console status
```

Default port is 22. Connect with any SSH client, interactively or for a single command:

```
ssh admin@<bridge-ip>
ssh admin@<bridge-ip> show status
```

The service is disabled by default. A web password must be set before enabling it; if the password is cleared later, logins are refused until one is set again. Failed logins are throttled (1 s, doubling every 3 failures up to 30 s); the backoff is shared with the web interface login. Idle sessions are disconnected after the configured timeout (default 300 seconds; 0 disables the timeout). Only one session is active at a time.

The host key is generated on first start and stored in NVS. Its fingerprint is shown by `remote_console status` and on the configuration page; compare it with the one your SSH client shows on the first connection. A factory reset creates a new host key, so the client will warn about a changed key afterwards.

Devices that were configured with the old plain-TCP console keep their stored port (e.g. 2323); connect with `ssh -p 2323 ...` or set `remote_console port 22`.

The `bind` option controls which network interfaces the server listens on (AP = WiFi access point, ETH = Ethernet uplink).

---

## Syslog

ESP log output can be forwarded to a remote syslog server over UDP.

```
syslog enable <server> [<port>]
syslog disable
syslog status
```

The default port is 514. Configuration is persisted in NVS.

---

## CLI Reference

Connect via serial at 115200 bps, or via the remote console.

### Network

| Command | Description |
|---------|-------------|
| `show config` | AP and Ethernet configuration |
| `set_ap <ssid> <password>` | Set WiFi AP credentials |
| `set_ap_mac <mac>` | Override AP MAC address |
| `set_ap_hidden <on\|off>` | Hide or show AP SSID |
| `set_ap_auth <wpa2\|wpa3\|wpa2wpa3>` | Set AP authentication mode |
| `set_ap_channel <0-13>` | Set AP WiFi channel (0=auto) |
| `set_wifi_country <CC>` | Set WiFi regulatory country code (2-char ISO 3166, e.g. `US`, `DE`; use `01` for world-safe) |
| `ap <enable\|disable>` | Enable or disable AP interface |
| `set_mgmt_ip <ip> <mask> <gw>` | Set static management IP |
| `set_mgmt_ip dhcp` | Revert management IP to DHCP |
| `dhcps` | Show DHCP server status and active leases |
| `dhcps enable` | Enable built-in DHCP server (requires static IP, reboot to apply) |
| `dhcps disable` | Disable built-in DHCP server (reboot to apply) |
| `dhcps range <start> <end>` | Set address pool (max 100 addresses) |
| `dhcps lease_time <minutes>` | Set lease duration (1–14400, default 120) |
| `dhcps dns <ip>` | DNS server to advertise (empty = bridge IP) |
| `set_hostname <name>` | Set DHCP hostname |
| `set_tx_power <dBm>` | Set WiFi transmit power (2-20, 0=max) |
| `set_tz <TZ string>` | Set POSIX timezone |
| `bytes` | Show Ethernet byte counters |
| `bytes reset` | Reset byte counters |
| `ping <host> [-c <n>] [-i <ms>] [-W <ms>] [-s <bytes>]` | Send ICMP echo requests |

### Packet Capture

| Command | Description |
|---------|-------------|
| `pcap start` | Start promiscuous capture |
| `pcap stop` | Stop capture |
| `pcap snaplen [<bytes>]` | Get or set max bytes per packet |
| `pcap status` | Show capture statistics |

### Remote Console and Syslog

| Command | Description |
|---------|-------------|
| `remote_console enable` | Enable remote console (SSH) |
| `remote_console disable` | Disable remote console |
| `remote_console port <port>` | Set SSH port (default 22) |
| `remote_console bind <ap,eth>` | Set interface binding |
| `remote_console timeout <seconds>` | Set idle timeout |
| `remote_console kick` | Disconnect active session |
| `remote_console status` | Show status |
| `log_level [<level>] [-t <tag>]` | Get/set log level (none/error/warn/info/debug/verbose) |
| `syslog enable <server> [<port>]` | Enable syslog forwarding |
| `syslog disable` | Disable syslog forwarding |
| `syslog status` | Show syslog configuration |

### Web Interface

| Command | Description |
|---------|-------------|
| `web_ui enable` | Enable web server (after reboot) |
| `web_ui disable` | Disable web server (after reboot) |
| `web_ui port <port>` | Set web server port (default 80) |
| `set_router_password <password>` | Set web/console password |

### Status and System

| Command | Description |
|---------|-------------|
| `show status` | Connection state, clients, heap |
| `show ota` | OTA partition info |
| `set_led_gpio <gpio\|none>` | Set status LED GPIO |
| `set_led_lowactive <true\|false>` | Set LED to active-low mode |
| `version` | Show chip and SDK version |
| `restart` | Software reset of the chip |
| `heap` | Show current and minimum free heap |
| `tasks` | List running FreeRTOS tasks |
| `deep_sleep [--time <ms>] [--io <gpio>] [--io_level <0\|1>]` | Enter deep sleep |
| `light_sleep [--time <ms>] [--io <gpio>]...` | Enter light sleep |
| `factory_reset` | Erase all NVS settings and reboot |

### W5500 Builds Only (ESP32-C3 / ESP32-S3 + W5500)

| Command | Description |
|---------|-------------|
| `set_spi_clock <MHz>` | Set W5500 SPI clock speed (1–80 MHz). Saved to NVS, applied after restart |
| `w5500 status` | Show W5500 register snapshot and SPI error counters |
| `w5500 reset` | Soft-reset W5500 socket without disturbing lwIP or bridge state |

`show status` also prints the active SPI clock and any SPI error counts when running the W5500 build. The ESP32-C3 and ESP32-S3 also report their CPU temperature.

---

## Building

Requires ESP-IDF v5.x (v5.3+ recommended). Source the ESP-IDF environment first:

```bash
. $IDF_PATH/export.sh
```

### WT32-ETH01 (default)

```bash
./build_firmware.sh
```

Performs a clean build and copies binaries to `firmware/`:

```
firmware/
├── bootloader.bin
├── partition-table.bin
├── ota_data_initial.bin
└── esp32_eth_wifi_bridge.bin
```

To reconfigure before building:

```bash
idf.py -B build_eth_sta menuconfig
```

### Olimex ESP32-POE-ISO

```bash
./build_firmware_esp32_poe_iso.sh
```

Performs a clean build targeting `esp32` and copies binaries to `firmware_esp32_poe_iso/`:

```
firmware_esp32_poe_iso/
├── bootloader.bin
├── partition-table.bin
├── ota_data_initial.bin
└── esp32_eth_wifi_bridge.bin
```

To reconfigure before building:

```bash
idf.py -B build_esp32_poe_iso \
  -D SDKCONFIG=sdkconfig.esp32_poe_iso \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32_poe_iso" \
  set-target esp32 menuconfig
```

### ESP32-C3 + W5500

```bash
./build_firmware_w5500_c3.sh
```

Performs a clean build targeting `esp32c3` and copies binaries to `firmware_w5500_c3/`:

```
firmware_w5500_c3/
├── bootloader.bin
├── partition-table.bin
├── ota_data_initial.bin
└── esp32_eth_wifi_bridge.bin
```

To reconfigure before building:

```bash
idf.py set-target esp32c3 -B build_w5500_c3 \
  -D SDKCONFIG=sdkconfig.w5500_c3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_c3" \
  menuconfig
```

### ESP32-S3 + W5500

```bash
./build_firmware_w5500_s3.sh
```

Performs a clean build targeting `esp32s3` and copies binaries to `firmware_w5500_s3/`. To reconfigure before building:

```bash
idf.py -B build_w5500_s3 \
  -D SDKCONFIG=sdkconfig.w5500_s3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_s3" \
  set-target esp32s3 menuconfig
```

OTA updates are supported through the web interface (Device Management section) with partition rollback on failed updates.

### Custom Factory Defaults

`menuconfig` → *Factory Defaults* sets the values a device uses when a setting has not been stored yet (first boot, or after `factory_reset`): AP SSID/password, WiFi country code, hostname, TX power, management IP, DHCP server, and web interface enable/port. These are fallbacks only and are never written to NVS, so settings changed at runtime still take precedence. To ship pre-configured builds, put the options in an `sdkconfig.defaults` file, e.g. `CONFIG_DEFAULT_WIFI_COUNTRY="AU"`.

---

## Installation

### WT32-ETH01

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  write_flash \
  0x1000  firmware/bootloader.bin \
  0x8000  firmware/partition-table.bin \
  0xf000  firmware/ota_data_initial.bin \
  0x20000 firmware/esp32_eth_wifi_bridge.bin
```

### Olimex ESP32-POE-ISO

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  write_flash \
  0x1000  firmware_esp32_poe_iso/bootloader.bin \
  0x8000  firmware_esp32_poe_iso/partition-table.bin \
  0xf000  firmware_esp32_poe_iso/ota_data_initial.bin \
  0x20000 firmware_esp32_poe_iso/esp32_eth_wifi_bridge.bin
```

### ESP32-C3 + W5500

```bash
# SuperMini (USB-JTAG port):
esptool.py --chip esp32c3 --port /dev/ttyACM0 --baud 460800 \
  write_flash \
  0x0000  firmware_w5500_c3/bootloader.bin \
  0x8000  firmware_w5500_c3/partition-table.bin \
  0xf000  firmware_w5500_c3/ota_data_initial.bin \
  0x20000 firmware_w5500_c3/esp32_eth_wifi_bridge.bin
```

### ESP32-S3 + W5500

```bash
esptool.py --chip esp32s3 --port <PORT> --baud 460800 \
  write_flash \
  0x0000  firmware_w5500_s3/bootloader.bin \
  0x8000  firmware_w5500_s3/partition-table.bin \
  0xf000  firmware_w5500_s3/ota_data_initial.bin \
  0x20000 firmware_w5500_s3/esp32_eth_wifi_bridge.bin
```

Note: the ESP32-C3 and ESP32-S3 bootloaders flash to `0x0000` (not `0x1000` as on classic ESP32).

### First-time setup (all variants)

After flashing, connect via serial at 115200 bps and configure the WiFi AP:

```
set_ap MyWiFiSSID MyPassword
restart
```

The bridge will reboot. Connect a WiFi client to the AP — it will receive an IP from the upstream network's DHCP server (or from the bridge's own DHCP server if configured). You can then access the web interface at `http://esp32-bridge.local` (mDNS) or set a static management IP:

```
set_mgmt_ip 192.168.1.200 255.255.255.0 192.168.1.1
```

To erase all settings and return to defaults, use:

- the **Factory Reset** button in the web interface (Configuration page, Danger Zone), or 
- the console command: `factory_reset`, or 
- via the esptool, or
- the Power-Cycle-Factory-Reset feature

**Console Command**

```
factory_reset
```

**esptool (full flash wipe)**

```bash
# ESP32 (WT32-ETH01 / Olimex ESP32-POE-ISO)
esptool.py --chip esp32 --port /dev/ttyUSB0 erase_flash

# ESP32-C3 + W5500
esptool.py --chip esp32c3 --port /dev/ttyACM0 erase_flash

# ESP32-S3 + W5500
esptool.py --chip esp32s3 --port <PORT> erase_flash
```

**Power-Cycle-Factory-Reset**

A last resort when neither the serial console nor the web interface is accessible (e.g. forgotten password): power the device on **5 times in a row, each time for less than 10 seconds**. On the 5th power-up all settings are erased (same as `factory_reset`) and the device restarts with factory defaults. With the stock build that means the default open AP `esp32-bridge` and DHCP for the management IP, so the device usually comes back at a different address (try `http://esp32-bridge.local`).

Only real power-ups (and the EN/reset pin) are counted; crashes, watchdog resets and software restarts are ignored. Once the device has been running for 10 seconds, the counter is cleared.

The feature is enabled by default and can be turned off or tuned in `menuconfig` → *Factory Default on Power Cycle*:

```
CONFIG_POWER_CYCLE_RESET_ENABLED=y
CONFIG_POWER_CYCLE_RESET_COUNT=5          # 3..10 power-ups
CONFIG_POWER_CYCLE_RESET_TIMEOUT_SEC=10   # 2..60 seconds
```

Consider disabling it if the device is powered from a source that may flap (smart plug, UPS, PoE switch).