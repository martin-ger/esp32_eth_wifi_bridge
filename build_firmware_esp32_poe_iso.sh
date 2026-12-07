#!/usr/bin/env bash
# Build Olimex ESP32-POE-ISO firmware and collect binaries into firmware_esp32_poe_iso/
set -e

BUILD_DIR="build_esp32_poe_iso"
OUT_DIR="firmware_esp32_poe_iso"
SDKCONFIG="sdkconfig.esp32_poe_iso"
SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32_poe_iso"

echo "Cleaning previous build artifacts..."
rm -rf "${BUILD_DIR}" "${SDKCONFIG}"

echo "Setting target to esp32..."
idf.py -B "${BUILD_DIR}" \
    -D SDKCONFIG="${SDKCONFIG}" \
    -D SDKCONFIG_DEFAULTS="${SDKCONFIG_DEFAULTS}" \
    set-target esp32

echo "Building firmware for Olimex ESP32-POE-ISO..."
idf.py -B "${BUILD_DIR}" \
    -D SDKCONFIG="${SDKCONFIG}" \
    -D SDKCONFIG_DEFAULTS="${SDKCONFIG_DEFAULTS}" \
    build

echo "Collecting binaries into ${OUT_DIR}/..."
mkdir -p "${OUT_DIR}"
cp "${BUILD_DIR}/bootloader/bootloader.bin" "${OUT_DIR}/"
cp "${BUILD_DIR}/partition_table/partition-table.bin" "${OUT_DIR}/"
cp "${BUILD_DIR}/ota_data_initial.bin" "${OUT_DIR}/"
cp "${BUILD_DIR}/esp32_eth_wifi_bridge.bin" "${OUT_DIR}/"

echo "Done! Binaries are ready in ${OUT_DIR}/"
