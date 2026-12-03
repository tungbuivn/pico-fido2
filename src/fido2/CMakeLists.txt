idf_component_register(
    SRCS ${SOURCES}
    INCLUDE_DIRS . ../../pico-keys-sdk/src ../../pico-keys-sdk/src/fs ../../pico-keys-sdk/src/rng ../../pico-keys-sdk/src/usb  ../../pico-keys-sdk/tinycbor/src ../../pico-fido/src ../../pico-openpgp/src ../../pico-keys-sdk/config
    REQUIRES mbedtls efuse esp_driver_gpio tinyusb esp_tinyusb
)
idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)

# AUTO_AUTH: accept every authentication automatically (no button, no PIN)
if(CONFIG_AUTO_AUTH)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC AUTO_AUTH=1)
endif()

# TinyUSB MCU selection must match the build target
if(CONFIG_IDF_TARGET_ESP32C6)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC CFG_TUSB_MCU=OPT_MCU_ESP32C6)
elseif(CONFIG_IDF_TARGET_ESP32S3)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC CFG_TUSB_MCU=OPT_MCU_ESP32S3)
elseif(CONFIG_IDF_TARGET_ESP32S2)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC CFG_TUSB_MCU=OPT_MCU_ESP32S2)
endif()
