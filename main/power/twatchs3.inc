// twatchs3 implementation
// twatchs3 has AXP2101
//
#include "power/i2c.inc"

#define AXP2101_ADDR 0x34
static i2c_master_dev_handle_t axp2101 = NULL;

// AXP2101 battery telemetry registers. See XPowersLib AXP2101 register map.
#define AXP2101_REG_STATUS1 0x00
#define AXP2101_REG_STATUS2 0x01
#define AXP2101_REG_ADC_CTRL 0x30
#define AXP2101_REG_BAT_VOLTAGE 0x34
#define AXP2101_REG_BAT_PERCENT 0xA4
#define AXP2101_BAT_PRESENT (1U << 3)
#define AXP2101_BAT_ADC_ENABLE (1U << 0)
#define AXP2101_TELEMETRY_TIMEOUT_MS 50

// Telemetry is optional, including during entropy collection.
// Do not hang the wallet if PMU access fails.
static bool axp2101_read_telemetry(const uint8_t reg, uint8_t* data, const size_t len)
{
    if (!axp2101 || !i2c_mutex
        || xSemaphoreTake(i2c_mutex, pdMS_TO_TICKS(AXP2101_TELEMETRY_TIMEOUT_MS)) != pdTRUE) {
        return false;
    }
    const esp_err_t err = i2c_master_transmit_receive(axp2101, &reg, 1, data, len, AXP2101_TELEMETRY_TIMEOUT_MS);
    xSemaphoreGive(i2c_mutex);
    return err == ESP_OK;
}

// Enable only battery-voltage ADC, preserving the other ADC settings.
// Called during initialisation, before normal users of the PMU run.
static void axp2101_enable_battery_adc(void)
{
    if (xSemaphoreTake(i2c_mutex, pdMS_TO_TICKS(AXP2101_TELEMETRY_TIMEOUT_MS)) != pdTRUE) {
        return;
    }
    const uint8_t reg = AXP2101_REG_ADC_CTRL;
    uint8_t value = 0;
    if (i2c_master_transmit_receive(axp2101, &reg, 1, &value, 1, AXP2101_TELEMETRY_TIMEOUT_MS) == ESP_OK
        && !(value & AXP2101_BAT_ADC_ENABLE)) {
        const uint8_t cmd[] = { reg, value | AXP2101_BAT_ADC_ENABLE };
        I2C_LOG_ANY_ERROR(i2c_master_transmit(axp2101, cmd, sizeof(cmd), AXP2101_TELEMETRY_TIMEOUT_MS));
    }
    xSemaphoreGive(i2c_mutex);
}

static bool axp2101_battery_present(void)
{
    uint8_t status = 0;
    return axp2101_read_telemetry(AXP2101_REG_STATUS1, &status, 1) && (status & AXP2101_BAT_PRESENT);
}


static void axp2101_init(void)
{
    // initial stuff
    // Set vbus voltage limit to 4.36v
    _power_write_command(axp2101, 0x15, 6);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    // Set input current limit to 100ma.
    _power_write_command(axp2101, 0x16, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    // Set input current limit to 100ma.
    _power_write_command(axp2101, 0x24, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);

    // FIXME: disable things we do not need
    // TFT backlight
    _power_write_command(axp2101, 0x92, 28);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x93, 28);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    // touch screen driver ALDO3
    _power_write_command(axp2101, 0x94, 28);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x95, 28);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x97, 28);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x80, 1);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x90, 1 + 2 + 4 + 8 + 32);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x91, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);

    // FIXME: implement setbit and clearbit
    _power_write_command(axp2101, 0x40, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x41, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x42, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x48, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x49, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x4A, 0);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x61, 2);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x62, 4);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x63, 1);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    // FIXME: clearbit
    _power_write_command(axp2101, 0x64, 4);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    _power_write_command(axp2101, 0x6A, 7);
    vTaskDelay(100 / portTICK_PERIOD_MS);
    // FIXME: implement setbit
}

// The T-Watch S3 DRV2605 shares the AXP2101 I2C bus.
#define TWATCH_DRV2605_ADDR 0x5A
#define TWATCH_HAPTIC_TIMEOUT_MS 20
#define TWATCH_HAPTIC_EFFECT 1 // Strong Click (DRV2605 ROM effect)
static i2c_master_dev_handle_t twatch_drv2605 = NULL;
static bool twatch_haptic_ready = false;

static bool twatch_haptic_write(const uint8_t reg, const uint8_t value)
{
    const uint8_t cmd[] = { reg, value };
    return i2c_master_transmit(twatch_drv2605, cmd, sizeof(cmd), TWATCH_HAPTIC_TIMEOUT_MS) == ESP_OK;
}

static bool twatch_haptic_read(const uint8_t reg, uint8_t* value)
{
    return i2c_master_transmit_receive(twatch_drv2605, &reg, 1, value, 1, TWATCH_HAPTIC_TIMEOUT_MS) == ESP_OK;
}

// Optional peripheral: a missing or unresponsive haptic driver must not prevent boot.
static void twatch_haptic_init(void)
{
    if (xSemaphoreTake(i2c_mutex, pdMS_TO_TICKS(TWATCH_HAPTIC_TIMEOUT_MS)) != pdTRUE) {
        return;
    }

    // Read back BLDO2 configuration before probing the motor driver.
    // Keep the tested bus sequence; these reads do not modify any PMU register.
    uint8_t reg = 0x90;
    uint8_t val = 0;
    (void)i2c_master_transmit_receive(axp2101, &reg, 1, &val, 1, TWATCH_HAPTIC_TIMEOUT_MS);
    reg = 0x97;
    (void)i2c_master_transmit_receive(axp2101, &reg, 1, &val, 1, TWATCH_HAPTIC_TIMEOUT_MS);

    if (_power_i2c_attach_device(TWATCH_DRV2605_ADDR, &twatch_drv2605) != ESP_OK) {
        goto done;
    }
    uint8_t status = 0;
    uint8_t feedback = 0;
    uint8_t control3 = 0;

    if (!twatch_haptic_read(0x00, &status)) {
        goto done;
    }
    if (((status >> 5) != 3 && (status >> 5) != 7) || (status & 0x03)) {
        goto done;
    }

    if (!twatch_haptic_write(0x01, 0x00)) {
        goto done;
    }
    vTaskDelay(pdMS_TO_TICKS(20));
    if (!twatch_haptic_write(0x0C, 0x00)) {
        goto done;
    }

    if (!twatch_haptic_read(0x1A, &feedback)
        || !twatch_haptic_write(0x1A, feedback & 0x7F)
        || !twatch_haptic_read(0x1D, &control3)
        || !twatch_haptic_write(0x1D, control3 | 0x20)
        || !twatch_haptic_write(0x03, 1)) {
        goto done;
    }

    // One finite startup vibration, using the same ramp-down effect as the T-Watch S3
    // reference implementation in Bruce. No changes to rated voltage or clamp.
    if (!twatch_haptic_write(0x04, 70)
        || !twatch_haptic_write(0x05, 0)
        || !twatch_haptic_write(0x0C, 1)) {
        goto done;
    }
    vTaskDelay(pdMS_TO_TICKS(20));
    (void)twatch_haptic_read(0x0C, &val);
    vTaskDelay(pdMS_TO_TICKS(400));

    if (!twatch_haptic_write(0x0C, 0) || !twatch_haptic_write(0x04, TWATCH_HAPTIC_EFFECT)) {
        goto done;
    }
    twatch_haptic_ready = true;

done:
    if (!twatch_haptic_ready && twatch_drv2605) {
        (void)twatch_haptic_write(0x0C, 0);
        (void)i2c_master_bus_rm_device(twatch_drv2605);
        twatch_drv2605 = NULL;
    }
    xSemaphoreGive(i2c_mutex);
}

// One brief, autonomous ROM effect per new touch. Skip feedback if the PMU is busy.
// Do not wait for playback, or change GUI event handling, on the input task.
void twatch_haptic_click(void)
{
    if (!twatch_haptic_ready || xSemaphoreTake(i2c_mutex, 0) != pdTRUE) {
        return;
    }
    const bool go_ok = twatch_haptic_write(0x0C, 1);
    if (!go_ok) {
        twatch_haptic_ready = false; // optional feature; retry after next boot
    }
    xSemaphoreGive(i2c_mutex);
}

esp_err_t power_init(void)
{
    I2C_CHECK_RET(_power_i2c_init());
    I2C_CHECK_RET(_power_i2c_attach_device(AXP2101_ADDR, &axp2101));

    axp2101_init();
    axp2101_enable_battery_adc();
    twatch_haptic_init();

    return ESP_OK;
}

void disable_usb_host(void) {}

void enable_usb_host(void) {}

esp_err_t power_shutdown(void) { return ESP_OK; }

esp_err_t power_screen_on(void) { return ESP_OK; }

esp_err_t power_backlight_on(const uint8_t brightness) { return ESP_OK; }

esp_err_t power_backlight_off(void) { return ESP_OK; }

esp_err_t power_camera_on(void) { return ESP_OK; }

esp_err_t power_camera_off(void) { return ESP_OK; }

uint16_t power_get_vbat(void)
{
    uint8_t data[2] = { 0 };
    if (!axp2101_battery_present() || !axp2101_read_telemetry(AXP2101_REG_BAT_VOLTAGE, data, sizeof(data))) {
        return 0;
    }
    // AXP2101 battery ADC: 13-bit result in millivolts.
    const uint16_t mv = ((uint16_t)(data[0] & 0x1F) << 8) | data[1];
    return mv >= 2500 && mv <= 4600 ? mv : 0;
}

uint8_t power_get_battery_status(void)
{
    const uint16_t vbat = power_get_vbat();
    if (!vbat) {
        return 0;
    }

    // The Jade API reports 0..5 bars, not a percent.
    uint8_t percent = 0;
    if (axp2101_read_telemetry(AXP2101_REG_BAT_PERCENT, &percent, 1) && percent <= 100) {
        return (percent + 19) / 20;
    }

    // Fall back to the voltage thresholds used by Jade V2 if the gauge is unavailable.
    if (vbat > 4000) {
        return 5;
    } else if (vbat > 3850) {
        return 4;
    } else if (vbat > 3700) {
        return 3;
    } else if (vbat > 3550) {
        return 2;
    } else if (vbat > 3400) {
        return 1;
    }
    return 0;
}

uint16_t power_get_ibat_charge(void) { return 0; }

uint16_t power_get_ibat_discharge(void) { return 0; }

bool power_get_battery_charging(void)
{
    uint8_t status = 0;
    return axp2101_battery_present() && axp2101_read_telemetry(AXP2101_REG_STATUS2, &status, 1)
        && ((status >> 5) == 1);
}

uint16_t power_get_vusb(void) { return 0; }

uint16_t power_get_iusb(void) { return 0; }

uint16_t power_get_temp(void) { return 0; }

bool usb_is_powered(void) { return false; }
