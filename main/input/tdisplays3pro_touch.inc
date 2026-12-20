// Optional touchscreen, specific to the T-Display S3 Pro Camera.
// The SY6970 PMU already owns I2C0 (GPIO5/GPIO6); never create/delete that bus here.
// Vendor hardware examples use the CST226SE (0x5a), while the product wiki lists
// CST816S (0x15). Try the former first, then the latter, without assuming that
// a missing optional touch controller is a fatal error.
#include "gui.h"
#include "jade_tasks.h"

#include <driver/gpio.h>
#include <driver/i2c_master.h>
#include <freertos/semphr.h>

#define PRO_TOUCH_CST226_ADDR 0x5a
#define PRO_TOUCH_CST816_ADDR 0x15
#define PRO_TOUCH_RESET GPIO_NUM_13
#define PRO_TOUCH_TIMEOUT_MS 25
#define PRO_TOUCH_POLL_MS 30

static i2c_master_dev_handle_t pro_touch_dev;
static bool pro_touch_is_cst226;
static SemaphoreHandle_t pro_touch_io_lock;
static TaskHandle_t pro_touch_task_handle;
static bool pro_touch_paused;
static uint32_t pro_touch_epoch;

typedef enum {
    PRO_TOUCH_INVALID,
    PRO_TOUCH_RELEASED,
    PRO_TOUCH_PRESSED,
    PRO_TOUCH_HOME,
} pro_touch_state_t;

// Only a validated, single-finger report may start or continue a tap.
// A malformed packet or bus error is NOT equivalent to lifting the finger.
static pro_touch_state_t pro_touch_decode_cst226(const uint8_t* data, uint16_t* x, uint16_t* y)
{
    // The capacitive HOME pad has a dedicated CST226SE report, independent
    // of the display coordinates. The vendor detects this before point reports.
    if (data[0] == 0x83 && data[1] == 0x17 && data[5] == 0x80) {
        return PRO_TOUCH_HOME;
    }
    if (data[6] != 0xab || data[5] == 0x80) {
        return PRO_TOUCH_INVALID;
    }
    const uint8_t count = data[5] & 0x7f;
    if (count == 0 || data[0] == 0xab) {
        return PRO_TOUCH_RELEASED;
    }
    if (count != 1) {
        return PRO_TOUCH_INVALID;
    }
    *x = ((uint16_t)data[1] << 4) | (data[3] >> 4);
    *y = ((uint16_t)data[2] << 4) | (data[3] & 0x0f);
    return PRO_TOUCH_PRESSED;
}

static pro_touch_state_t pro_touch_decode_cst816(const uint8_t* data, uint16_t* x, uint16_t* y)
{
    // Five bytes beginning at register 0x02: count, XH, XL, YH, YL.
    if (data[0] == 0) {
        return PRO_TOUCH_RELEASED;
    }
    if (data[0] != 1) {
        return PRO_TOUCH_INVALID;
    }
    *x = ((uint16_t)(data[1] & 0x0f) << 8) | data[2];
    *y = ((uint16_t)(data[3] & 0x0f) << 8) | data[4];
    return PRO_TOUCH_PRESSED;
}

static pro_touch_state_t pro_touch_read(uint16_t* x, uint16_t* y)
{
    if (pro_touch_is_cst226) {
        const uint8_t reg = 0x00;
        uint8_t data[28];
        if (i2c_master_transmit_receive(pro_touch_dev, &reg, 1, data, sizeof(data), PRO_TOUCH_TIMEOUT_MS) != ESP_OK) {
            return PRO_TOUCH_INVALID;
        }
        const pro_touch_state_t state = pro_touch_decode_cst226(data, x, y);
        if (state == PRO_TOUCH_RELEASED && data[0] != 0xab) {
            // Clear/acknowledge the finished report as in the vendor driver.
            const uint8_t ack[] = { 0x00, 0xab };
            if (i2c_master_transmit(pro_touch_dev, ack, sizeof(ack), PRO_TOUCH_TIMEOUT_MS) != ESP_OK) {
                return PRO_TOUCH_INVALID;
            }
        }
        return state;
    }
    const uint8_t reg = 0x02;
    uint8_t data[5];
    if (i2c_master_transmit_receive(pro_touch_dev, &reg, 1, data, sizeof(data), PRO_TOUCH_TIMEOUT_MS) != ESP_OK) {
        return PRO_TOUCH_INVALID;
    }
    return pro_touch_decode_cst816(data, x, y);
}

static bool pro_touch_map(uint16_t raw_x, uint16_t raw_y, uint16_t* x, uint16_t* y)
{
    // Portrait-native touch panel, landscape Jade GUI. The LCD Y offset is
    // an address-space offset, not a physical strip of touch-sensitive pixels.
    if (raw_x >= CONFIG_DISPLAY_HEIGHT || raw_y >= CONFIG_DISPLAY_WIDTH) {
        return false;
    }
    uint16_t px = raw_y;
    // The LilyGO CapacitiveTouch example uses swapXY + mirrorY with the
    // ST7796 rotation-1 MADCTL (MV), which is also Jade's default orientation.
    // The mirror configuration switches remain optional calibration overrides.
    uint16_t py = CONFIG_DISPLAY_HEIGHT - 1 - raw_x;
#ifdef CONFIG_TDISPLAYS3PRO_TOUCH_MIRROR_X
    px = CONFIG_DISPLAY_WIDTH - 1 - px;
#endif
#ifdef CONFIG_TDISPLAYS3PRO_TOUCH_MIRROR_Y
    py = CONFIG_DISPLAY_HEIGHT - 1 - py;
#endif
    // gui_touch_update() mirrors X itself. Supply the corresponding flipped Y.
    if (gui_get_flipped_orientation()) {
        py = CONFIG_DISPLAY_HEIGHT - 1 - py;
    }
    *x = px;
    *y = py + CONFIG_DISPLAY_OFFSET_Y;
    return true;
}

static void pro_touch_task(void* ignored)
{
    bool armed = false;
    bool home_latched = false;
    uint32_t epoch = __atomic_load_n(&pro_touch_epoch, __ATOMIC_ACQUIRE);
    uint16_t last_x = 0;
    uint16_t last_y = 0;
    while (true) {
        const uint32_t current_epoch = __atomic_load_n(&pro_touch_epoch, __ATOMIC_ACQUIRE);
        if (epoch != current_epoch || __atomic_load_n(&pro_touch_paused, __ATOMIC_ACQUIRE)) {
            gui_touch_cancel();
            armed = false;
            epoch = current_epoch;
        }
        if (!__atomic_load_n(&pro_touch_paused, __ATOMIC_ACQUIRE)
            && xSemaphoreTake(pro_touch_io_lock, pdMS_TO_TICKS(PRO_TOUCH_TIMEOUT_MS)) == pdTRUE) {
            uint16_t raw_x = 0;
            uint16_t raw_y = 0;
            pro_touch_state_t state = PRO_TOUCH_INVALID;
            if (!__atomic_load_n(&pro_touch_paused, __ATOMIC_ACQUIRE)) {
                state = pro_touch_read(&raw_x, &raw_y);
            }
            xSemaphoreGive(pro_touch_io_lock);
            if (__atomic_load_n(&pro_touch_paused, __ATOMIC_ACQUIRE)
                || epoch != __atomic_load_n(&pro_touch_epoch, __ATOMIC_ACQUIRE)) {
                gui_touch_cancel();
                armed = false;
            } else if (state == PRO_TOUCH_RELEASED) {
                home_latched = false;
                if (armed) {
                    gui_touch_update(last_x, last_y, false);
                }
                armed = true;
            } else if (state == PRO_TOUCH_HOME) {
                gui_touch_cancel();
                // HOME is cancel-only. It must not depend on a preceding
                // valid screen-touch report or a previous camera pause.
                if (!home_latched) {
                    home_latched = gui_touch_home();
                }
                armed = false; // normal screen taps still require a release
            } else if (state == PRO_TOUCH_PRESSED && armed && pro_touch_map(raw_x, raw_y, &last_x, &last_y)) {
                home_latched = false;
                gui_touch_update(last_x, last_y, true);
            } else {
                // Require a genuine release before starting another touch,
                // including after errors, out-of-range data or multitouch.
                gui_touch_cancel();
                armed = false;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(PRO_TOUCH_POLL_MS));
    }
}

// Common camera lifecycle hooks are used as pause/resume here rather than
// destroying or re-creating I2C0. Both physical navigation buttons and
// the select button remain registered even if touch cannot be initialized.
void touchscreen_init(void)
{
    if (pro_touch_task_handle) {
        __atomic_add_fetch(&pro_touch_epoch, 1, __ATOMIC_ACQ_REL);
        __atomic_store_n(&pro_touch_paused, false, __ATOMIC_RELEASE);
        return;
    }
    // A previous optional initialization failed; don't reset/retry on every scan.
    if (pro_touch_io_lock) {
        return;
    }
    pro_touch_io_lock = xSemaphoreCreateMutex();
    if (!pro_touch_io_lock) {
        return;
    }

    i2c_master_bus_handle_t bus = NULL;
    if (i2c_master_get_bus_handle(I2C_NUM_0, &bus) != ESP_OK || !bus) {
        return;
    }

    if (gpio_set_direction(PRO_TOUCH_RESET, GPIO_MODE_OUTPUT) != ESP_OK
        || gpio_set_level(PRO_TOUCH_RESET, 0) != ESP_OK) {
        return;
    }
    vTaskDelay(pdMS_TO_TICKS(100));
    if (gpio_set_level(PRO_TOUCH_RESET, 1) != ESP_OK) {
        return;
    }
    vTaskDelay(pdMS_TO_TICKS(100));

    pro_touch_is_cst226 = i2c_master_probe(bus, PRO_TOUCH_CST226_ADDR, PRO_TOUCH_TIMEOUT_MS) == ESP_OK;
    const i2c_device_config_t cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = pro_touch_is_cst226 ? PRO_TOUCH_CST226_ADDR : PRO_TOUCH_CST816_ADDR,
        .scl_speed_hz = CONFIG_I2C_MASTER_CLK,
    };
    if (i2c_master_bus_add_device(bus, &cfg, &pro_touch_dev) != ESP_OK) {
        return;
    }

    if (pro_touch_is_cst226) {
        // Vendor initialization returns the controller to normal reporting mode.
        const uint8_t normal_mode[] = { 0xd1, 0x09 };
        if (i2c_master_transmit(pro_touch_dev, normal_mode, sizeof(normal_mode), PRO_TOUCH_TIMEOUT_MS) != ESP_OK) {
            (void)i2c_master_bus_rm_device(pro_touch_dev);
            pro_touch_dev = NULL;
            return;
        }
    }

    if (xTaskCreatePinnedToCore(pro_touch_task, "pro touch", 3 * 1024, NULL, JADE_TASK_PRIO_WHEEL,
            &pro_touch_task_handle, JADE_CORE_PRIMARY) != pdPASS) {
        (void)i2c_master_bus_rm_device(pro_touch_dev);
        pro_touch_dev = NULL;
        pro_touch_task_handle = NULL;
    }
}

bool s3pro_touch_pause(void)
{
    if (!pro_touch_task_handle) {
        return true;
    }
    __atomic_store_n(&pro_touch_paused, true, __ATOMIC_RELEASE);
    __atomic_add_fetch(&pro_touch_epoch, 1, __ATOMIC_ACQ_REL);
    // Drain any in-flight finite touch transfer before camera init.
    // Never lock the PMU's mutex or remove its bus.
    if (xSemaphoreTake(pro_touch_io_lock, pdMS_TO_TICKS(200)) != pdTRUE) {
        return false;
    }
    xSemaphoreGive(pro_touch_io_lock);
    return true;
}

void touchscreen_deinit(void) { (void)s3pro_touch_pause(); }
