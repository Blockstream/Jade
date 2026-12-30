#ifndef AMALGAMATED_BUILD
#include "k_quirc.h"
#include <string.h>

#include "camera.h"
#include "idletimer.h"
#include "jade_assert.h"
#include "qrscan.h"
#include "sensitive.h"
#include "utils/util.h"

#define SCAN_MARGIN 20

// Inspect qrcodes and try to extract payload - whether any were seen and any
// string data extracted are stored in the qr_data struct passed.
static bool qr_extract_payload(qr_data_t* qr_data)
{
    JADE_ASSERT(qr_data);
    JADE_ASSERT(qr_data->q);

    qr_data->data[0] = '\0';
    qr_data->len = 0;

    const int count = k_quirc_count(qr_data->q);
    if (count <= 0) {
        return false;
    }
    JADE_LOGI("Detected %d QR codes in image.", count);

    // Store the first string we manage to extract - initialise to empty string.
    k_quirc_result_t result;
    SENSITIVE_PUSH(&result, sizeof(result));

    // Look for a string
    for (int i = 0; i < count; ++i) {
        const k_quirc_error_t error_status = k_quirc_decode(qr_data->q, i, &result);
        if (error_status != K_QUIRC_SUCCESS) {
            JADE_LOGW("QUIRC error %s", k_quirc_strerror(error_status));
        } else if (!result.valid) {
            JADE_LOGW("QUIRC invalid result");
        } else if (result.data.data_type & K_QUIRC_DATA_TYPE_KANJI) {
            // NOTE: data_type is a bitmask of every segment mode in the symbol,
            // so this must be a mask test. An equality test passed any
            // mixed-mode code that ended in another mode - eg. a Kanji segment
            // followed by a one-byte segment reported BYTE, and its Shift-JIS
            // bytes reached the string handling below.
            JADE_LOGW("QUIRC unexpected data type: %d", result.data.data_type);
        } else if (!result.data.payload_len) {
            JADE_LOGW("QUIRC empty string");
        } else if (result.data.payload_len >= sizeof(qr_data->data)) {
            JADE_LOGW("QUIRC data too long to handle: %u", result.data.payload_len);
            JADE_ASSERT(result.data.payload_len <= sizeof(result.data.payload));
        } else {
            // The payload appears to be a nul terminated string, but the
            // 'payload_len' seems to be the string length not including that
            // terminator.
            // To avoid any confusion or grey areas, we copy the bytes,
            // and then explicitly add the nul terminator ourselves.
            memcpy(qr_data->data, result.data.payload, result.data.payload_len);
            qr_data->data[result.data.payload_len] = '\0';
            qr_data->len = result.data.payload_len;
            SENSITIVE_POP(&result);
            return true;
        }
    }
    SENSITIVE_POP(&result);
    return false;
}

// Look for qr-codes, and if found extract any string data into the camera_data passed
static bool qr_recognize(
    const size_t width, const size_t height, const uint8_t* data, const size_t len, void* ctx_qr_data)
{
    JADE_ASSERT(data);
    JADE_ASSERT(ctx_qr_data);
    JADE_ASSERT(len == width * height);

    qr_data_t* const qr_data = (qr_data_t*)ctx_qr_data;
    JADE_ASSERT(qr_data);
    JADE_ASSERT(qr_data->q);

    // Checked qr image buffer exists and is an acceptable size
    int quirc_width = 0, quirc_height = 0;
    uint8_t* const quirc_image = k_quirc_begin(qr_data->q, &quirc_width, &quirc_height);
    JADE_ASSERT(quirc_image);
    JADE_ASSERT(quirc_width <= width);
    JADE_ASSERT(quirc_height <= height);

    if (quirc_width == width && quirc_height == height) {
        // Whole image optimisation
        memcpy(quirc_image, data, len);
    } else {
        // Crop to central area of image
        const uint16_t xoffset = (width - quirc_width) / 2;
        const uint16_t yoffset = (height - quirc_height) / 2;
        for (uint16_t y = 0; y < quirc_height; ++y) {
            memcpy(quirc_image + (y * quirc_width), data + ((y + yoffset) * width) + xoffset, quirc_width);
        }
    }
    k_quirc_end(qr_data->q, false);

    // If no QR data can be recognised/extracted, return false
    if (!qr_extract_payload(qr_data) || !qr_data->len) {
        qr_data->len = 0;
        return false;
    }

    // If we have extracted data and we have an additional validation
    // function, run that function now - clear the data and return false
    // if it fails.  Otherwise all good.
    if (qr_data->is_valid && !qr_data->is_valid(qr_data)) {
        qr_data->len = 0;
        return false;
    }

    // Make the completed QR image capture count as 'activity' against the idle timer
    idletimer_register_activity(true);

    // QR data was extracted and validated - return true
    return true;
}

#ifdef CONFIG_DEBUG_MODE
// Function to scan single image - may be useful for testing
bool scan_qr(const size_t width, const size_t height, const uint8_t* data, const size_t len, qr_data_t* qr_data)
{
    JADE_ASSERT(qr_data);
    JADE_ASSERT(!qr_data->q);

    // Create the quirc structs
    qr_data->q = k_quirc_new();
    JADE_ASSERT(qr_data->q);

    // Also correctly size the internal image buffer since we know the size of the camera images.
    const uint16_t scan_width = min_u16(CAMERA_IMAGE_WIDTH, CAMERA_IMAGE_HEIGHT) - SCAN_MARGIN;
    const int qret = k_quirc_resize(qr_data->q, scan_width, scan_width);
    JADE_ASSERT(qret == 0);
    qr_data->len = 0;

    JADE_LOGE("SCAN WIDTH: %u", scan_width);
    JADE_LOGE("SCAN HEIGHT: %u", scan_width);

    const bool ret = qr_recognize(width, height, data, len, qr_data);

    // Destroy the quirc structs created above
    k_quirc_destroy(qr_data->q);
    qr_data->q = NULL;

    // Any scanned qr code will be in the qr_data passed
    return ret && qr_data->len > 0;
}
#endif // CONFIG_DEBUG_MODE

// Main entry point to run camera task to capture frames and scan each
// image until a valid qr-code is found ('valid' as defined by the caller).
bool jade_camera_scan_qr(
    qr_data_t* qr_data, const char* text_label, const qr_guide_type_t qr_guide_type, const char* help_url)
{
    JADE_ASSERT(qr_data);
    // text_label is optional
    JADE_ASSERT(qr_guide_type != QR_GUIDE_HIDE);
    // help_url is optional

#ifdef CONFIG_HAS_CAMERA
    // Remember the activity that was showing before the camera
    gui_activity_t* const prev_act = gui_current_activity();

    // Create the quirc structs (reused for each frame) - destroyed below
    JADE_ASSERT(!qr_data->q);
    qr_data->q = k_quirc_new();
    JADE_ASSERT(qr_data->q);

    // Also correctly size the internal image buffer since we know the size of the camera images.
    // This image buffer is then reused for every camera image frame processed.
    const uint16_t scan_width = min_u16(CAMERA_IMAGE_WIDTH, CAMERA_IMAGE_HEIGHT) - SCAN_MARGIN;
    const int qret = k_quirc_resize(qr_data->q, scan_width, scan_width);
    JADE_ASSERT(qret == 0);
    qr_data->len = 0;

    JADE_LOGE("SCAN WIDTH: %u", scan_width);
    JADE_LOGE("SCAN HEIGHT: %u", scan_width);

    // Run the camera task trying to interpret frames as qr-codes
    const bool show_camera_ui = true;
    const bool show_click_button = false;
    gui_activity_t* camera_act = NULL;
    jade_camera_process_images(qr_recognize, qr_data, show_camera_ui, text_label, show_click_button, qr_guide_type,
        help_url, qr_data->progress_bar, &camera_act);

#if defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAYS3PROCAMERA) && defined(CONFIG_DISPLAY_TOUCH_DIRECT)
    // HOME must cancel even if QR recognition completed concurrently with
    // the request. Do not return or use that scan result.
    if (gui_s3pro_home_pending()) {
        memset(qr_data->data, 0, sizeof(qr_data->data));
        qr_data->len = 0;
    }
#endif

    // Destroy the camera activity that was created by the camera task
    // and restore the previous activity.
    if (camera_act) {
        gui_destroy_current_activity(camera_act, prev_act);
    }

    // Destroy the quirc structs created above
    k_quirc_destroy(qr_data->q);
    qr_data->q = NULL;

    // Any scanned qr code will be in the qr_data passed
    return qr_data->len > 0;
#else // CONFIG_HAS_CAMERA
    JADE_LOGW("No camera supported for this device");
    await_error("No camera detected");
    return false;
#endif
}
#endif // AMALGAMATED_BUILD
