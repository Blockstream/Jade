#ifndef AMALGAMATED_BUILD
#include "input.h"
#include "sdkconfig.h"

#if defined(CONFIG_ETH_USE_OPENETH)
#include <input/noinput.inc>
#elif defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAYS3PROCAMERA)
#include <input/navbtns.inc>
#include <input/selectbtn.inc>
#ifdef CONFIG_DISPLAY_TOUCH_DIRECT
#include <input/tdisplays3pro_touch.inc>
#endif
#elif defined(CONFIG_DISPLAY_TOUCHSCREEN)
#include <input/touchscreen.inc>
#elif defined(CONFIG_BOARD_TYPE_M5_STICKC_PLUS) || defined(CONFIG_INPUT_ONE_BUTTON_MODE)
#include <input/singlebtn.inc>
#elif defined(CONFIG_BOARD_TYPE_JADE)
#include <input/selectbtn.inc>
#include <input/wheel.inc>
#else
#include <input/navbtns.inc>
#include <input/selectbtn.inc>
#endif

void input_init(void)
{
    navigation_init();
    select_init();
#if defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAYS3PROCAMERA) && defined(CONFIG_DISPLAY_TOUCH_DIRECT)
    touchscreen_init();
#endif
}
#endif // AMALGAMATED_BUILD
