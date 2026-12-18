/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the closed style-token table and WCAG contrast. The palette is
 * ZclWallet v2.1.2-beta15's Greenback dark.qss; sizes are logical px.
 * Fixed privacy meanings: green is private, amber is public, red is
 * de-shield only; no blue except info. */
#include "gui/ui.h"

#define RGB(r, g, b) (((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))

#define C_RAIL RGB(0x08, 0x0a, 0x09)         /* left rail, menu bar, status bar */
#define C_RAIL_LINE RGB(0x16, 0x1b, 0x18)    /* rail, menu bar and status bar hairline */
#define C_APP RGB(0x0b, 0x0e, 0x0c)          /* window and page canvas */
#define C_CARD RGB(0x12, 0x17, 0x14)         /* elevated cards, groups, tables, dialogs */
#define C_INSET RGB(0x18, 0x1e, 0x1a)        /* inputs, secondary buttons, table insets */
#define C_HERO_BG RGB(0x14, 0x26, 0x1b)      /* Home private-balance hero */
#define C_HERO_BORDER RGB(0x23, 0x39, 0x2b)
#define C_LINE RGB(0x23, 0x2b, 0x26)         /* card, table and dialog hairlines */
#define C_CTRL RGB(0x2f, 0x3a, 0x33)         /* control borders */
#define C_TEXT RGB(0xe8, 0xec, 0xe9)
#define C_WHITE RGB(0xff, 0xff, 0xff)
#define C_DIM RGB(0x9a, 0xa5, 0x9d)
#define C_GREEN RGB(0x1c, 0x84, 0x47)        /* money-green primary fill */
#define C_HERO RGB(0x5f, 0xd3, 0x8d)         /* bright money-green text */
#define C_AMBER RGB(0xd9, 0x82, 0x2b)        /* public */
#define C_AMBER_TEXT RGB(0xf0, 0xb8, 0x78)
#define C_AMBER_TINT RGB(0x1f, 0x19, 0x12)
#define C_AMBER_LINE RGB(0x54, 0x3a, 0x1f)
#define C_AMBER_INK RGB(0x12, 0x0c, 0x06)    /* text on the amber fill */
#define C_RED RGB(0xc0, 0x39, 0x2b)          /* de-shield only */
#define C_DANGER_TEXT RGB(0xf0, 0x8a, 0x7e)
#define C_NAV_ON RGB(0x0f, 0x22, 0x18)       /* soft green nav pill */
#define C_PILL_GREEN RGB(0x15, 0x29, 0x1c)
#define C_PILL_AMBER RGB(0x2b, 0x20, 0x14)
#define C_PILL_RED RGB(0x2e, 0x19, 0x18)
#define C_MENU RGB(0x15, 0x1a, 0x17)
#define C_TOAST RGB(0x1f, 0x26, 0x21)

#define T GUI_FONT_TEXT
#define B GUI_FONT_STRONG

static const struct gui_theme_entry k_theme[GS_COUNT] = {
    [GS_SCREEN] = { C_TEXT, C_APP, 0, 0, 20, T },
    [GS_CARD] = { C_TEXT, C_CARD, C_LINE, 14, 20, T },
    [GS_CARD_WARN] = { C_AMBER_TEXT, C_AMBER_TINT, C_AMBER_LINE, 14, 18, B },
    [GS_TITLE] = { C_TEXT, C_CARD, 0, 0, 22, B },
    [GS_BODY] = { C_TEXT, C_CARD, 0, 0, 20, T },
    [GS_MUTED] = { C_DIM, C_CARD, 0, 0, 18, T },
    [GS_HERO] = { C_HERO, C_HERO_BG, 0, 0, 62, B },
    [GS_AMOUNT] = { C_TEXT, C_CARD, 0, 0, 20, B },
    [GS_BADGE_PRIVATE] = { C_HERO, C_PILL_GREEN, C_GREEN, 10, 16, B },
    [GS_BADGE_PUBLIC] = { C_AMBER_TEXT, C_PILL_AMBER, C_AMBER, 10, 16, B },
    [GS_BADGE_DANGER] = { C_DANGER_TEXT, C_PILL_RED, C_RED, 10, 16, B },
    [GS_BUTTON] = { C_TEXT, C_INSET, C_CTRL, 10, 18, B },
    [GS_BUTTON_PRIMARY] = { C_WHITE, C_GREEN, C_GREEN, 10, 18, B },
    [GS_BUTTON_DANGER] = { C_WHITE, C_RED, C_RED, 10, 18, B },
    [GS_INPUT] = { C_TEXT, C_INSET, C_CTRL, 10, 20, T },
    [GS_TABLE] = { C_TEXT, C_CARD, C_LINE, 14, 20, T },
    [GS_NAV] = { C_DIM, C_RAIL, 0, 10, 20, B },
    [GS_NAV_ACTIVE] = { C_WHITE, C_NAV_ON, 0, 10, 20, B },
    [GS_STATUS] = { C_DIM, C_RAIL, 0, 0, 16, T },
    [GS_TOAST] = { C_TEXT, C_TOAST, C_CTRL, 10, 18, T },
    [GS_DIALOG] = { C_TEXT, C_CARD, C_LINE, 14, 18, T },
    [GS_RAIL] = { C_DIM, C_RAIL, C_RAIL_LINE, 0, 18, T },
    [GS_NAV_ITEM] = { C_DIM, C_RAIL, 0, 10, 20, B },
    [GS_NAV_ITEM_ACTIVE] = { C_WHITE, C_NAV_ON, 0, 10, 20, B },
    [GS_NAV_ADV] = { C_DIM, C_RAIL, 0, 10, 18, T },
    [GS_NAV_ADV_ACTIVE] = { C_WHITE, C_NAV_ON, 0, 10, 18, T },
    [GS_PAGE] = { C_TEXT, C_APP, 0, 0, 20, T },
    [GS_GROUP] = { C_TEXT, C_CARD, C_LINE, 14, 20, T },
    [GS_GROUP_TITLE] = { C_DIM, C_CARD, 0, 0, 16, B },
    [GS_HERO_CARD] = { C_TEXT, C_HERO_BG, C_HERO_BORDER, 18, 20, T },
    [GS_HERO_CAPTION] = { C_DIM, C_HERO_BG, 0, 0, 16, B },
    [GS_HERO_AMOUNT_OK] = { C_HERO, C_HERO_BG, 0, 0, 62, B },
    [GS_HERO_AMOUNT_WARM] = { C_DIM, C_HERO_BG, 0, 0, 62, B },
    [GS_HERO_TOTAL] = { C_DIM, C_HERO_BG, 0, 0, 18, T },
    [GS_HERO_NOTE] = { C_DIM, C_HERO_BG, 0, 0, 16, T },
    [GS_BUTTON_SECONDARY] = { C_TEXT, C_INSET, C_CTRL, 10, 18, B },
    [GS_BUTTON_AMBER] = { C_AMBER_INK, C_AMBER, C_AMBER, 10, 18, B },
    [GS_CARD_AMBER] = { C_AMBER_TEXT, C_AMBER_TINT, C_AMBER_LINE, 14, 18, B },
    [GS_AMBER_TEXT] = { C_AMBER_TEXT, C_AMBER_TINT, 0, 0, 18, B },
    [GS_PILL_PRIVATE] = { C_HERO, C_PILL_GREEN, C_GREEN, 10, 16, B },
    [GS_PILL_PUBLIC] = { C_AMBER_TEXT, C_PILL_AMBER, C_AMBER, 10, 16, B },
    [GS_PILL_DESHIELD] = { C_DANGER_TEXT, C_PILL_RED, C_RED, 10, 16, B },
    [GS_AMOUNT_MONO] = { C_TEXT, C_CARD, 0, 0, 20, T },
    [GS_SYNC_PILL] = { C_DIM, C_APP, 0, 0, 18, B },
    [GS_BANNER_CONNECTING] = { C_WHITE, RGB(0x55, 0x55, 0x55), 0, 12, 18, B },
    /* Dark ink on #d9822b: white is only 2.8:1. */
    [GS_BANNER_SYNCING] = { C_AMBER_INK, C_AMBER, 0, 12, 18, B },
    [GS_BANNER_INFO] = { C_WHITE, RGB(0x2c, 0x5d, 0x8f), 0, 12, 18, B },
    [GS_BANNER_TEXT] = { C_WHITE, RGB(0x55, 0x55, 0x55), 0, 0, 18, B },
    [GS_MENUBAR] = { C_TEXT, C_RAIL, C_RAIL_LINE, 0, 18, T },
    [GS_MENUBAR_ITEM] = { C_TEXT, C_RAIL, 0, 6, 18, T },
    [GS_MENU_POPUP] = { C_TEXT, C_MENU, C_CTRL, 10, 20, T },
    [GS_MENU_ITEM] = { C_TEXT, C_MENU, 0, 6, 20, T },
    [GS_STATUSBAR] = { C_DIM, C_RAIL, C_RAIL_LINE, 0, 16, T },
    [GS_STATUS_LABEL] = { C_TEXT, C_RAIL, 0, 0, 16, T },
    [GS_STATUS_MSG] = { C_TEXT, C_RAIL, 0, 0, 16, B },
    /* Icons are vector shapes, not text: the shape colour is in .border. */
    [GS_ICON_OK] = { C_RAIL, C_RAIL, C_HERO, 0, 16, T },
    [GS_ICON_WARN] = { C_RAIL, C_RAIL, C_AMBER, 0, 16, T },
    [GS_ICON_CRIT] = { C_RAIL, C_RAIL, C_RED, 0, 16, T },
    [GS_WARN_TEXT] = { C_DANGER_TEXT, C_CARD, 0, 0, 20, T },
    [GS_INPUT_VALID] = { C_TEXT, C_INSET, C_HERO, 10, 20, T },
    [GS_INPUT_INVALID] = { C_TEXT, C_INSET, C_RED, 10, 20, T },
    [GS_TX_PENDING] = { C_AMBER, C_CARD, 0, 0, 20, T },
    [GS_STATUS_OK] = { C_HERO, C_CARD, 0, 0, 18, T },
    [GS_STATUS_WARN] = { C_AMBER_TEXT, C_CARD, 0, 0, 18, T },
    /* Backup reuses the same Greenback surfaces and unified Beta 15 type scale. */
    [GS_BACKUP_PAGE] = { C_TEXT, C_APP, 0, 0, 18, T },
    [GS_BACKUP_CARD] = { C_TEXT, C_CARD, C_LINE, 14, 18, T },
    [GS_BACKUP_CAPTION] = { C_DIM, C_CARD, 0, 0, 16, B },
    [GS_BACKUP_BODY] = { C_TEXT, C_CARD, 0, 0, 18, T },
    [GS_BACKUP_MUTED] = { C_DIM, C_CARD, 0, 0, 16, T },
    [GS_BACKUP_OK] = { C_HERO, C_CARD, 0, 0, 18, T },
    [GS_BACKUP_WARN] = { C_AMBER_TEXT, C_CARD, 0, 0, 18, T },
    [GS_BACKUP_WORD] = { C_TEXT, C_INSET, C_LINE, 8, 18, T },
    [GS_BACKUP_WORD_NUM] = { C_DIM, C_INSET, 0, 0, 16, T },
    [GS_BACKUP_ROW] = { C_TEXT, C_INSET, C_LINE, 10, 18, T },
    [GS_BACKUP_BTN] = { C_TEXT, C_INSET, C_CTRL, 10, 18, B },
    [GS_BACKUP_INPUT] = { C_TEXT, C_INSET, C_CTRL, 10, 18, T },
    [GS_BRAND_NAME] = { C_WHITE, C_RAIL, 0, 0, 23, B },
    [GS_BRAND_SUB] = { C_DIM, C_RAIL, 0, 0, 15, T },
    [GS_KPI] = { C_TEXT, C_CARD, 0, 0, 28, B },
    [GS_KPI_OK] = { C_HERO, C_CARD, 0, 0, 28, B },
};

const struct gui_theme_entry *gui_theme(enum gui_style s)
{
    return &k_theme[s < GS_COUNT ? s : GS_BODY];
}

static int64_t lin(uint32_t c8)
{
    /* sRGB to linear (x1e6). Used by the contrast test only; b^2.4 is
     * b^2 * b^0.4 with b^0.4 from Newton iteration on y^5 = b^2. */
    double c = (double)c8 / 255.0;
    if (c <= 0.03928) return (int64_t)(c / 12.92 * 1000000.0);
    double b = (c + 0.055) / 1.055, y = 1.0;
    for (int i = 0; i < 40; i++)
        y = y - (y * y * y * y * y - b * b) / (5.0 * y * y * y * y);
    return (int64_t)(b * b * y * 1000000.0);
}

int32_t gui_contrast_x100(uint32_t a, uint32_t b)
{
    int64_t la = (lin((a >> 16) & 255u) * 2126 + lin((a >> 8) & 255u) * 7152 +
                  lin(a & 255u) * 722) / 10000;
    int64_t lb = (lin((b >> 16) & 255u) * 2126 + lin((b >> 8) & 255u) * 7152 +
                  lin(b & 255u) * 722) / 10000;
    if (la < lb) { int64_t t = la; la = lb; lb = t; }
    return (int32_t)(((la + 50000) * 100) / (lb + 50000));
}
