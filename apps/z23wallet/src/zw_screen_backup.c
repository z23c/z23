/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/cleanse.h"
#include "zw.h"

const char zw_backup_unsupported[] = "This node does not support 24-word recovery phrases.";
const char *const zw_backup_quiz_ids[ZW_BACKUP_CHECKS] = {"backup_check1", "backup_check2", "backup_check3"};

bool zw_backup_fingerprint(const char *text)
{
    size_t n = strspn(text, "0123456789abcdefABCDEF");
    return n && n <= 64 && !text[n];
}

const char *zw_backup_next_word(const char *s, size_t *n)
{
    const char *space = " \t\r\n\v\f";
    s += strspn(s, space);
    *n = strcspn(s, space);
    return s;
}

static int zw_backup_address_cmp(const void *key, const void *row)
{
    return strcmp(key, ((const struct zw_bal_row *)row)->addr);
}

const struct zw_bal_row *zw_backup_balance(const struct zw_balances *b, const char *addr)
{
    const struct zw_bal_row *row = b ? bsearch(addr, b->rows, b->n, sizeof(b->rows[0]), zw_backup_address_cmp) : NULL;
    return row && row->zat > 0 ? row : NULL;
}

static bool zw_backup_has_funds(const struct zw_model *m)
{
    const struct zw_backup_coverage *c = &m->phrase->coverage;
    for (size_t i = 0; m->rcv.fresh && i < c->n; i++)
        if (zw_backup_balance(m->bal, c->addresses[i])) return true;
    return false;
}

bool zw_backup_reminder(const struct zw_model *m)
{
    return m->phrase_supported && (!m->phrase->verified || zw_backup_has_funds(m));
}

void zw_backup_reminder_build(struct gui_tree *t, const struct zw_model *m)
{
    gui_box(t, "backup_reminder", GUI_COL, GS_CARD_AMBER);
    gui_attr(t, GUI_A_PAD, 12);
    gui_attr(t, GUI_A_GAP, 8);
    gui_text(t, "backup_reminder_text", GS_AMBER_TEXT, m->phrase->verified ?
             "Some older addresses hold money that your recovery phrase doesn't cover." :
             "Write down your 24-word recovery phrase. If this computer is lost and you have no backup, "
             "your coins are gone forever.");
    gui_flag(t, GUI_F_WRAP);
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_button(t, "backup_open", GS_BUTTON_AMBER, "Open Backup", "nav.backup");
    gui_end(t);
    gui_end(t);
}

static void zw_backup_grid(struct gui_tree *t, const struct zw_phrase_view *p)
{
    gui_box(t, "backup_grid", GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    for (unsigned col = 0; col < 4; col++) {
        gui_box(t, NULL, GUI_COL, GS_BODY);
        gui_attr(t, GUI_A_GROW, 1);
        gui_attr(t, GUI_A_GAP, 4);
        for (unsigned row = 0; row < 6; row++) {
            unsigned i = col * 6 + row;
            char id[20], cell[24];
            snprintf(id, sizeof(id), "backup_word%u", i + 1);
            snprintf(cell, sizeof(cell), "%u. %s", i + 1, p->words[i]);
            gui_text(t, id, GS_BODY, cell);
            gui_flag(t, GUI_F_SECRET);
            memory_cleanse(cell, sizeof(cell));
        }
        gui_end(t);
    }
    gui_end(t);
}

static void zw_backup_quiz(struct gui_tree *t, const struct zw_phrase_view *p)
{
    gui_text(t, NULL, GS_BODY, "From your paper, type these 3 words:");
    gui_box(t, "backup_quiz", GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    for (unsigned i = 0; i < ZW_BACKUP_CHECKS; i++) {
        char label[16];
        snprintf(label, sizeof(label), "Word #%u", p->asked[i] + 1u);
        gui_box(t, NULL, GUI_COL, GS_BODY);
        gui_attr(t, GUI_A_GAP, 4);
        gui_attr(t, GUI_A_GROW, 1);
        gui_text(t, NULL, GS_MUTED, label);
        gui_input(t, zw_backup_quiz_ids[i], GUI_IN_SECRET, NULL, label, 32);
        gui_end(t);
    }
    gui_end(t);
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_button(t, "backup_check", GS_BUTTON_PRIMARY, "Check", "phrase.check");
    gui_end(t);
    if (p->check_error) {
        gui_text(t, "backup_check_error", GS_WARN_TEXT, p->check_error);
        gui_flag(t, GUI_F_WRAP);
    }
}

static void zw_backup_phrase_buttons(struct gui_tree *t, const struct zw_phrase_view *p)
{
    bool showing = p->words[0][0] != 0;
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_button(t, showing ? "phrase_hide" : "phrase_show", GS_BUTTON,
               showing ? "Hide phrase" : "Show phrase", showing ? "phrase.hide" : "phrase.show");
    if (!showing && p->pending) gui_flag(t, GUI_F_DISABLED);
    if (showing && !p->checking && !p->verified)
        gui_button(t, "backup_wrote", GS_BUTTON_PRIMARY, "I wrote it down", "phrase.quiz");
    gui_end(t);
}

static void zw_backup_phrase_card(struct gui_tree *t, const struct zw_phrase_view *p)
{
    zw_group_begin(t, "backup_phrase", "Recovery phrase", 16, 14, false);
    gui_text(t, NULL, GS_MUTED, "Write these words on paper and keep it safe. Anyone with them can spend your money.");
    gui_flag(t, GUI_F_WRAP);
    const char *status = p->verified ? "Written down and verified" : "Not written down yet";
    if (!p->available) status = "Recovery phrase unavailable (wallet may be locked or has no HD seed)";
    gui_text(t, "phrase_status", p->available ? (p->verified ? GS_PILL_PRIVATE : GS_PILL_PUBLIC) : GS_MUTED, status);
    gui_flag(t, GUI_F_WRAP);
    if (p->fingerprint[0]) {
        char fp[40];
        snprintf(fp, sizeof(fp), "Seed fingerprint: %.16s", p->fingerprint);
        gui_text(t, "phrase_fingerprint", GS_MUTED, fp);
    }
    if (p->checking) zw_backup_quiz(t, p);
    else if (p->words[0][0]) zw_backup_grid(t, p);
    if (p->available) zw_backup_phrase_buttons(t, p);
    if (p->success) gui_text(t, "backup_verified", GS_PILL_PRIVATE, "Recovery phrase verified and recorded.");
    zw_group_end(t, 16, 12);
}

static void zw_backup_funded_card(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_backup_coverage *c = &m->phrase->coverage;
    zw_group_begin(t, "backup_funded", "Not in your phrase", 16, 14, false);
    for (size_t i = 0; i < c->n; i++) {
        const struct zw_bal_row *r = zw_backup_balance(m->bal, c->addresses[i]);
        if (!r) continue;
        char amount[64], action[24];
        zw_amount_format_net(r->zat, amount, sizeof(amount), zw_test_coin_units(m));
        snprintf(action, sizeof(action), "phrase.move.%u", (unsigned)i);
        gui_box(t, NULL, GUI_ROW, GS_BODY);
        gui_attr(t, GUI_A_GAP, 8);
        gui_text(t, NULL, GS_MUTED, r->addr);
        gui_flag(t, GUI_F_WRAP);
        gui_attr(t, GUI_A_GROW, 1);
        gui_text(t, NULL, GS_AMOUNT_MONO, amount);
        gui_button(t, action, GS_BUTTON, "Move", action);
        gui_end(t);
    }
    if (c->more) gui_text(t, NULL, GS_MUTED, "Showing up to 32 funded addresses.");
    zw_group_end(t, 16, 12);
}

static void zw_backup_restore_card(struct gui_tree *t, const struct zw_phrase_view *p)
{
    bool busy = p->pending == ZW_PHRASE_RESTORE;
    bool ready = p->restore_words == ZW_BACKUP_WORDS;
    zw_group_begin(t, "backup_restore", "Restore from a phrase", 16, 14, false);
    gui_input(t, ZW_PHRASE_INPUT, GUI_IN_SECRET, NULL, "word1 word2 word3 ...", ZW_PHRASE_CAP - 1);
    if (busy) gui_flag(t, GUI_F_DISABLED);
    char count[40];
    snprintf(count, sizeof(count), "%u / 24 words", p->restore_words);
    gui_text(t, "backup_word_count", ready ? GS_HERO_CAPTION : GS_MUTED,
             busy ? "Restoring and rescanning..." : ready ? "Ready: 24 words" : count);
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_button(t, "phrase_restore", GS_BUTTON_PRIMARY, "Restore", "phrase.restore");
    if (!ready || p->pending) gui_flag(t, GUI_F_DISABLED);
    gui_end(t);
    zw_group_end(t, 16, 12);
}

void zw_screen_backup_build(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_phrase_view *p = m->phrase;
    gui_box(t, "backup_page", GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_GAP, 12);
    gui_flag(t, GUI_F_SCROLL_Y);
    zw_backup_phrase_card(t, p);
    if (zw_backup_has_funds(m)) zw_backup_funded_card(t, m);
    zw_backup_restore_card(t, p);
    if (p->message[0]) {
        gui_text(t, "backup_message", GS_BODY, p->message);
        gui_flag(t, GUI_F_WRAP);
    }
    gui_end(t);
}

void zw_backup_dialog(struct gui_tree *t, const struct zw_model *m)
{
    bool confirm = m->menu == ZW_MENU_RESTORE;
    gui_dialog(t, "backup_dialog", confirm ? "Restore from a phrase" : "Recovery phrase", "menu.close");
    gui_attr(t, GUI_A_W, 480);
    const char *message = zw_backup_unsupported;
    if (confirm) message = "Keep existing keys and restore addresses from this 24-word phrase? This triggers a chain rescan.";
    else if (m->phrase && m->phrase->pending == ZW_PHRASE_INFO) message = "Checking recovery phrase support...";
    gui_text(t, "backup_question", GS_BODY, message);
    gui_flag(t, GUI_F_WRAP);
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_button(t, "backup_cancel", GS_BUTTON, confirm ? "Cancel" : "Close", "menu.close");
    if (confirm) gui_button(t, "backup_confirm", GS_BUTTON_PRIMARY, "Restore", "phrase.confirm");
    gui_end(t);
    gui_end(t);
}
