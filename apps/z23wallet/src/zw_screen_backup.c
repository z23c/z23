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
    size_t n = zw_hex_span(text);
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

static void zw_backup_add_funded(struct zw_backup_coverage *c, const char *addr)
{
    for (size_t i = 0; i < c->n; i++)
        if (!strcmp(c->addresses[i], addr)) return;
    if (c->n == ZW_BACKUP_FUNDED) c->more = true;
    else zw_copy(c->addresses[c->n++], sizeof(c->addresses[0]), addr);
}

bool zw_backup_coverage_update(struct zw_phrase_view *p, const struct zw_balances *b)
{
    struct zw_backup_coverage next = {0};
    for (size_t i = 0, n = b && b->n ? json_size(&p->uncovered) : 0; i < n && !next.more; i++) {
        const char *addr = json_get_str(json_at(&p->uncovered, i));
        if (zw_backup_balance(b, addr)) zw_backup_add_funded(&next, addr);
    }
    bool changed = p->coverage.n != next.n || p->coverage.more != next.more ||
                   memcmp(p->coverage.addresses, next.addresses, sizeof(next.addresses)) != 0;
    p->coverage = next;
    return changed;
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
    zw_box_inset(t, "backup_reminder", GUI_COL, GS_CARD_AMBER, 12, 8);
    zw_text_wrap(t, "backup_reminder_text", GS_AMBER_TEXT, m->phrase->verified ?
             "Some older addresses hold money that your recovery phrase doesn't cover." :
             "Write down your 24-word recovery phrase. If this computer is lost and you have no backup, "
             "your coins are gone forever.");
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_button(t, "backup_open", GS_BUTTON_AMBER, "Open Backup", "nav.backup");
    gui_end(t);
    gui_end(t);
}

/* Elevated Greenback card: fill, 1 px border, caption inside the top-left. */
static void zw_backup_card_begin(struct gui_tree *t, const char *id, const char *title)
{
    gui_box(t, id, GUI_COL, GS_BACKUP_CARD);
    gui_attr(t, GUI_A_PAD, 16);
    gui_attr(t, GUI_A_GAP, 10);
    gui_text(t, NULL, GS_BACKUP_CAPTION, title);
}

static void zw_backup_card_end(struct gui_tree *t)
{
    gui_end(t);
}

static void zw_backup_row(struct gui_tree *t, const char *id, int gap)
{
    gui_box(t, id, GUI_ROW, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, gap);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
}

/* gui_input always stamps GS_INPUT; Backup fields opt into the Greenback token. */
static void zw_backup_field(struct gui_tree *t)
{
    struct gui_node *n;
    if (!t || !t->nodes || !t->count || t->count > GUI_MAX_NODES) return;
    n = &t->nodes[t->count - 1];
    if (n->kind == GUI_INPUT) n->style = GS_BACKUP_INPUT;
}

static void zw_backup_tile(struct gui_tree *t, unsigned i, const char *word)
{
    char id[20], cell[28];
    snprintf(id, sizeof(id), "backup_word%u", i + 1);
    /* Harness reads this exact "%2u  %s" span; the painter dims the index. */
    snprintf(cell, sizeof(cell), "%2u  %s", i + 1, word);
    zw_box_inset(t, NULL, GUI_ROW, GS_BACKUP_WORD, 8, 8);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_text(t, id, GS_BACKUP_WORD, cell);
    gui_flag(t, GUI_F_SECRET);
    gui_end(t);
    memory_cleanse(cell, sizeof(cell));
}

static void zw_backup_grid(struct gui_tree *t, const struct zw_phrase_view *p)
{
    gui_box(t, "backup_grid", GUI_ROW, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, 12);
    for (unsigned col = 0; col < 4; col++) {
        zw_grow_box(t, NULL, GUI_COL, GS_BACKUP_BODY);
        gui_attr(t, GUI_A_GAP, 8);
        for (unsigned row = 0; row < 6; row++)
            zw_backup_tile(t, col * 6 + row, p->words[col * 6 + row]);
        gui_end(t);
    }
    gui_end(t);
}

static void zw_backup_quiz(struct gui_tree *t, const struct zw_phrase_view *p)
{
    gui_text(t, NULL, GS_BACKUP_MUTED, "From your paper, type these words:");
    zw_backup_row(t, "backup_quiz", 10);
    for (unsigned i = 0; i < ZW_BACKUP_CHECKS; i++) {
        char label[16];
        snprintf(label, sizeof(label), "Word %u", p->asked[i] + 1u);
        gui_text(t, NULL, GS_BACKUP_BODY, label);
        gui_input(t, zw_backup_quiz_ids[i], GUI_IN_SECRET, NULL, label, 32);
        gui_attr(t, GUI_A_W, 140);
        zw_backup_field(t);
    }
    gui_button(t, "backup_check", GS_BACKUP_BTN, "Check", "phrase.check");
    gui_flag(t, GUI_F_DEFAULT);
    gui_spacer(t, 1);
    gui_end(t);
    if (p->check_error) zw_text_wrap(t, "backup_check_error", GS_BACKUP_WARN, p->check_error);
}

static void zw_backup_phrase_buttons(struct gui_tree *t, const struct zw_phrase_view *p)
{
    bool showing = p->words[0][0] != 0;
    zw_backup_row(t, NULL, 8);
    gui_button(t, showing ? "phrase_hide" : "phrase_show", GS_BACKUP_BTN,
               showing ? "Hide phrase" : "Show phrase", showing ? "phrase.hide" : "phrase.show");
    if (!showing && p->pending) gui_flag(t, GUI_F_DISABLED);
    if (showing && !p->checking && !p->verified)
        gui_button(t, "backup_wrote", GS_BACKUP_BTN, "I wrote it down", "phrase.quiz");
    gui_spacer(t, 1);
    gui_end(t);
}

static void zw_backup_status(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_phrase_view *p = m->phrase;
    if (!p->available) {
        zw_text_wrap(t, "phrase_status", GS_BACKUP_MUTED, "This wallet's phrase can't be shown right now.");
        return;
    }
    char status[180];
    const char *base = p->verified ? "Written down" : "Not written down yet";
    size_t uncovered = json_size(&p->uncovered);
    size_t funded = p->coverage.n;
    if (!uncovered) zw_copy(status, sizeof(status), base);
    else if (!m->rcv.fresh)
        snprintf(status, sizeof(status), "%s \xC2\xB7 Older addresses aren't in it, so keep a wallet.dat copy too.", base);
    else if (!funded)
        snprintf(status, sizeof(status), "%s \xC2\xB7 Older addresses aren't in it; none of them holds money.", base);
    else if (funded == 1 && !p->coverage.more)
        snprintf(status, sizeof(status), "%s \xC2\xB7 1 older address with money isn't in it, so keep a wallet.dat copy too.", base);
    else
        snprintf(status, sizeof(status), "%s \xC2\xB7 %zu%s older addresses with money aren't in it, so keep a wallet.dat copy too.",
                 base, funded, p->coverage.more ? "+" : "");
    zw_text_wrap(t, "phrase_status", p->verified ? GS_BACKUP_OK : GS_BACKUP_WARN, status);
}

static void zw_backup_phrase_card(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_phrase_view *p = m->phrase;
    zw_backup_card_begin(t, "backup_phrase", "Recovery phrase");
    zw_text_wrap(t, NULL, GS_BACKUP_MUTED,
                 "24 words that bring back this wallet on any computer. Write them on paper and keep it safe: "
                 "anyone with them can spend your money. They work in the ZClassic wallet only, not in other wallet apps.");
    zw_backup_status(t, m);
    if (p->checking) zw_backup_quiz(t, p);
    else if (p->available && p->words[0][0]) zw_backup_grid(t, p);
    if (p->available) zw_backup_phrase_buttons(t, p);
    if (!p->available && zw_lock_operation(m) == ZW_LOCK_UNLOCK) {
        zw_backup_row(t, NULL, 8);
        gui_button(t, "backup_unlock", GS_BACKUP_BTN, zw_unlock_label, zw_unlock_action);
        gui_spacer(t, 1);
        gui_end(t);
    }
    if (p->success) zw_text_wrap(t, "backup_verified", GS_BACKUP_OK, "Recovery phrase verified and recorded.");
    zw_backup_card_end(t);
}

static void zw_backup_funded_line(struct gui_tree *t, const struct zw_model *m,
                                  const struct zw_bal_row *r, unsigned index)
{
    char amount[64], action[24];
    bool pub = r->kind == ZW_ADDR_PUBLIC;
    zw_amount_format_net(r->zat, amount, sizeof(amount), zw_test_coin_units(m));
    snprintf(action, sizeof(action), "phrase.move.%u", index);
    gui_box(t, NULL, GUI_ROW, GS_BACKUP_ROW);
    gui_attr(t, GUI_A_PAD, 8);
    gui_attr(t, GUI_A_GAP, 10);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_text(t, NULL, pub ? GS_PILL_PUBLIC : GS_PILL_PRIVATE, pub ? "PUBLIC" : "Private");
    gui_text(t, NULL, GS_BACKUP_BODY, r->addr);
    gui_flag(t, GUI_F_ELLIPSIS);
    gui_attr(t, GUI_A_GROW, 1);
    gui_text(t, NULL, GS_AMOUNT_MONO, amount);
    gui_flag(t, GUI_F_RIGHT);
    gui_button(t, action, GS_BACKUP_BTN, "Move", action);
    gui_end(t);
}

static void zw_backup_funded_card(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_backup_coverage *c = &m->phrase->coverage;
    zw_backup_card_begin(t, "backup_funded", "Not in your phrase");
    zw_text_wrap(t, NULL, GS_BACKUP_MUTED,
                 "These older addresses hold money but aren't in your phrase. "
                 "Move it to a new address and your phrase covers it.");
    zw_backup_row(t, NULL, 10);
    zw_fixed_spacer(t, GUI_A_W, 72);
    gui_text(t, NULL, GS_BACKUP_MUTED, "Address");
    gui_spacer(t, 1);
    gui_text(t, NULL, GS_BACKUP_MUTED, "Balance");
    zw_fixed_spacer(t, GUI_A_W, 72);
    gui_end(t);
    for (size_t i = 0; i < c->n; i++) {
        const struct zw_bal_row *r = zw_backup_balance(m->bal, c->addresses[i]);
        if (!r) continue;
        zw_backup_funded_line(t, m, r, (unsigned)i);
    }
    if (c->more) gui_text(t, NULL, GS_BACKUP_MUTED, "Showing up to 32 funded addresses.");
    zw_backup_card_end(t);
}

static enum gui_style zw_backup_restore_hint(const struct zw_phrase_view *p, char *hint, size_t cap)
{
    if (p->pending == ZW_PHRASE_RESTORE) {
        zw_copy(hint, cap, "Restoring... Keep ZClassic open.");
        return GS_BACKUP_MUTED;
    }
    if (!p->restore_words) {
        zw_copy(hint, cap, "Enter 24 words separated by spaces.");
        return GS_BACKUP_MUTED;
    }
    if (p->restore_words == ZW_BACKUP_WORDS) {
        zw_copy(hint, cap, "24 words ready");
        return GS_BACKUP_OK;
    }
    if (p->restore_words > ZW_BACKUP_WORDS) {
        snprintf(hint, cap, "%u words \xE2\x80\x94 enter 24 words", p->restore_words);
        return GS_BACKUP_WARN;
    }
    snprintf(hint, cap, "%u of 24 words", p->restore_words);
    return GS_BACKUP_MUTED;
}

static void zw_backup_restore_card(struct gui_tree *t, const struct zw_phrase_view *p)
{
    bool busy = p->pending == ZW_PHRASE_RESTORE;
    bool ready = p->restore_words == ZW_BACKUP_WORDS;
    char hint[56];
    enum gui_style hint_style = zw_backup_restore_hint(p, hint, sizeof(hint));
    zw_backup_card_begin(t, "backup_restore", "Restore from a phrase");
    zw_text_wrap(t, NULL, GS_BACKUP_MUTED,
                 "Bring back money from a phrase you wrote down. The addresses already here stay.");
    gui_input(t, ZW_PHRASE_INPUT, GUI_IN_TEXT, NULL, "word1 word2 word3 ...", ZW_PHRASE_CAP - 1);
    gui_attr(t, GUI_A_H, 76);
    gui_flag(t, GUI_F_SECRET);
    if (busy) gui_flag(t, GUI_F_DISABLED);
    zw_backup_field(t);
    zw_backup_row(t, NULL, 8);
    gui_text(t, "backup_word_count", hint_style, hint);
    gui_spacer(t, 1);
    gui_button(t, "phrase_restore", ready && !p->pending ? GS_BUTTON_PRIMARY : GS_BACKUP_BTN,
               "Restore", "phrase.restore");
    if (!ready || p->pending) gui_flag(t, GUI_F_DISABLED);
    gui_end(t);
    if (busy) gui_progress(t, "backup_restore_bar", "backup.restore_progress");
    zw_backup_card_end(t);
}

static bool zw_backup_file_ready(const struct zw_model *m)
{
    return m->phrase && m->requested != ZW_PROFILE_RELEASE2 &&
           m->conn == ZW_CONN_ONLINE && m->have_chain && m->port && m->datadir[0];
}

bool zw_backup_file_available(const struct zw_model *m)
{
#if !defined(_WIN32)
    (void)m;
    return false;
#else
    return m->owner_interactive && zw_backup_file_ready(m);
#endif
}

static void zw_backup_file_card(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_phrase_view *p = m->phrase;
    zw_backup_card_begin(t, "backup_file", "Wallet file and keys");
    zw_text_wrap(t, NULL, GS_BACKUP_MUTED,
                 "A copy of wallet.dat keeps every address, including ones your phrase doesn't cover.");
    zw_backup_row(t, NULL, 8);
    gui_button(t, "backup_wallet_file", GS_BACKUP_BTN, "Save a copy of wallet.dat", "phrase.file");
    if (p->pending) gui_flag(t, GUI_F_DISABLED);
    if (m->profile == ZW_PROFILE_Z23) {
        gui_button(t, "backup_wallet_managed", GS_BACKUP_BTN, "Create managed backup", "phrase.managed");
        if (p->pending) gui_flag(t, GUI_F_DISABLED);
    }
    gui_spacer(t, 1);
    gui_end(t);
    if (p->file_message[0]) zw_text_wrap(t, "backup_file_message", GS_BACKUP_BODY, p->file_message);
    zw_backup_card_end(t);
}

void zw_screen_backup_build(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_phrase_view *p = m->phrase;
    zw_scroll_column(t, "backup_page", GS_BACKUP_PAGE, 16);
    gui_attr(t, GUI_A_PAD, 16);
    if (m->phrase_supported) {
        zw_backup_phrase_card(t, m);
        if (zw_backup_has_funds(m)) zw_backup_funded_card(t, m);
        zw_backup_restore_card(t, p);
    }
    if (zw_backup_file_available(m) || (m->phrase_supported && zw_backup_file_ready(m)))
        zw_backup_file_card(t, m);
    if (p->message[0]) zw_text_wrap(t, "backup_message", GS_BACKUP_BODY, p->message);
    gui_end(t);
}

void zw_backup_dialog(struct gui_tree *t, const struct zw_model *m)
{
    bool confirm = m->menu == ZW_MENU_RESTORE;
    gui_dialog(t, "backup_dialog", confirm ? "Restore from this phrase?" : "Recovery phrase", "menu.close");
    gui_attr(t, GUI_A_W, 480);
    const char *message = zw_backup_unsupported;
    if (confirm)
        message = "Your current addresses stay in this wallet, and new addresses will come from this phrase. "
                  "ZClassic then rescans the blockchain for its money, which can take a while.";
    else if (m->phrase && m->phrase->pending == ZW_PHRASE_INFO) message = "Checking recovery phrase support...";
    zw_text_wrap(t, "backup_question", GS_BODY, message);
    zw_body_row(t, NULL, 8);
    gui_spacer(t, 1);
    gui_button(t, "backup_cancel", GS_BUTTON, confirm ? "Cancel" : "Close", "menu.close");
    if (confirm) gui_button(t, "backup_confirm", GS_BUTTON_PRIMARY, "Restore", "phrase.confirm");
    gui_end(t);
    gui_end(t);
}
