//! Simple & Advanced Overview / Wallet view:
//! - Spendable & pending/immature balance cards with exact atom + note counts
//! - Live sync progress bar + height pill + manual Sync button
//! - Cake Wallet-style filterable, searchable, clickable Recent Transactions list
//!   with distinct Mined/Received/Sent/Self badges, maturity pills, and quick Copy TXID.

use iced::widget::{button, column, container, progress_bar, row, rule, space, text, text_input};
use iced::{Alignment, Element, Length};

use crate::app::{filter_transactions, GramApp, Message, TxFilter};
use crate::config::ConnectionMode;
use crate::theme;
use crate::views::truncate_middle;
use crate::views::tx_detail::category_visuals;
use crate::wallet_ops::{format_atoms, format_gram, TxMaturityState};

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let Some(snap) = &app.wallet_snapshot else {
        return text("No unlocked wallet.")
            .color(theme::TEXT_SECONDARY)
            .into();
    };

    let spendable_card = container(
        column![
            text("SPENDABLE BALANCE").size(11).color(theme::TEXT_MUTED),
            text(format_gram(snap.spendable_atoms))
                .size(26)
                .color(theme::ACCENT_HOVER),
            text(format_atoms(snap.spendable_atoms))
                .size(12)
                .color(theme::TEXT_SECONDARY),
        ]
        .spacing(6),
    )
    .padding(20)
    .width(Length::Fill)
    .style(theme::card_style);

    let pending_subline = if snap.immature_note_count > 0 && snap.unconfirmed_note_count > 0 {
        format!(
            "{} • {} immature, {} unconfirmed / {} unspent note(s)",
            format_atoms(snap.pending_atoms),
            snap.immature_note_count,
            snap.unconfirmed_note_count,
            snap.unspent_note_count
        )
    } else if snap.immature_note_count > 0 {
        format!(
            "{} • {} immature / {} unspent note(s)",
            format_atoms(snap.pending_atoms),
            snap.immature_note_count,
            snap.unspent_note_count
        )
    } else if snap.unconfirmed_note_count > 0 {
        format!(
            "{} • {} unconfirmed / {} unspent note(s)",
            format_atoms(snap.pending_atoms),
            snap.unconfirmed_note_count,
            snap.unspent_note_count
        )
    } else {
        format!(
            "{} • {} unspent note(s)",
            format_atoms(snap.pending_atoms),
            snap.unspent_note_count
        )
    };

    let pending_card = container(
        column![
            text("PENDING / IMMATURE").size(11).color(theme::TEXT_MUTED),
            text(format_gram(snap.pending_atoms))
                .size(26)
                .color(if snap.pending_atoms > 0 {
                    theme::GOLD
                } else {
                    theme::TEXT_PRIMARY
                }),
            text(pending_subline)
                .size(12)
                .color(theme::TEXT_SECONDARY),
        ]
        .spacing(6),
    )
    .padding(20)
    .width(Length::Fill)
    .style(theme::card_style);

    let target = app
        .sync_target
        .max(app.node_status.height)
        .max(snap.synced_height);
    let sync_ratio = if target == 0 {
        if app.node_status.connected {
            1.0
        } else {
            0.0
        }
    } else {
        (snap.synced_height as f32 / target as f32).clamp(0.0, 1.0)
    };

    let sync_status_text = if app.syncing {
        format!("Syncing blocks: {} / {}", app.sync_current, target)
    } else if app.node_status.connected {
        format!("Synced at height {} / {}", snap.synced_height, target)
    } else {
        format!("Offline • Last synced height {}", snap.synced_height)
    };

    let mut sync_btn = button(text(if app.syncing { "Syncing..." } else { "Sync Now" }).size(13))
        .padding([8, 16])
        .style(theme::secondary_button);
    if !app.syncing && app.proving_stage.is_none() {
        sync_btn = sync_btn.on_press(Message::TriggerSync);
    }

    let privacy_note = match app.config.connection_mode {
        ConnectionMode::Local => "Connected to Embedded Local Node (Proofs/Archive scan)",
        ConnectionMode::Remote => {
            "Connected to Remote Public RPC (Wallet-Only — keys & Plonky3 proofs stay 100% local)"
        }
    };

    let sync_card = container(
        column![
            row![
                text("WALLET SYNC").size(12).color(theme::TEXT_MUTED),
                space().width(Length::Fill),
                container(text(sync_status_text).size(12).color(theme::TEXT_PRIMARY))
                    .padding([3, 10])
                    .style(theme::pill_style(
                        theme::BG_CARD_ALT,
                        theme::BORDER_STRONG,
                        theme::TEXT_PRIMARY,
                    )),
                sync_btn,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            progress_bar(0.0..=1.0, sync_ratio)
                .girth(8)
                .style(theme::progress_style),
            text(privacy_note).size(12).color(theme::TEXT_SECONDARY),
        ]
        .spacing(10),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style);

    // -----------------------------------------------------------------------
    // Filterable, Searchable, Clickable Transaction History
    // -----------------------------------------------------------------------
    let filtered = filter_transactions(&app.history, app.tx_filter, &app.tx_search);

    let count_summary = if filtered.len() == app.history.len() {
        format!("{} total", app.history.len())
    } else {
        format!("{} shown • {} total", filtered.len(), app.history.len())
    };

    let mut filter_pills = row![].spacing(6).align_y(Alignment::Center);
    for filter in TxFilter::ALL {
        let count = app.history.iter().filter(|r| filter.matches(r)).count();
        let active = app.tx_filter == filter;
        filter_pills = filter_pills.push(
            button(text(format!("{} ({count})", filter.label())).size(12))
                .padding([5, 11])
                .style(theme::filter_pill_button(active))
                .on_press(Message::TxFilterChanged(filter)),
        );
    }

    let search_input = text_input("Search TXID, height, or memo...", &app.tx_search)
        .on_input(Message::TxSearchChanged)
        .padding([6, 10])
        .size(12)
        .width(Length::Fixed(240.0))
        .style(theme::input_style);

    let mut controls_row = row![filter_pills, space().width(Length::Fill), search_input]
        .spacing(10)
        .align_y(Alignment::Center);
    if !app.tx_search.is_empty() {
        controls_row = controls_row.push(
            button(text("Clear").size(11))
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press(Message::TxSearchChanged(String::new())),
        );
    }

    let mut history_col = column![
        row![
            text("Recent Transactions")
                .size(16)
                .color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            text(count_summary).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        controls_row,
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(10);

    if app.history.is_empty() {
        history_col = history_col.push(
            text("No transactions yet. Share your Receive address or mine a block in Advanced mode.")
                .size(13)
                .color(theme::TEXT_MUTED),
        );
    } else if filtered.is_empty() {
        history_col = history_col.push(
            text("No transactions match the current filter or search query.")
                .size(13)
                .color(theme::TEXT_MUTED),
        );
    } else {
        for tx in filtered {
            let (badge_bg, badge_border, badge_ink, amount_prefix, amount_color) =
                category_visuals(tx.category);

            let (mat_bg, mat_border, mat_ink) = match tx.maturity {
                TxMaturityState::ImmatureCoinbase { .. } => {
                    (theme::GOLD_BG, theme::GOLD, theme::GOLD)
                }
                TxMaturityState::Pending { .. } => {
                    (theme::WARNING_BG, theme::WARNING, theme::WARNING)
                }
                TxMaturityState::Confirmed { .. } => {
                    (theme::SUCCESS_BG, theme::ACCENT, theme::ACCENT_HOVER)
                }
            };
            let maturity_pill = container(
                text(tx.maturity.compact_label())
                    .size(10)
                    .color(mat_ink),
            )
            .padding([3, 8])
            .style(theme::pill_style(mat_bg, mat_border, mat_ink));

            let mut meta = format!(
                "Height {} • {}",
                tx.height,
                truncate_middle(&tx.txid_hex, 12, 10)
            );
            if tx.fee_atoms > 0 {
                meta.push_str(&format!(" • Fee {}", format_atoms(tx.fee_atoms)));
            }
            if !tx.memo.is_empty() {
                meta.push_str(&format!(" • Memo: {}", tx.memo));
            }

            let row_body = button(
                row![
                    container(text(tx.category.badge_label()).size(10).color(badge_ink))
                        .padding([4, 9])
                        .style(theme::pill_style(badge_bg, badge_border, badge_ink)),
                    column![
                        row![
                            text(format!("{amount_prefix}{}", format_gram(tx.amount_atoms)))
                                .size(14)
                                .color(amount_color),
                            maturity_pill,
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(meta).size(11).color(theme::TEXT_SECONDARY),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    text("Details ›").size(12).color(theme::TEXT_MUTED),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding([10, 12])
            .width(Length::Fill)
            .style(theme::tx_row_button)
            .on_press(Message::InspectTransaction(tx.txid_hex.clone()));

            let mut quick_actions = row![
                button(text("Copy TXID").size(11))
                    .padding([8, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::CopyToClipboard {
                        label: "txid".to_string(),
                        value: tx.txid_hex.clone(),
                    }),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            if tx.category.is_outgoing() {
                quick_actions = quick_actions.push(
                    button(text("Proof").size(11))
                        .padding([8, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::OpenTxInProofsTab(tx.txid_hex.clone())),
                );
            }

            history_col = history_col.push(
                row![row_body, quick_actions]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
            );
        }
    }

    let history_card = container(history_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style);

    column![
        row![spendable_card, pending_card].spacing(16),
        sync_card,
        history_card,
    ]
    .spacing(16)
    .into()
}
