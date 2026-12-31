//! Simple & Advanced Overview / Wallet view:
//! - Spendable & pending balance cards formatted cleanly in GRAM with exact atom sublines
//! - Live sync progress bar + height pill + manual Sync button
//! - Recent transaction history list with incoming/outgoing badges, sanitized memos,
//!   copyable txid, and quick export payment proof for outgoing transactions.

use iced::widget::{button, column, container, progress_bar, row, rule, space, text};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message};
use crate::config::ConnectionMode;
use crate::theme;
use crate::views::truncate_middle;
use crate::wallet_ops::{format_atoms, format_gram, TxDirection};

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let Some(snap) = &app.wallet_snapshot else {
        return text("No unlocked wallet.").color(theme::TEXT_SECONDARY).into();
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

    let pending_card = container(
        column![
            text("PENDING / IMMATURE").size(11).color(theme::TEXT_MUTED),
            text(format_gram(snap.pending_atoms))
                .size(26)
                .color(if snap.pending_atoms > 0 {
                    theme::WARNING
                } else {
                    theme::TEXT_PRIMARY
                }),
            text(format!(
                "{} • {} unspent note(s)",
                format_atoms(snap.pending_atoms),
                snap.unspent_note_count
            ))
            .size(12)
            .color(theme::TEXT_SECONDARY),
        ]
        .spacing(6),
    )
    .padding(20)
    .width(Length::Fill)
    .style(theme::card_style);

    let target = app.sync_target.max(app.node_status.height).max(snap.synced_height);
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

    let mut history_col = column![
        row![
            text("Recent Transactions")
                .size(16)
                .color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            text(format!("{} total", app.history.len()))
                .size(12)
                .color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(10);

    if app.history.is_empty() {
        history_col = history_col.push(
            text("No transactions yet. Share your Receive address or mine a block in Advanced mode.")
                .size(13)
                .color(theme::TEXT_MUTED),
        );
    } else {
        for tx in app.history.iter().take(25) {
            let (badge_label, badge_bg, badge_border, badge_ink, amount_prefix) = match tx.direction {
                TxDirection::Incoming => (
                    "RECEIVED",
                    theme::SUCCESS_BG,
                    theme::ACCENT,
                    theme::ACCENT_HOVER,
                    "+",
                ),
                TxDirection::Outgoing => (
                    if tx.confirmed { "SENT" } else { "PENDING" },
                    theme::BG_CARD_ALT,
                    if tx.confirmed {
                        theme::CYAN
                    } else {
                        theme::WARNING
                    },
                    if tx.confirmed {
                        theme::CYAN
                    } else {
                        theme::WARNING
                    },
                    "-",
                ),
            };

            let mut actions = row![
                button(text("Copy TXID").size(11))
                    .padding([4, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::CopyToClipboard {
                        label: "txid".to_string(),
                        value: tx.txid_hex.clone(),
                    }),
            ]
            .spacing(6);

            if tx.direction == TxDirection::Outgoing {
                actions = actions.push(
                    button(text("Proof").size(11))
                        .padding([4, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::RequestExportPaymentProof(tx.txid_hex.clone())),
                );
            }

            let mut meta = format!("Height {} • {}", tx.height, truncate_middle(&tx.txid_hex, 12, 10));
            if tx.fee_atoms > 0 {
                meta.push_str(&format!(" • Fee {}", format_atoms(tx.fee_atoms)));
            }
            if !tx.memo.is_empty() {
                meta.push_str(&format!(" • Memo: {}", tx.memo));
            }

            history_col = history_col.push(
                container(
                    row![
                        container(text(badge_label).size(10).color(badge_ink))
                            .padding([4, 8])
                            .style(theme::pill_style(badge_bg, badge_border, badge_ink)),
                        column![
                            text(format!("{amount_prefix}{}", format_gram(tx.amount_atoms)))
                                .size(14)
                                .color(theme::TEXT_PRIMARY),
                            text(meta).size(11).color(theme::TEXT_SECONDARY),
                        ]
                        .spacing(3)
                        .width(Length::Fill),
                        actions,
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .padding(12)
                .width(Length::Fill)
                .style(theme::card_alt_style),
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
