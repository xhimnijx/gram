//! Cake Wallet-style full Transaction Details modal/overlay.
//!
//! Rendered above Overview via `stack!` so closing (`Back`, `Close`, or `Esc`)
//! returns to the exact scroll position without losing filter/search state.

use iced::widget::{
    button, column, container, opaque, progress_bar, row, rule, scrollable, space, text,
};
use iced::{Alignment, Color, Element, Length};

use crate::app::{Banner, BannerKind, Message};
use crate::theme;
use crate::views::truncate_middle;
use crate::wallet_ops::{
    format_atoms, format_estimated_duration_blocks, format_gram, format_timestamp_utc_and_local,
    TxCategory, TxDetail, TxMaturityState, TxNoteDetail,
};

pub fn view<'a>(detail: &'a TxDetail, banner: Option<&'a Banner>) -> Element<'a, Message> {
    let (badge_bg, badge_border, badge_ink, amount_prefix, amount_color) =
        category_visuals(detail.category);

    // -----------------------------------------------------------------------
    // Top Navigation Bar
    // -----------------------------------------------------------------------
    let nav_bar = row![
        button(text("← Back to Overview").size(13))
            .padding([7, 14])
            .style(theme::secondary_button)
            .on_press(Message::CloseTxDetail),
        space().width(Length::Fill),
        text("Transaction Details")
            .size(16)
            .color(theme::TEXT_PRIMARY),
        space().width(Length::Fill),
        button(text("Close (Esc)").size(12))
            .padding([6, 12])
            .style(theme::secondary_button)
            .on_press(Message::CloseTxDetail),
    ]
    .align_y(Alignment::Center)
    .spacing(12);

    // -----------------------------------------------------------------------
    // 1. Header & Status Banner
    // -----------------------------------------------------------------------
    let conf_pill_text = if !detail.confirmed {
        "Unconfirmed (Mempool)".to_string()
    } else if detail.confirmations == 1 {
        "1 confirmation".to_string()
    } else {
        format!("{} confirmations", detail.confirmations)
    };
    let (conf_bg, conf_border, conf_ink) = if detail.maturity.is_spendable() {
        (theme::SUCCESS_BG, theme::ACCENT, theme::ACCENT_HOVER)
    } else if detail.category == TxCategory::Mined {
        (theme::GOLD_BG, theme::GOLD, theme::GOLD)
    } else {
        (theme::WARNING_BG, theme::WARNING, theme::WARNING)
    };

    let maturity_block: Element<'_, Message> = match detail.maturity {
        TxMaturityState::ImmatureCoinbase {
            confirmations,
            required_confirmations,
            consensus_activation_height,
            unlock_height,
            remaining_blocks,
        } => {
            let est = format_estimated_duration_blocks(remaining_blocks);
            container(
                column![
                    row![
                        text("COINBASE MATURITY PROGRESS")
                            .size(11)
                            .color(theme::GOLD),
                        space().width(Length::Fill),
                        text(format!("{confirmations} / {required_confirmations} confirmations"))
                            .size(12)
                            .color(theme::TEXT_PRIMARY),
                    ]
                    .align_y(Alignment::Center),
                    progress_bar(0.0..=1.0, detail.maturity.progress_fraction())
                        .girth(9)
                        .style(theme::progress_warning_style),
                    text(format!(
                        "{remaining_blocks} block(s) remaining • Unlocks at height {unlock_height} ({est} at 120s/block)"
                    ))
                    .size(12)
                    .color(theme::TEXT_PRIMARY),
                    text(format!(
                        "Consensus coinbase activation occurs at height {consensus_activation_height} (+100 blocks), followed by 6 wallet confirmations before spending."
                    ))
                    .size(11)
                    .color(theme::TEXT_SECONDARY),
                ]
                .spacing(7),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::GOLD_BG,
                theme::GOLD,
                theme::TEXT_PRIMARY,
            ))
            .into()
        }
        TxMaturityState::Pending {
            confirmations,
            required_confirmations,
            unlock_height,
            remaining_blocks,
        } => {
            let est = format_estimated_duration_blocks(remaining_blocks);
            container(
                column![
                    row![
                        text("CONFIRMATION PROGRESS")
                            .size(11)
                            .color(theme::WARNING),
                        space().width(Length::Fill),
                        text(format!("{confirmations} / {required_confirmations} confirmations"))
                            .size(12)
                            .color(theme::TEXT_PRIMARY),
                    ]
                    .align_y(Alignment::Center),
                    progress_bar(0.0..=1.0, detail.maturity.progress_fraction())
                        .girth(9)
                        .style(theme::progress_warning_style),
                    text(format!(
                        "{remaining_blocks} block(s) remaining • Unlocks at height {unlock_height} ({est} at 120s/block)"
                    ))
                    .size(12)
                    .color(theme::TEXT_PRIMARY),
                ]
                .spacing(7),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::WARNING_BG,
                theme::WARNING,
                theme::TEXT_PRIMARY,
            ))
            .into()
        }
        TxMaturityState::Confirmed {
            confirmations,
            unlocked_at_height,
        } => container(
            row![
                text(format!(
                    "Spendable (Unlocked at height {unlocked_at_height})"
                ))
                .size(13)
                .color(theme::ACCENT_HOVER),
                space().width(Length::Fill),
                text(format!("{confirmations} confirmation(s)"))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            ]
            .align_y(Alignment::Center),
        )
        .padding([10, 14])
        .width(Length::Fill)
        .style(theme::banner_style(
            theme::SUCCESS_BG,
            theme::ACCENT,
            theme::TEXT_PRIMARY,
        ))
        .into(),
    };

    let header_card = container(
        column![
            row![
                container(text(detail.category.badge_label()).size(11).color(badge_ink))
                    .padding([4, 10])
                    .style(theme::pill_style(badge_bg, badge_border, badge_ink)),
                text(detail.category.detail_label())
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
                space().width(Length::Fill),
                container(text(conf_pill_text).size(11).color(conf_ink))
                    .padding([4, 10])
                    .style(theme::pill_style(conf_bg, conf_border, conf_ink)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!("{amount_prefix}{}", format_gram(detail.amount_atoms)))
                .size(28)
                .color(amount_color),
            text(format!("{amount_prefix}{}", format_atoms(detail.amount_atoms)))
                .size(13)
                .color(theme::TEXT_SECONDARY),
            maturity_block,
        ]
        .spacing(10),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style);

    // -----------------------------------------------------------------------
    // 2. Core Transaction Metadata
    // -----------------------------------------------------------------------
    let height_display = if detail.confirmed {
        format!("Height {}", detail.height)
    } else {
        format!("Unconfirmed (broadcast at height {})", detail.height)
    };
    let timestamp_display = match detail.block_timestamp {
        Some(ts) => format_timestamp_utc_and_local(ts),
        None => "Unavailable (block header not cached / offline)".to_string(),
    };
    let fee_display = if detail.category == TxCategory::Mined {
        "0.00000000 GRAM (Coinbase Reward)".to_string()
    } else {
        format!(
            "{} ({})",
            format_gram(detail.fee_atoms),
            format_atoms(detail.fee_atoms)
        )
    };

    let block_hash_row: Element<'_, Message> = match &detail.block_hash_hex {
        Some(hash_hex) => copyable_mono_block("Block Hash", hash_hex, "block hash"),
        None => metadata_row(
            "Block Hash",
            "Unavailable (unconfirmed or pruned)",
            theme::TEXT_MUTED,
        ),
    };

    let address_row: Element<'_, Message> = match &detail.address {
        Some(addr) => {
            let preview = format!(
                "{}  ({} chars)",
                truncate_middle(addr, 30, 22),
                addr.len()
            );
            row![
                column![
                    text(detail.address_label.as_str())
                        .size(11)
                        .color(theme::TEXT_MUTED),
                    text(preview).size(12).color(theme::TEXT_PRIMARY),
                ]
                .spacing(3)
                .width(Length::Fill),
                button(text("Copy Address").size(11))
                    .padding([5, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::CopyToClipboard {
                        label: detail.address_label.clone(),
                        value: addr.clone(),
                    }),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .into()
        }
        None => metadata_row(
            detail.address_label.as_str(),
            "Shielded on-chain (recipient address not cached locally)",
            theme::TEXT_MUTED,
        ),
    };

    let metadata_card = container(
        column![
            text("CORE TRANSACTION METADATA")
                .size(11)
                .color(theme::TEXT_MUTED),
            rule::horizontal(1).style(theme::divider_style),
            copyable_mono_block("Transaction ID (TXID)", &detail.txid_hex, "txid"),
            rule::horizontal(1).style(theme::divider_style),
            metadata_row("Block Height", &height_display, theme::TEXT_PRIMARY),
            block_hash_row,
            metadata_row("Timestamp", &timestamp_display, theme::TEXT_PRIMARY),
            metadata_row("Network Fee", &fee_display, theme::TEXT_PRIMARY),
            rule::horizontal(1).style(theme::divider_style),
            address_row,
        ]
        .spacing(10),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_style);

    // -----------------------------------------------------------------------
    // 3. Memo & Selective Disclosure
    // -----------------------------------------------------------------------
    let memo_content: Element<'_, Message> = if detail.memo.is_empty() {
        text("No memo attached")
            .size(13)
            .color(theme::TEXT_MUTED)
            .into()
    } else {
        row![
            container(
                text(&detail.memo)
                    .size(13)
                    .color(theme::TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
            )
            .padding(10)
            .width(Length::Fill)
            .style(theme::card_alt_style),
            button(text("Copy Memo").size(11))
                .padding([6, 12])
                .style(theme::secondary_button)
                .on_press(Message::CopyToClipboard {
                    label: "memo".to_string(),
                    value: detail.memo.clone(),
                }),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .into()
    };

    let mut disclosure_col = column![
        text("ON-CHAIN ENCRYPTED MEMO & SELECTIVE DISCLOSURE")
            .size(11)
            .color(theme::TEXT_MUTED),
        rule::horizontal(1).style(theme::divider_style),
        memo_content,
    ]
    .spacing(10);

    if detail.category.is_outgoing() {
        let mut copy_proof_btn = button(text("Export & Copy Payment Proof").size(12))
            .padding([7, 14])
            .style(theme::primary_button);
        let mut open_proofs_btn = button(text("Open in Payment Proofs Tab").size(12))
            .padding([7, 14])
            .style(theme::secondary_button);

        if detail.has_payment_proof {
            copy_proof_btn = copy_proof_btn
                .on_press(Message::ExportAndCopyPaymentProof(detail.txid_hex.clone()));
            open_proofs_btn =
                open_proofs_btn.on_press(Message::OpenTxInProofsTab(detail.txid_hex.clone()));
        }

        let proof_hint = if detail.has_payment_proof {
            "Generate a cryptographic PaymentProofV1 proving this outgoing payment offline."
        } else {
            "Payment proof becomes exportable once this transaction is confirmed or cached locally."
        };

        disclosure_col = disclosure_col
            .push(rule::horizontal(1).style(theme::divider_style))
            .push(text(proof_hint).size(12).color(theme::TEXT_SECONDARY))
            .push(row![copy_proof_btn, open_proofs_btn].spacing(10));
    }

    let disclosure_card = container(disclosure_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style);

    // -----------------------------------------------------------------------
    // 4. Note / Output Breakdown (Privacy-Coin Technical Details)
    // -----------------------------------------------------------------------
    let mut notes_col = column![
        row![
            text("WALLET NOTE / OUTPUT BREAKDOWN")
                .size(11)
                .color(theme::TEXT_MUTED),
            space().width(Length::Fill),
            text(format!("{} note(s)", detail.notes.len()))
                .size(12)
                .color(theme::TEXT_SECONDARY),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(10);

    if detail.notes.is_empty() {
        notes_col = notes_col.push(
            text("No confirmed wallet-owned output notes recorded for this transaction yet.")
                .size(12)
                .color(theme::TEXT_MUTED),
        );
    } else {
        for (idx, note) in detail.notes.iter().enumerate() {
            notes_col = notes_col.push(note_card(idx + 1, note));
        }
    }

    let notes_card = container(notes_col)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card_style);

    // -----------------------------------------------------------------------
    // 5. Scrollable Inspector Shell + Footer
    // -----------------------------------------------------------------------
    let body_scroll = scrollable(
        column![header_card, metadata_card, disclosure_card, notes_card]
            .spacing(14)
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .width(Length::Fill);

    let footer = row![
        text("Read-only view derived from encrypted local wallet & block headers.")
            .size(11)
            .color(theme::TEXT_MUTED),
        space().width(Length::Fill),
        button(text("Done").size(13))
            .padding([8, 18])
            .style(theme::primary_button)
            .on_press(Message::CloseTxDetail),
    ]
    .align_y(Alignment::Center);

    let mut modal_items = column![
        nav_bar,
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(12)
    .height(Length::Fill);

    if let Some(b) = banner {
        let (bg, border, ink) = match b.kind {
            BannerKind::NodeStartup | BannerKind::Info => {
                (theme::BG_CARD_ALT, theme::CYAN, theme::TEXT_PRIMARY)
            }
            BannerKind::Success => (theme::SUCCESS_BG, theme::ACCENT, theme::TEXT_PRIMARY),
            BannerKind::Error => (theme::DANGER_BG, theme::DANGER, theme::TEXT_PRIMARY),
        };
        modal_items = modal_items.push(
            container(
                row![
                    text(&b.text).size(12).color(ink),
                    space().width(Length::Fill),
                    button(text("Dismiss").size(11))
                        .padding([3, 8])
                        .style(theme::secondary_button)
                        .on_press(Message::DismissBanner),
                ]
                .align_y(Alignment::Center)
                .spacing(8),
            )
            .padding([8, 12])
            .width(Length::Fill)
            .style(theme::banner_style(bg, border, ink)),
        );
    }

    modal_items = modal_items
        .push(body_scroll)
        .push(rule::horizontal(1).style(theme::divider_style))
        .push(footer);

    let modal_card = container(modal_items)
    .padding(20)
    .width(Length::Fixed(820.0))
    .max_height(690.0)
    .style(theme::detail_modal_style);

    opaque(
        container(modal_card)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(theme::modal_backdrop_style),
    )
    .into()
}

fn note_card(ordinal: usize, note: &TxNoteDetail) -> Element<'_, Message> {
    let (cb_text, cb_bg, cb_border, cb_ink) = if note.is_coinbase {
        ("Coinbase: Yes", theme::GOLD_BG, theme::GOLD, theme::GOLD)
    } else {
        (
            "Coinbase: No",
            theme::BG_INPUT,
            theme::BORDER_SUBTLE,
            theme::TEXT_MUTED,
        )
    };

    let leaf_display = match note.leaf_index {
        Some(idx) => format!("Leaf #{idx}"),
        None if note.is_coinbase => "Pending activation (assigned at height + 100)".to_string(),
        None => "Pending confirmation".to_string(),
    };

    let status_color = if note.status_label.contains("Spendable") {
        theme::ACCENT_HOVER
    } else if note.status_label.contains("Immature") || note.status_label.contains("Unconfirmed") {
        theme::GOLD
    } else {
        theme::TEXT_SECONDARY
    };

    container(
        column![
            row![
                text(format!("#{ordinal} • {}", note.role))
                    .size(13)
                    .color(theme::TEXT_PRIMARY),
                container(text(cb_text).size(10).color(cb_ink))
                    .padding([3, 8])
                    .style(theme::pill_style(cb_bg, cb_border, cb_ink)),
                space().width(Length::Fill),
                text(format!(
                    "{} ({})",
                    format_gram(note.value_atoms),
                    format_atoms(note.value_atoms)
                ))
                .size(13)
                .color(theme::ACCENT_HOVER),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            metadata_row("Note State", &note.status_label, status_color),
            metadata_row("Tree Leaf Index", &leaf_display, theme::TEXT_PRIMARY),
            copyable_mono_block("Note Commitment", &note.commitment_hex, "note commitment"),
            copyable_mono_block("Nullifier", &note.nullifier_hex, "nullifier"),
        ]
        .spacing(8),
    )
    .padding(14)
    .width(Length::Fill)
    .style(theme::card_alt_style)
    .into()
}

fn metadata_row<'a>(label: &'a str, value: &str, value_color: Color) -> Element<'a, Message> {
    row![
        text(label)
            .size(12)
            .color(theme::TEXT_SECONDARY)
            .width(Length::Fixed(130.0)),
        text(value.to_string())
            .size(12)
            .color(value_color)
            .wrapping(text::Wrapping::WordOrGlyph),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn copyable_mono_block<'a>(
    label: &'a str,
    full_hex: &str,
    clipboard_label: &'a str,
) -> Element<'a, Message> {
    let val_owned = full_hex.to_string();
    let clip_owned = clipboard_label.to_string();
    row![
        column![
            text(label).size(11).color(theme::TEXT_MUTED),
            text(val_owned.clone())
                .size(12)
                .color(theme::TEXT_PRIMARY)
                .wrapping(text::Wrapping::Glyph),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(text("Copy").size(11))
            .padding([5, 10])
            .style(theme::secondary_button)
            .on_press(Message::CopyToClipboard {
                label: clip_owned,
                value: val_owned,
            }),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

pub fn category_visuals(category: TxCategory) -> (Color, Color, Color, &'static str, Color) {
    match category {
        TxCategory::Mined => (
            theme::GOLD_BG,
            theme::GOLD,
            theme::GOLD,
            "+",
            theme::GOLD,
        ),
        TxCategory::Received => (
            theme::SUCCESS_BG,
            theme::ACCENT,
            theme::ACCENT_HOVER,
            "+",
            theme::ACCENT_HOVER,
        ),
        TxCategory::Sent => (
            theme::DANGER_BG,
            theme::DANGER,
            theme::CORAL,
            "-",
            theme::CORAL,
        ),
        TxCategory::SelfTransfer => (
            theme::CYAN_BG,
            theme::CYAN,
            theme::CYAN,
            "",
            theme::CYAN,
        ),
    }
}
