//! Advanced Mode — Payment Proofs view:
//! - Export self-contained offline payment proof JSON for sent transactions
//! - Verify any pasted payment proof offline, sanitizing untrusted memo text
//!   against C0/DEL, C1, and Unicode bidi overrides.

use iced::widget::{
    button, column, container, pick_list, row, rule, space, text, text_editor, text_input,
};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message};
use crate::config::NetworkKind;
use crate::theme;
use crate::views::{detail_row, truncate_middle};
use crate::wallet_ops::{format_atoms, format_gram, TxDirection};

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let outgoing: Vec<_> = app
        .history
        .iter()
        .filter(|tx| tx.direction == TxDirection::Outgoing)
        .collect();

    let mut export_col = column![
        text("Export Payment Proof")
            .size(18)
            .color(theme::TEXT_PRIMARY),
        text("Generate a self-contained payment proof JSON proving you paid a specific recipient and amount without revealing your private spending keys.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        row![
            text_input("Paste sent transaction ID (128 hex chars)", &app.export_txid_input)
                .padding(10)
                .style(theme::input_style)
                .on_input(Message::ExportTxidInputChanged),
            button(text("Export Proof").size(13))
                .padding([10, 18])
                .style(theme::primary_button)
                .on_press(Message::RequestExportPaymentProof(String::new())),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if !outgoing.is_empty() {
        let mut quick = row![text("Recent sent:").size(12).color(theme::TEXT_MUTED)]
            .spacing(8)
            .align_y(Alignment::Center);
        for tx in outgoing.iter().take(4) {
            quick = quick.push(
                button(
                    text(format!(
                        "{} ({})",
                        truncate_middle(&tx.txid_hex, 8, 6),
                        format_gram(tx.amount_atoms)
                    ))
                    .size(11),
                )
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press(Message::RequestExportPaymentProof(tx.txid_hex.clone())),
            );
        }
        export_col = export_col.push(quick);
    }

    if let Some(json_str) = &app.exported_proof_json {
        let preview = if json_str.len() > 600 {
            format!("{}...\n({} bytes total)", &json_str[..600], json_str.len())
        } else {
            json_str.clone()
        };
        export_col = export_col.push(
            container(
                column![
                    row![
                        text("EXPORTED PAYMENT PROOF JSON")
                            .size(11)
                            .color(theme::ACCENT_HOVER),
                        space().width(Length::Fill),
                        button(text("Copy Proof JSON").size(12))
                            .padding([6, 14])
                            .style(theme::primary_button)
                            .on_press(Message::CopyToClipboard {
                                label: "payment proof JSON".to_string(),
                                value: json_str.clone(),
                            }),
                    ]
                    .align_y(Alignment::Center),
                    text(preview).size(11).color(theme::TEXT_SECONDARY),
                ]
                .spacing(8),
            )
            .padding(12)
            .width(Length::Fill)
            .style(theme::card_alt_style),
        );
    }

    let export_card = container(export_col)
        .padding(20)
        .width(Length::Fill)
        .style(theme::card_style);

    // Offline verification card
    let mut verify_col = column![
        row![
            text("Verify Payment Proof Offline")
                .size(18)
                .color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            text("Network:").size(12).color(theme::TEXT_SECONDARY),
            pick_list(
                &NetworkKind::ALL[..],
                Some(app.verify_network),
                Message::VerifyNetworkChanged,
            ),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        text("Paste any gram-mobile-payment-proof/1 JSON envelope below. Verification runs 100% offline; untrusted memos are sanitized against control and bidi override characters.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        text_editor(&app.verify_proof_editor)
            .placeholder("Paste payment proof JSON here...")
            .height(Length::Fixed(150.0))
            .on_action(Message::VerifyProofEditorAction),
        row![
            space().width(Length::Fill),
            button(text("Verify Offline").size(13))
                .padding([10, 20])
                .style(theme::primary_button)
                .on_press(Message::SubmitVerifyPaymentProof),
        ],
    ]
    .spacing(10);

    if let Some(res) = &app.verified_proof_result {
        verify_col = verify_col.push(
            container(
                column![
                    row![
                        text("PAYMENT PROOF VERIFIED (VALID)")
                            .size(13)
                            .color(theme::ACCENT_HOVER),
                        space().width(Length::Fill),
                        button(text("Clear").size(11))
                            .padding([4, 10])
                            .style(theme::secondary_button)
                            .on_press(Message::ClearVerifyResult),
                    ]
                    .align_y(Alignment::Center),
                    detail_row("Network", res.network.as_str()),
                    detail_row("TXID", &truncate_middle(&res.txid_hex, 20, 16)),
                    detail_row(
                        "Verified Amount",
                        &format!(
                            "{} ({})",
                            format_gram(res.value_atoms),
                            format_atoms(res.value_atoms)
                        ),
                    ),
                    detail_row("Recipient", &truncate_middle(&res.recipient_address, 24, 16)),
                    detail_row(
                        "Sanitized Memo",
                        if res.memo.is_empty() {
                            "(empty)"
                        } else {
                            res.memo.as_str()
                        },
                    ),
                ]
                .spacing(6),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::SUCCESS_BG,
                theme::ACCENT,
                theme::TEXT_PRIMARY,
            )),
        );
    }

    let verify_card = container(verify_col)
        .padding(20)
        .width(Length::Fill)
        .style(theme::card_style);

    column![export_card, verify_card].spacing(16).into()
}
