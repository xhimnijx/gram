//! Send view:
//! - Recipient address input with live network-prefix validation rejecting
//!   cross-network addresses BEFORE proving
//! - Amount in GRAM (with live exact integer atom preview)
//! - Fee tier or custom atoms selector
//! - Optional UTF-8 memo (<= 88 bytes with live counter)
//! - Review confirmation modal trigger & non-freezing STARK proving indicator
//! - Broadcast confirmation card with copyable txid & payment proof JSON.

use iced::widget::{button, column, container, row, rule, space, text, text_input};
use iced::{Alignment, Element, Length};

use crate::app::{FeeSelection, GramApp, Message};
use crate::theme;
use crate::views::truncate_middle;
use crate::wallet_ops::{
    format_atoms, format_gram, parse_gram_to_atoms, AddressValidation,
};

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let Some(snap) = &app.wallet_snapshot else {
        return text("No unlocked wallet.").color(theme::TEXT_SECONDARY).into();
    };

    let proving = app.proving_stage.is_some();
    let validation = app.live_recipient_validation();

    let validation_badge: Element<'_, Message> = match &validation {
        AddressValidation::Empty => text(format!(
            "Expected {} address starting with '{}'",
            snap.network.as_str(),
            snap.network.address_prefix()
        ))
        .size(12)
        .color(theme::TEXT_MUTED)
        .into(),
        AddressValidation::Valid { pk_hex, network, .. } => container(
            text(format!(
                "Valid {} address (pk: {})",
                network.as_str(),
                truncate_middle(pk_hex, 10, 8)
            ))
            .size(12)
            .color(theme::ACCENT_HOVER),
        )
        .padding([6, 10])
        .style(theme::banner_style(
            theme::SUCCESS_BG,
            theme::ACCENT,
            theme::ACCENT_HOVER,
        ))
        .into(),
        AddressValidation::WrongNetwork { actual, expected } => container(
            text(format!(
                "Cross-network address rejected: this is a {} ({}) address, but your wallet is on {} ({}).",
                actual.as_str(),
                actual.address_prefix(),
                expected.as_str(),
                expected.address_prefix()
            ))
            .size(12)
            .color(theme::DANGER),
        )
        .padding([6, 10])
        .style(theme::banner_style(
            theme::DANGER_BG,
            theme::DANGER,
            theme::DANGER,
        ))
        .into(),
        AddressValidation::Invalid(reason) => container(
            text(reason.clone()).size(12).color(theme::DANGER),
        )
        .padding([6, 10])
        .style(theme::banner_style(
            theme::DANGER_BG,
            theme::DANGER,
            theme::DANGER,
        ))
        .into(),
    };

    let amount_hint: Element<'_, Message> = if app.send_amount_gram.trim().is_empty() {
        text(format!(
            "Available to spend: {} ({})",
            format_gram(snap.spendable_atoms),
            format_atoms(snap.spendable_atoms)
        ))
        .size(12)
        .color(theme::TEXT_MUTED)
        .into()
    } else {
        match parse_gram_to_atoms(&app.send_amount_gram) {
            Ok(atoms) => text(format!("Exact amount: {}", format_atoms(atoms)))
                .size(12)
                .color(theme::ACCENT_HOVER)
                .into(),
            Err(err) => text(err).size(12).color(theme::DANGER).into(),
        }
    };

    let fee_buttons = row![
        fee_btn(app, FeeSelection::Standard),
        fee_btn(app, FeeSelection::Priority),
        fee_btn(app, FeeSelection::Urgent),
        fee_btn(app, FeeSelection::Custom),
    ]
    .spacing(8);

    let memo_bytes = app.send_memo.len();
    let memo_color = if memo_bytes > 88 {
        theme::DANGER
    } else {
        theme::TEXT_MUTED
    };

    let can_review = !proving
        && matches!(validation, AddressValidation::Valid { .. })
        && parse_gram_to_atoms(&app.send_amount_gram).is_ok()
        && app.selected_fee_atoms().is_ok()
        && memo_bytes <= 88;

    let mut review_btn = button(
        text(if proving {
            "Generating STARK Proof..."
        } else {
            "Review Transaction"
        })
        .size(14),
    )
    .padding([11, 22])
    .style(theme::primary_button);
    if can_review {
        review_btn = review_btn.on_press(Message::RequestSendPreview);
    }

    let mut form = column![
        row![
            text("Send GRAM").size(20).color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            text(format!("Spendable: {}", format_gram(snap.spendable_atoms)))
                .size(13)
                .color(theme::ACCENT_HOVER),
        ]
        .align_y(Alignment::Center),
        text("Transactions are shielded end-to-end with ML-KEM-1024 and proven locally with Plonky3 STARKs.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        text("Recipient Address").size(13).color(theme::TEXT_SECONDARY),
        text_input(
            &format!("{}...", snap.network.address_prefix()),
            &app.send_recipient
        )
        .padding(10)
        .style(theme::input_style)
        .on_input(Message::SendRecipientChanged),
        validation_badge,
        text("Amount (GRAM)").size(13).color(theme::TEXT_SECONDARY),
        text_input("0.00000000", &app.send_amount_gram)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::SendAmountChanged),
        amount_hint,
        text("Network Fee").size(13).color(theme::TEXT_SECONDARY),
        fee_buttons,
    ]
    .spacing(10);

    if app.send_fee_selection == FeeSelection::Custom {
        form = form.push(
            text_input("Fee in atoms (e.g. 10000)", &app.send_custom_fee_atoms)
                .padding(10)
                .style(theme::input_style)
                .on_input(Message::SendCustomFeeChanged),
        );
    }

    form = form
        .push(
            row![
                text("Optional Encrypted Memo (UTF-8)")
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
                space().width(Length::Fill),
                text(format!("{memo_bytes} / 88 bytes"))
                    .size(12)
                    .color(memo_color),
            ]
            .align_y(Alignment::Center),
        )
        .push(
            text_input("Optional note for recipient", &app.send_memo)
                .padding(10)
                .style(theme::input_style)
                .on_input(Message::SendMemoChanged),
        )
        .push(rule::horizontal(1).style(theme::divider_style))
        .push(row![space().width(Length::Fill), review_btn]);

    let mut page = column![container(form)
        .padding(22)
        .width(Length::Fill)
        .style(theme::card_style)]
    .spacing(16);

    if let Some(outcome) = &app.last_send_outcome {
        page = page.push(
            container(
                column![
                    row![
                        text("Transaction Broadcast Accepted")
                            .size(16)
                            .color(theme::ACCENT_HOVER),
                        space().width(Length::Fill),
                        button(text("Clear").size(12))
                            .padding([5, 12])
                            .style(theme::secondary_button)
                            .on_press(Message::ClearSendOutcome),
                    ]
                    .align_y(Alignment::Center),
                    text(format!("TXID: {}", outcome.txid_hex))
                        .size(12)
                        .color(theme::TEXT_PRIMARY),
                    text(format!(
                        "Sent {} • Fee {} • Change {}",
                        format_gram(outcome.amount_atoms),
                        format_atoms(outcome.fee_atoms),
                        format_gram(outcome.change_atoms)
                    ))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
                    row![
                        button(text("Copy TXID").size(13))
                            .padding([8, 16])
                            .style(theme::secondary_button)
                            .on_press(Message::CopyToClipboard {
                                label: "txid".to_string(),
                                value: outcome.txid_hex.clone(),
                            }),
                        button(text("Copy Payment Proof JSON").size(13))
                            .padding([8, 16])
                            .style(theme::primary_button)
                            .on_press(Message::CopyToClipboard {
                                label: "payment proof JSON".to_string(),
                                value: outcome.payment_proof_json.clone(),
                            }),
                    ]
                    .spacing(10),
                ]
                .spacing(10),
            )
            .padding(18)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::SUCCESS_BG,
                theme::ACCENT,
                theme::TEXT_PRIMARY,
            )),
        );
    }

    page.into()
}

fn fee_btn(app: &GramApp, sel: FeeSelection) -> Element<'_, Message> {
    let active = app.send_fee_selection == sel;
    button(text(sel.label()).size(12))
        .padding([7, 12])
        .style(if active {
            theme::primary_button
        } else {
            theme::secondary_button
        })
        .on_press(Message::SendFeeSelectionChanged(sel))
        .into()
}
