//! Receive view: primary post-quantum Gram address with Copy button and
//! crisp scannable QR code rendered via pure-CPU `iced::widget::qr_code`.

use iced::widget::{button, column, container, qr_code, row, rule, space, text};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message};
use crate::theme;

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let Some(snap) = &app.wallet_snapshot else {
        return text("No unlocked wallet.").color(theme::TEXT_SECONDARY).into();
    };

    let qr_section: Element<'_, Message> = if let Some(data) = &app.receive_qr {
        container(
            qr_code(data)
                .total_size(260)
                .style(theme::qr_code_style),
        )
        .padding(16)
        .style(theme::qr_box_style)
        .into()
    } else {
        container(
            text("QR code unavailable")
                .size(13)
                .color(theme::TEXT_MUTED),
        )
        .padding(24)
        .style(theme::card_alt_style)
        .into()
    };

    // Wrap the long post-quantum ML-KEM-1024 Bech32 address into readable lines.
    let wrapped = wrap_address_lines(&snap.primary_address, 68);

    let address_box = container(
        column![
            row![
                text("PRIMARY RECEIVE ADDRESS")
                    .size(11)
                    .color(theme::TEXT_MUTED),
                space().width(Length::Fill),
                container(
                    text(format!(
                        "{} • {} chars",
                        snap.network.as_str().to_uppercase(),
                        snap.primary_address.len()
                    ))
                    .size(11)
                    .color(theme::CYAN)
                )
                .padding([3, 8])
                .style(theme::pill_style(
                    theme::BG_CARD,
                    theme::CYAN,
                    theme::CYAN,
                )),
            ]
            .align_y(Alignment::Center),
            text(wrapped).size(11).color(theme::TEXT_PRIMARY),
            row![
                button(text("Copy Address").size(14))
                    .padding([10, 20])
                    .style(theme::primary_button)
                    .on_press(Message::CopyToClipboard {
                        label: "receive address".to_string(),
                        value: snap.primary_address.clone(),
                    }),
                space().width(Length::Fill),
                text(format!("Prefix: {}", snap.network.address_prefix()))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(18)
    .width(Length::Fill)
    .style(theme::card_alt_style);

    container(
        column![
            text("Receive GRAM")
                .size(20)
                .color(theme::TEXT_PRIMARY),
            text("Share this post-quantum ML-KEM-1024 shielded address or let the sender scan the QR code below. Incoming notes are detected locally via private view-tag trial decryption.")
                .size(13)
                .color(theme::TEXT_SECONDARY),
            rule::horizontal(1).style(theme::divider_style),
            row![
                container(qr_section).center_x(Length::Shrink),
                address_box,
            ]
            .spacing(20)
            .align_y(Alignment::Start),
        ]
        .spacing(16),
    )
    .padding(22)
    .width(Length::Fill)
    .style(theme::card_style)
    .into()
}

fn wrap_address_lines(address: &str, line_width: usize) -> String {
    let mut out = String::with_capacity(address.len() + address.len() / line_width + 1);
    for (idx, ch) in address.chars().enumerate() {
        if idx > 0 && idx % line_width == 0 {
            out.push('\n');
        }
        out.push(ch);
    }
    out
}
