//! Advanced Mode — Security & Diagnostics view:
//! - Version/commit badge, renderer & security guarantees
//! - Wallet data directory, config path, optional `ecosystem.toml` handoff info
//! - Bounded sanitized activity log ring buffer (C0/DEL/C1/bidi stripped).

use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message, APP_VERSION};
use crate::config::GuiConfig;
use crate::theme;
use crate::views::detail_row;

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let data_dir = app.backend.data_dir().display().to_string();
    let cfg_path = GuiConfig::config_path(app.backend.data_dir())
        .display()
        .to_string();
    let eco_source = app
        .backend
        .ecosystem_source()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(none detected)".to_string());
    let eco_components = if app.backend.ecosystem().installed_components.is_empty() {
        "(none)".to_string()
    } else {
        app.backend.ecosystem().installed_components.join(", ")
    };
    let eco_release_tag = app
        .backend
        .ecosystem()
        .installed_version
        .as_deref()
        .unwrap_or("(untracked)");
    let eco_pubkey_fp = app
        .backend
        .ecosystem()
        .release_pubkey_fingerprint
        .as_deref()
        .unwrap_or("(none)");

    let info_card = container(
        column![
            row![
                text("Security & Diagnostics")
                    .size(20)
                    .color(theme::TEXT_PRIMARY),
                space().width(Length::Fill),
                container(text(APP_VERSION).size(11).color(theme::ACCENT_HOVER))
                    .padding([4, 10])
                    .style(theme::pill_style(
                        theme::ACCENT_DIM,
                        theme::ACCENT,
                        theme::ACCENT_HOVER,
                    )),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style),
            detail_row("Renderer", "Pure-CPU iced tiny-skia (zero GPU crates)"),
            detail_row("Key Hygiene", "Zeroizing buffers, immediate Lock/Drop wipe, Unix 0600 files"),
            detail_row("Wallet Format", "gram-cli-v1 / gram-mobile-ffi parity (wallet.redb + .keys)"),
            detail_row("Data Directory", &data_dir),
            detail_row("GUI Config", &cfg_path),
            detail_row("Ecosystem Handoff", &eco_source),
            detail_row("Installed Release", eco_release_tag),
            detail_row("Release Key FP", eco_pubkey_fp),
            detail_row("Installed Suite", &eco_components),
            row![
                space().width(Length::Fill),
                button(text("Copy Data Dir Path").size(12))
                    .padding([7, 14])
                    .style(theme::secondary_button)
                    .on_press(Message::CopyToClipboard {
                        label: "data directory path".to_string(),
                        value: data_dir,
                    }),
            ],
        ]
        .spacing(8),
    )
    .padding(20)
    .width(Length::Fill)
    .style(theme::card_style);

    let mut log_col = column![
        row![
            text("Sanitized Activity Log (Bounded Ring Buffer)")
                .size(16)
                .color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            text(format!("{} / 256 entries", app.activity_log.len()))
                .size(12)
                .color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(6);

    if app.activity_log.is_empty() {
        log_col = log_col.push(
            text("No activity recorded yet.")
                .size(12)
                .color(theme::TEXT_MUTED),
        );
    } else {
        for entry in app.activity_log.iter().rev().take(80) {
            log_col = log_col.push(
                container(
                    row![
                        text(format!("[{}]", entry.category))
                            .size(11)
                            .color(theme::CYAN)
                            .width(Length::Fixed(76.0)),
                        text(&entry.message)
                            .size(12)
                            .color(theme::TEXT_PRIMARY)
                            .width(Length::Fill),
                    ]
                    .spacing(10),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(theme::card_alt_style),
            );
        }
    }

    let log_card = container(log_col)
        .padding(20)
        .width(Length::Fill)
        .style(theme::card_style);

    column![info_card, log_card].spacing(16).into()
}
