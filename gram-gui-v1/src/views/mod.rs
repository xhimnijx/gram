//! Top-level layout shell (top bar, Simple/Advanced toggle, Lock button,
//! sidebar navigation, status banners, confirmation modal overlay) and view
//! submodule routing.

pub mod diagnostics;
pub mod miner;
pub mod node_network;
pub mod onboarding;
pub mod overview;
pub mod proofs;
pub mod receive;
pub mod send;
pub mod tx_detail;

use iced::widget::{
    button, column, container, opaque, progress_bar, row, rule, scrollable, space, stack, text,
};
use iced::{Alignment, Element, Length};

use crate::app::{BannerKind, GramApp, Message, Tab};
use crate::brand;
use crate::config::{ConnectionMode, UiMode};
use crate::theme;
use crate::wallet_ops::{format_atoms, format_gram};

pub fn view_root(app: &GramApp) -> Element<'_, Message> {
    let base: Element<'_, Message> = if !app.unlocked {
        onboarding::view(app)
    } else {
        view_unlocked_shell(app)
    };

    // Confirmation modal overlay for Send preview
    if let Some(preview) = &app.send_preview_modal {
        let modal_card = container(
            column![
                text("Confirm Quantum-Safe Transaction")
                    .size(20)
                    .color(theme::TEXT_PRIMARY),
                text("Review exact amounts before generating the Plonky3 STARK proof.")
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
                rule::horizontal(1).style(theme::divider_style),
                detail_row("Recipient", &truncate_middle(&preview.recipient_address, 26, 18)),
                detail_row(
                    "Amount",
                    &format!(
                        "{} ({})",
                        format_gram(preview.amount_atoms),
                        format_atoms(preview.amount_atoms)
                    ),
                ),
                detail_row(
                    "Network Fee",
                    &format!(
                        "{} ({})",
                        format_gram(preview.fee_atoms),
                        format_atoms(preview.fee_atoms)
                    ),
                ),
                detail_row(
                    "Change Returned",
                    &format!(
                        "{} ({})",
                        format_gram(preview.change_atoms),
                        format_atoms(preview.change_atoms)
                    ),
                ),
                detail_row("Inputs Selected", &format!("{} note(s)", preview.input_count)),
                detail_row(
                    "Memo",
                    if preview.memo.is_empty() {
                        "(none)"
                    } else {
                        preview.memo.as_str()
                    },
                ),
                rule::horizontal(1).style(theme::divider_style),
                row![
                    button(text("Cancel").size(14))
                        .padding([10, 18])
                        .style(theme::secondary_button)
                        .on_press(Message::CancelSendModal),
                    space().width(Length::Fill),
                    button(text("Prove & Broadcast").size(14))
                        .padding([10, 20])
                        .style(theme::primary_button)
                        .on_press(Message::ConfirmSend),
                ]
                .align_y(Alignment::Center)
                .spacing(12),
            ]
            .spacing(12),
        )
        .padding(24)
        .width(Length::Fixed(540.0))
        .style(theme::modal_card_style);

        let overlay = opaque(
            container(modal_card)
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .style(theme::modal_backdrop_style),
        );

        return stack![base, overlay].into();
    }

    // Cake Wallet-style full Transaction Details overlay (preserves Overview scroll)
    if let Some(detail) = &app.selected_tx_detail {
        let overlay = tx_detail::view(detail, app.banner.as_ref());
        return stack![base, overlay].into();
    }

    base
}

fn view_unlocked_shell(app: &GramApp) -> Element<'_, Message> {
    let topbar = view_topbar(app);
    let sidebar = view_sidebar(app);

    let mut content_col = column![].spacing(16);

    if let Some(banner) = &app.banner {
        let (bg, border, ink) = match banner.kind {
            BannerKind::NodeStartup | BannerKind::Info => {
                (theme::BG_CARD_ALT, theme::CYAN, theme::TEXT_PRIMARY)
            }
            BannerKind::Success => (theme::SUCCESS_BG, theme::ACCENT, theme::TEXT_PRIMARY),
            BannerKind::Error => (theme::DANGER_BG, theme::DANGER, theme::TEXT_PRIMARY),
        };
        content_col = content_col.push(
            container(
                row![
                    text(&banner.text).size(13).color(ink),
                    space().width(Length::Fill),
                    button(text("Dismiss").size(12))
                        .padding([4, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::DismissBanner),
                ]
                .align_y(Alignment::Center)
                .spacing(12),
            )
            .padding([10, 14])
            .width(Length::Fill)
            .style(theme::banner_style(bg, border, ink)),
        );
    }

    if let Some((stage, frac)) = &app.proving_stage {
        content_col = content_col.push(
            container(
                column![
                    row![
                        text(stage).size(14).color(theme::ACCENT_HOVER),
                        space().width(Length::Fill),
                        text(format!("{}%", (*frac * 100.0).round() as u32))
                            .size(13)
                            .color(theme::TEXT_SECONDARY),
                    ],
                    progress_bar(0.0..=1.0, *frac)
                        .girth(8)
                        .style(theme::progress_style),
                    text("Plonky3 STARK proving runs off the UI thread — keys never leave your device.")
                        .size(12)
                        .color(theme::TEXT_MUTED),
                ]
                .spacing(8),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::ACCENT_DIM,
                theme::ACCENT,
                theme::TEXT_PRIMARY,
            )),
        );
    }

    let page: Element<'_, Message> = match app.nav.active_tab {
        Tab::Overview => overview::view(app),
        Tab::Receive => receive::view(app),
        Tab::Send => send::view(app),
        Tab::NodeNetwork => node_network::view(app),
        Tab::Miner => miner::view(app),
        Tab::Proofs => proofs::view(app),
        Tab::Diagnostics => diagnostics::view(app),
    };
    content_col = content_col.push(page);

    let main_area = scrollable(
        container(content_col)
            .padding(24)
            .width(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill);

    column![
        topbar,
        row![sidebar, main_area]
            .width(Length::Fill)
            .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view_topbar(app: &GramApp) -> Element<'_, Message> {
    let net_name = app.current_network().as_str().to_uppercase();
    let net_pill = container(text(net_name).size(11).color(theme::CYAN))
        .padding([4, 10])
        .style(theme::pill_style(
            theme::BG_CARD_ALT,
            theme::CYAN,
            theme::CYAN,
        ));

    let (conn_label, conn_border, conn_ink) = if app.node_status.connected {
        let label = match app.config.connection_mode {
            ConnectionMode::Local => format!("Local Node • Height {}", app.node_status.height),
            ConnectionMode::Remote => format!("Remote Node • Height {}", app.node_status.height),
        };
        (label, theme::ACCENT, theme::ACCENT_HOVER)
    } else {
        let label = match app.config.connection_mode {
            ConnectionMode::Local => "Local Node • Starting".to_string(),
            ConnectionMode::Remote => "Remote Node • Disconnected".to_string(),
        };
        (label, theme::WARNING, theme::WARNING)
    };
    let conn_pill = container(text(conn_label).size(12).color(conn_ink))
        .padding([4, 12])
        .style(theme::pill_style(theme::BG_CARD, conn_border, conn_ink));

    let simple_active = app.nav.ui_mode == UiMode::Simple;
    let mode_toggle = row![
        button(text("Simple").size(12))
            .padding([6, 12])
            .style(if simple_active {
                theme::primary_button
            } else {
                theme::secondary_button
            })
            .on_press(Message::SetUiMode(UiMode::Simple)),
        button(text("Advanced").size(12))
            .padding([6, 12])
            .style(if !simple_active {
                theme::primary_button
            } else {
                theme::secondary_button
            })
            .on_press(Message::SetUiMode(UiMode::Advanced)),
    ]
    .spacing(6);

    let lock_btn = button(text("Lock Wallet").size(12))
        .padding([6, 14])
        .style(theme::danger_button)
        .on_press(Message::LockWallet);

    container(
        row![
            brand::bell_jar_mark(26.0),
            text("GRAM").size(18).color(theme::ACCENT_HOVER),
            text("Desktop").size(15).color(theme::TEXT_SECONDARY),
            net_pill,
            conn_pill,
            space().width(Length::Fill),
            mode_toggle,
            lock_btn,
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([12, 20])
    .width(Length::Fill)
    .style(theme::topbar_style)
    .into()
}

fn view_sidebar(app: &GramApp) -> Element<'_, Message> {
    let mut nav_col = column![].spacing(6);
    for &tab in app.nav.visible_tabs() {
        let active = app.nav.active_tab == tab;
        nav_col = nav_col.push(
            button(text(tab.label()).size(14))
                .padding([10, 14])
                .width(Length::Fill)
                .style(theme::nav_button(active))
                .on_press(Message::SelectTab(tab)),
        );
    }

    let mode_note = match app.config.connection_mode {
        ConnectionMode::Local => "Embedded NodeV1\n100% local keys & proofs",
        ConnectionMode::Remote => "Wallet-Only Remote Mode\nKeys & STARK proofs stay 100% local",
    };

    let footer = container(
        row![
            brand::bell_jar_mark(20.0),
            text(mode_note).size(11).color(theme::TEXT_MUTED),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding(10)
    .width(Length::Fill)
    .style(theme::card_alt_style);

    container(
        column![nav_col, space().height(Length::Fill), footer]
            .spacing(12)
            .height(Length::Fill),
    )
    .padding(14)
    .width(Length::Fixed(220.0))
    .height(Length::Fill)
    .style(theme::sidebar_style)
    .into()
}

pub fn detail_row<'a>(label: &'a str, value: &str) -> Element<'a, Message> {
    row![
        text(label)
            .size(13)
            .color(theme::TEXT_SECONDARY)
            .width(Length::Fixed(140.0)),
        text(value.to_string()).size(13).color(theme::TEXT_PRIMARY),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .into()
}

pub fn truncate_middle(text: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= head + tail + 3 {
        return text.to_string();
    }
    let start: String = chars[..head].iter().collect();
    let end: String = chars[chars.len() - tail..].iter().collect();
    format!("{start}...{end}")
}
