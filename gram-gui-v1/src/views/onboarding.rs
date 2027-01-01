//! Onboarding & Lock Screen views:
//! - Unlock existing encrypted wallet
//! - Create new wallet (network, local vs remote mode, password + optional passphrase,
//!   clear 25-word recovery phrase backup screen with required confirmation checkbox)
//! - Restore existing wallet from 24- or 25-word mnemonic + birthday height.

use iced::widget::{
    button, checkbox, column, container, pick_list, row, rule, scrollable, space, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::app::{BannerKind, GramApp, Message, OnboardingMode};
use crate::brand;
use crate::config::{ConnectionMode, NetworkKind, MAINNET_PRELAUNCH_LOCK_MESSAGE};
use crate::theme;

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let header = column![
        row![
            brand::bell_jar_mark(40.0),
            text("GRAM DESKTOP WALLET")
                .size(24)
                .color(theme::ACCENT_HOVER),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
        text("Post-Quantum Shielded Wallet (ML-KEM-1024 + Plonky3 STARKs)")
            .size(13)
            .color(theme::TEXT_SECONDARY),
    ]
    .spacing(6)
    .align_x(Alignment::Center);

    let mode_tabs = if app.onboarding == OnboardingMode::CreateMnemonicBackup {
        row![]
    } else {
        row![
            tab_btn(
                "Unlock Existing",
                app.onboarding == OnboardingMode::Unlock,
                Message::SwitchOnboarding(OnboardingMode::Unlock),
            ),
            tab_btn(
                "Create New Wallet",
                app.onboarding == OnboardingMode::Create,
                Message::SwitchOnboarding(OnboardingMode::Create),
            ),
            tab_btn(
                "Restore Wallet",
                app.onboarding == OnboardingMode::Restore,
                Message::SwitchOnboarding(OnboardingMode::Restore),
            ),
        ]
        .spacing(8)
    };

    let body: Element<'_, Message> = match app.onboarding {
        OnboardingMode::Unlock => view_unlock(app),
        OnboardingMode::Create => view_create(app),
        OnboardingMode::CreateMnemonicBackup => view_mnemonic_backup(app),
        OnboardingMode::Restore => view_restore(app),
    };

    let mut stack_col = column![header, mode_tabs].spacing(18).align_x(Alignment::Center);

    if let Some(banner) = &app.banner {
        let (bg, border, ink) = match banner.kind {
            BannerKind::NodeStartup | BannerKind::Info => {
                (theme::BG_CARD_ALT, theme::CYAN, theme::TEXT_PRIMARY)
            }
            BannerKind::Success => (theme::SUCCESS_BG, theme::ACCENT, theme::TEXT_PRIMARY),
            BannerKind::Error => (theme::DANGER_BG, theme::DANGER, theme::TEXT_PRIMARY),
        };
        stack_col = stack_col.push(
            container(text(&banner.text).size(13).color(ink))
                .padding([10, 14])
                .width(Length::Fixed(620.0))
                .style(theme::banner_style(bg, border, ink)),
        );
    }

    if let Some(busy) = &app.busy_label {
        stack_col = stack_col.push(
            container(text(busy).size(13).color(theme::ACCENT_HOVER))
                .padding([10, 14])
                .width(Length::Fixed(620.0))
                .style(theme::banner_style(
                    theme::ACCENT_DIM,
                    theme::ACCENT,
                    theme::ACCENT_HOVER,
                )),
        );
    }

    stack_col = stack_col.push(
        container(body)
            .padding(24)
            .width(Length::Fixed(620.0))
            .style(theme::card_style),
    );

    stack_col = stack_col.push(
        text(format!(
            "Data directory: {}",
            app.backend.data_dir().display()
        ))
        .size(11)
        .color(theme::TEXT_MUTED),
    );

    scrollable(
        container(stack_col)
            .padding(32)
            .width(Length::Fill)
            .center_x(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn tab_btn(label: &'static str, active: bool, msg: Message) -> Element<'static, Message> {
    button(text(label).size(13))
        .padding([8, 16])
        .style(if active {
            theme::primary_button
        } else {
            theme::secondary_button
        })
        .on_press(msg)
        .into()
}

fn view_unlock(app: &GramApp) -> Element<'_, Message> {
    let busy = app.busy_label.is_some();
    let mut unlock_btn = button(text("Unlock Wallet").size(14))
        .padding([10, 22])
        .style(theme::primary_button);
    if !busy {
        unlock_btn = unlock_btn.on_press(Message::SubmitUnlock);
    }

    column![
        text("Unlock Encrypted Wallet")
            .size(18)
            .color(theme::TEXT_PRIMARY),
        text("Enter your wallet encryption password. Keys are decrypted locally in memory and wiped immediately on Lock or exit.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        text("Wallet Password").size(13).color(theme::TEXT_SECONDARY),
        text_input("Enter wallet password", app.unlock_password.as_str())
            .secure(true)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::UnlockPasswordChanged)
            .on_submit(Message::SubmitUnlock),
        row![space().width(Length::Fill), unlock_btn],
    ]
    .spacing(12)
    .into()
}

fn view_create(app: &GramApp) -> Element<'_, Message> {
    let busy = app.busy_label.is_some();
    let mut create_btn = button(text("Create Encrypted Wallet").size(14))
        .padding([10, 22])
        .style(theme::primary_button);
    if !busy {
        create_btn = create_btn.on_press(Message::SubmitCreateWallet);
    }

    let mut col = column![
        text("Create New Wallet")
            .size(18)
            .color(theme::TEXT_PRIMARY),
        text("Generates a fresh 25-word quantum-safe wallet fully compatible with gram-cli-v1 and Gram mobile wallets.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        connection_selectors(app),
        text("Encryption Password").size(13).color(theme::TEXT_SECONDARY),
        text_input("Set a strong password", app.create_password.as_str())
            .secure(true)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::CreatePasswordChanged),
        text("Confirm Password").size(13).color(theme::TEXT_SECONDARY),
        text_input("Repeat password", app.create_password_confirm.as_str())
            .secure(true)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::CreatePasswordConfirmChanged),
        text("Optional Mnemonic Passphrase (BIP39-style, leave empty for none)")
            .size(12)
            .color(theme::TEXT_MUTED),
        text_input("Optional passphrase", app.create_passphrase.as_str())
            .secure(true)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::CreatePassphraseChanged),
    ]
    .spacing(10);

    col = col.push(row![space().width(Length::Fill), create_btn]);
    col.into()
}

fn view_mnemonic_backup(app: &GramApp) -> Element<'_, Message> {
    let words: Vec<(usize, String)> = app
        .created_mnemonic
        .as_ref()
        .map(|m| {
            m.split_whitespace()
                .enumerate()
                .map(|(i, w)| (i + 1, w.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut grid = column![].spacing(6);
    for chunk in words.chunks(5) {
        let mut r = row![].spacing(8);
        for (idx, word) in chunk {
            r = r.push(
                container(
                    row![
                        text(format!("{idx:02}.")).size(12).color(theme::TEXT_MUTED),
                        text(word.clone()).size(13).color(theme::TEXT_PRIMARY),
                    ]
                    .spacing(6),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(theme::card_alt_style),
            );
        }
        grid = grid.push(r);
    }

    let mut continue_btn = button(text("Continue to Wallet").size(14))
        .padding([10, 22])
        .style(theme::primary_button);
    if app.mnemonic_backed_up {
        continue_btn = continue_btn.on_press(Message::ConfirmMnemonicSaved);
    }

    column![
        text("Back Up Your 25-Word Recovery Phrase")
            .size(18)
            .color(theme::WARNING),
        text("Write these 25 words down offline in exact order. Anyone with this phrase can spend your funds. This screen is shown once and wiped from UI memory when you continue.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        grid,
        rule::horizontal(1).style(theme::divider_style),
        checkbox(app.mnemonic_backed_up)
            .label("I have written down my 25-word recovery phrase and stored it safely offline.")
            .on_toggle(Message::MnemonicAckToggled),
        row![space().width(Length::Fill), continue_btn],
    ]
    .spacing(14)
    .into()
}

fn view_restore(app: &GramApp) -> Element<'_, Message> {
    let busy = app.busy_label.is_some();
    let mut restore_btn = button(text("Restore Wallet").size(14))
        .padding([10, 22])
        .style(theme::primary_button);
    if !busy {
        restore_btn = restore_btn.on_press(Message::SubmitRestoreWallet);
    }

    column![
        text("Restore Existing Wallet")
            .size(18)
            .color(theme::TEXT_PRIMARY),
        text("Restore from a 25-word (or 24-word + birthday height) recovery phrase.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
        connection_selectors(app),
        text("Recovery Phrase (25 or 24 words)")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        text_input(
            "word1 word2 word3 ... word25",
            app.restore_mnemonic.as_str()
        )
        .padding(10)
        .style(theme::input_style)
        .on_input(Message::RestoreMnemonicChanged),
        row![
            column![
                text("Birthday Height").size(13).color(theme::TEXT_SECONDARY),
                text_input("0", &app.restore_birthday)
                    .padding(10)
                    .style(theme::input_style)
                    .on_input(Message::RestoreBirthdayChanged),
            ]
            .spacing(6)
            .width(Length::FillPortion(1)),
            column![
                text("Optional Passphrase")
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
                text_input("Optional passphrase", app.restore_passphrase.as_str())
                    .secure(true)
                    .padding(10)
                    .style(theme::input_style)
                    .on_input(Message::RestorePassphraseChanged),
            ]
            .spacing(6)
            .width(Length::FillPortion(2)),
        ]
        .spacing(12),
        text("New Local Encryption Password")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        text_input("Set encryption password", app.restore_password.as_str())
            .secure(true)
            .padding(10)
            .style(theme::input_style)
            .on_input(Message::RestorePasswordChanged),
        row![space().width(Length::Fill), restore_btn],
    ]
    .spacing(10)
    .into()
}

fn connection_selectors(app: &GramApp) -> Element<'_, Message> {
    let net_picker = pick_list(
        &NetworkKind::SELECTABLE[..],
        Some(if app.onboard_network.is_prelaunch_locked() {
            NetworkKind::Testnet
        } else {
            app.onboard_network
        }),
        Message::OnboardingNetworkChanged,
    )
    .width(Length::Fill);

    let mainnet_notice = container(
        text(MAINNET_PRELAUNCH_LOCK_MESSAGE)
            .size(12)
            .color(theme::WARNING),
    )
    .padding([8, 12])
    .width(Length::Fill)
    .style(theme::banner_style(
        theme::WARNING_BG,
        theme::WARNING,
        theme::WARNING,
    ));

    let local_active = app.onboard_conn_mode == ConnectionMode::Local;
    let mode_row = row![
        button(text("Embedded Local Node (Default)").size(12))
            .padding([8, 12])
            .width(Length::Fill)
            .style(if local_active {
                theme::primary_button
            } else {
                theme::secondary_button
            })
            .on_press(Message::OnboardingConnectionModeChanged(
                ConnectionMode::Local,
            )),
        button(text("Wallet-Only Remote Node").size(12))
            .padding([8, 12])
            .width(Length::Fill)
            .style(if !local_active {
                theme::primary_button
            } else {
                theme::secondary_button
            })
            .on_press(Message::OnboardingConnectionModeChanged(
                ConnectionMode::Remote,
            )),
    ]
    .spacing(8);

    let mut col = column![
        text("Network").size(13).color(theme::TEXT_SECONDARY),
        net_picker,
        mainnet_notice,
        text("Connection Mode").size(13).color(theme::TEXT_SECONDARY),
        mode_row,
    ]
    .spacing(8);

    if app.onboard_conn_mode == ConnectionMode::Remote {
        col = col.push(
            container(
                column![
                    text("Wallet-Only Remote Mode stores zero local blockchain data. Your keys & Plonky3 STARK proofs stay 100% local on this computer.")
                        .size(12)
                        .color(theme::CYAN),
                    text("Remote Public Wallet RPC URL (V1-7a 9-method endpoint)")
                        .size(12)
                        .color(theme::TEXT_SECONDARY),
                    text_input("http://127.0.0.1:8546", &app.onboard_remote_url)
                        .padding(8)
                        .style(theme::input_style)
                        .on_input(Message::OnboardingRemoteUrlChanged),
                    text("Optional Bearer Token")
                        .size(12)
                        .color(theme::TEXT_SECONDARY),
                    text_input("Optional bearer token", app.onboard_remote_token.as_str())
                        .secure(true)
                        .padding(8)
                        .style(theme::input_style)
                        .on_input(Message::OnboardingRemoteTokenChanged),
                ]
                .spacing(6),
            )
            .padding(12)
            .width(Length::Fill)
            .style(theme::card_alt_style),
        );
    }

    col.into()
}
