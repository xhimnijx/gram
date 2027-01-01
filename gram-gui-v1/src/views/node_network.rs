//! Advanced Mode — Node & Network view:
//! - Live chain height, best block hash, peer counts, prune mode, mempool stats
//! - Embedded Local Node vs Wallet-Only Remote Node switcher (with ecosystem presets)
//! - One-click V1-7a "Allow Mobile / Remote Wallet Connections" public RPC
//!   gateway toggle, bind address, optional 0600 bearer token, pairing URL & QR code.

use iced::widget::{
    button, checkbox, column, container, pick_list, qr_code, row, rule, space, text, text_input,
    toggler,
};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message};
use crate::config::{ConnectionMode, PruneChoice, MAINNET_PRELAUNCH_LOCK_MESSAGE};
use crate::theme;
use crate::views::{detail_row, truncate_middle};

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let st = &app.node_status;

    let best_hash_display = if st.best_block_hash.is_empty() {
        "(unavailable)".to_string()
    } else {
        truncate_middle(&st.best_block_hash, 20, 16)
    };

    let peer_display = match app.config.connection_mode {
        ConnectionMode::Local => format!(
            "{} total ({} inbound / {} outbound)",
            st.peers_total, st.peers_inbound, st.peers_outbound
        ),
        ConnectionMode::Remote => "N/A (Wallet-Only Remote Mode — 9-method public RPC)".to_string(),
    };

    let status_card = container(
        column![
            row![
                text("Node & Chain Telemetry")
                    .size(18)
                    .color(theme::TEXT_PRIMARY),
                space().width(Length::Fill),
                container(
                    text(if st.connected { "CONNECTED" } else { "OFFLINE" })
                        .size(11)
                        .color(if st.connected {
                            theme::ACCENT_HOVER
                        } else {
                            theme::WARNING
                        })
                )
                .padding([4, 10])
                .style(theme::pill_style(
                    if st.connected {
                        theme::SUCCESS_BG
                    } else {
                        theme::WARNING_BG
                    },
                    if st.connected {
                        theme::ACCENT
                    } else {
                        theme::WARNING
                    },
                    if st.connected {
                        theme::ACCENT_HOVER
                    } else {
                        theme::WARNING
                    },
                )),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(theme::divider_style),
            detail_row("Mode", app.config.connection_mode.label()),
            detail_row("Endpoint", &st.endpoint_label),
            detail_row("Chain", if st.chain_name.is_empty() { "—" } else { &st.chain_name }),
            detail_row("Height / Headers", &format!("{} / {}", st.height, st.headers)),
            detail_row("Best Block Hash", &best_hash_display),
            detail_row("Prune Mode", &st.prune_mode_label),
            detail_row("Peers", &peer_display),
            detail_row(
                "Mempool",
                &format!(
                    "{} accepted • {} pending • {} bytes",
                    st.mempool_txs, st.mempool_pending, st.mempool_bytes
                ),
            ),
        ]
        .spacing(8),
    )
    .padding(20)
    .width(Length::Fill)
    .style(theme::card_style);

    // Connection Mode switcher card
    let local_selected = app.draft_conn_mode == ConnectionMode::Local;
    let mut conn_col = column![
        text("Connection Mode Switcher")
            .size(18)
            .color(theme::TEXT_PRIMARY),
        text("Switch between running an in-process NodeV1 or Wallet-Only Remote Mode (zero local blockchain storage; private keys & Plonky3 proofs remain 100% local).")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(12);

    if app.current_network().is_prelaunch_locked() {
        conn_col = conn_col.push(
            container(
                text(MAINNET_PRELAUNCH_LOCK_MESSAGE)
                    .size(12)
                    .color(theme::WARNING),
            )
            .padding(10)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::WARNING_BG,
                theme::WARNING,
                theme::WARNING,
            )),
        );
    }

    conn_col = conn_col.push(
        row![
            button(text("Embedded Local Node").size(13))
                .padding([9, 16])
                .width(Length::Fill)
                .style(if local_selected {
                    theme::primary_button
                } else {
                    theme::secondary_button
                })
                .on_press(Message::SettingsConnectionModeChanged(
                    ConnectionMode::Local,
                )),
            button(text("Wallet-Only (Remote Node)").size(13))
                .padding([9, 16])
                .width(Length::Fill)
                .style(if !local_selected {
                    theme::primary_button
                } else {
                    theme::secondary_button
                })
                .on_press(Message::SettingsConnectionModeChanged(
                    ConnectionMode::Remote,
                )),
        ]
        .spacing(10),
    );

    if local_selected {
        conn_col = conn_col
            .push(text("Local Node Prune Mode").size(13).color(theme::TEXT_SECONDARY))
            .push(
                pick_list(
                    &PruneChoice::ALL[..],
                    Some(app.draft_prune_mode),
                    Message::SettingsPruneModeChanged,
                )
                .width(Length::Fill),
            )
            .push(
                text("Proofs mode is the default so wallet sync works out of the box without storing old STARK proofs. Internal loopback RPC uses an auto-generated memory-only admin token that is never displayed.")
                    .size(12)
                    .color(theme::TEXT_MUTED),
            );
    } else {
        conn_col = conn_col
            .push(
                container(
                    text("Wallet-Only Remote Mode runs ZERO local NodeV1, stores ZERO local blockchain data, and restricts every RPC call to the 9 read-only + sendrawtransaction V1-7a public methods. Keys & Plonky3 proofs never leave this desktop.")
                        .size(12)
                        .color(theme::CYAN),
                )
                .padding(10)
                .width(Length::Fill)
                .style(theme::card_alt_style),
            )
            .push(
                text("Remote V1-7a Public Wallet RPC Endpoint")
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
            )
            .push(
                text_input("http://127.0.0.1:8546", &app.draft_remote_url)
                    .padding(10)
                    .style(theme::input_style)
                    .on_input(Message::SettingsRemoteUrlChanged),
            );

        let presets = &app.backend.ecosystem().remote_nodes;
        if !presets.is_empty() {
            let mut preset_row = row![text("Ecosystem presets:").size(12).color(theme::TEXT_MUTED)]
                .spacing(8)
                .align_y(Alignment::Center);
            for (idx, preset) in presets.iter().enumerate() {
                preset_row = preset_row.push(
                    button(text(&preset.name).size(12))
                        .padding([5, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::SelectRemotePreset(idx)),
                );
            }
            conn_col = conn_col.push(preset_row);
        }

        conn_col = conn_col
            .push(
                text("Optional Remote Bearer Token (leave blank to keep existing, or paste new token)")
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            )
            .push(
                text_input("Optional bearer token", app.draft_remote_token.as_str())
                    .secure(true)
                    .padding(10)
                    .style(theme::input_style)
                    .on_input(Message::SettingsRemoteTokenChanged),
            );
    }

    conn_col = conn_col.push(row![
        space().width(Length::Fill),
        button(text("Apply Connection Mode").size(13))
            .padding([10, 20])
            .style(theme::primary_button)
            .on_press(Message::ApplyConnectionSettings),
    ]);

    let conn_card = container(conn_col)
        .padding(20)
        .width(Length::Fill)
        .style(theme::card_style);

    // V1-7a Mobile / Remote Wallet Gateway toggle card
    let gw = &app.gateway_status;
    let is_local_active = app.config.connection_mode == ConnectionMode::Local;

    let mut gw_col = column![
        row![
            text("Mobile / Remote Wallet Gateway (V1-7a Public RPC)")
                .size(18)
                .color(theme::TEXT_PRIMARY),
            space().width(Length::Fill),
            container(
                text(if gw.running { "ACTIVE" } else { "STOPPED" })
                    .size(11)
                    .color(if gw.running {
                        theme::ACCENT_HOVER
                    } else {
                        theme::TEXT_MUTED
                    })
            )
            .padding([4, 10])
            .style(theme::pill_style(
                if gw.running {
                    theme::SUCCESS_BG
                } else {
                    theme::BG_CARD_ALT
                },
                if gw.running {
                    theme::ACCENT
                } else {
                    theme::BORDER_SUBTLE
                },
                if gw.running {
                    theme::ACCENT_HOVER
                } else {
                    theme::TEXT_MUTED
                },
            )),
        ]
        .align_y(Alignment::Center),
        text("Expose a strictly read-only 9-method public wallet RPC gateway so your Gram Android or remote desktop wallet can sync and broadcast through your own node — never exposing your internal admin token.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(12);

    if !is_local_active {
        gw_col = gw_col.push(
            container(
                text("Switch to Embedded Local Node mode to host a Mobile/Remote Wallet Gateway.")
                    .size(13)
                    .color(theme::WARNING),
            )
            .padding(12)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::WARNING_BG,
                theme::WARNING,
                theme::WARNING,
            )),
        );
    } else {
        gw_col = gw_col
            .push(
                toggler(gw.running)
                    .label("Allow Mobile / Remote Wallet Connections")
                    .on_toggle(Message::TogglePublicGateway),
            )
            .push(
                row![
                    column![
                        text("Gateway Bind Address (ip:port)")
                            .size(12)
                            .color(theme::TEXT_SECONDARY),
                        text_input("127.0.0.1:8546", &app.draft_gateway_bind)
                            .padding(8)
                            .style(theme::input_style)
                            .on_input(Message::GatewayBindChanged),
                    ]
                    .spacing(6)
                    .width(Length::Fill),
                ]
                .spacing(12),
            )
            .push(
                row![
                    checkbox(app.draft_gateway_require_token)
                        .label("Require generated public bearer token (stored 0600, distinct from admin token)")
                        .on_toggle(Message::GatewayRequireTokenToggled),
                    space().width(Length::Fill),
                    button(text("Rotate Public Token").size(12))
                        .padding([6, 12])
                        .style(theme::secondary_button)
                        .on_press(Message::RegenerateGatewayToken),
                ]
                .align_y(Alignment::Center)
                .spacing(10),
            );

        if let Some(warn) = &gw.non_loopback_warning {
            gw_col = gw_col.push(
                container(text(warn).size(12).color(theme::WARNING))
                    .padding(10)
                    .width(Length::Fill)
                    .style(theme::banner_style(
                        theme::WARNING_BG,
                        theme::WARNING,
                        theme::WARNING,
                    )),
            );
        }

        if gw.running {
            let qr_elem: Element<'_, Message> = if let Some(data) = &app.gateway_qr {
                container(qr_code(data).total_size(180).style(theme::qr_code_style))
                    .padding(10)
                    .style(theme::qr_box_style)
                    .into()
            } else {
                text("Pairing QR unavailable").size(12).color(theme::TEXT_MUTED).into()
            };

            gw_col = gw_col.push(
                container(
                    row![
                        qr_elem,
                        column![
                            text("PAIRING DETAILS (V1-7c ANDROID / REMOTE)")
                                .size(11)
                                .color(theme::ACCENT_HOVER),
                            detail_row("Public RPC URL", &gw.listen_url),
                            detail_row(
                                "Bearer Auth",
                                if gw.token_protected {
                                    "Enabled (stored mode 0600)"
                                } else {
                                    "Disabled (open read-only)"
                                }
                            ),
                            detail_row("Token File", &gw.token_file_path),
                            row![
                                button(text("Copy Public URL").size(12))
                                    .padding([7, 14])
                                    .style(theme::secondary_button)
                                    .on_press(Message::CopyToClipboard {
                                        label: "public RPC URL".to_string(),
                                        value: gw.listen_url.clone(),
                                    }),
                                button(text("Copy Pairing Payload").size(12))
                                    .padding([7, 14])
                                    .style(theme::primary_button)
                                    .on_press(Message::CopyToClipboard {
                                        label: "pairing payload".to_string(),
                                        value: gw.pairing_payload.clone(),
                                    }),
                            ]
                            .spacing(8),
                        ]
                        .spacing(8)
                        .width(Length::Fill),
                    ]
                    .spacing(16)
                    .align_y(Alignment::Center),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card_alt_style),
            );
        }
    }

    let gw_card = container(gw_col)
        .padding(20)
        .width(Length::Fill)
        .style(theme::card_style);

    column![status_card, conn_card, gw_card]
        .spacing(16)
        .into()
}
