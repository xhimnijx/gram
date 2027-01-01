//! Advanced Mode — Integrated `gram-miner` solo CPU miner view:
//! - Selectable thread count
//! - Start / Stop solo Argon2d CPU mining directly to the wallet's receive address
//! - Live H/s, total hashes, accepted shares/blocks
//! - Cleanly disabled in Wallet-Only Remote Mode with clear explanation.

use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Element, Length};

use crate::app::{GramApp, Message};
use crate::theme;
use crate::views::{detail_row, truncate_middle};
use crate::wallet_ops::format_u64_commas;

pub fn view(app: &GramApp) -> Element<'_, Message> {
    let m = &app.miner_status;
    let max_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(gram_miner::MAX_THREADS);

    let header_row = row![
        text("Integrated Solo CPU Miner (Argon2d)")
            .size(20)
            .color(theme::TEXT_PRIMARY),
        space().width(Length::Fill),
        container(
            text(if m.running { "MINING" } else { "IDLE" })
                .size(11)
                .color(if m.running {
                    theme::ACCENT_HOVER
                } else {
                    theme::TEXT_MUTED
                })
        )
        .padding([4, 10])
        .style(theme::pill_style(
            if m.running {
                theme::SUCCESS_BG
            } else {
                theme::BG_CARD_ALT
            },
            if m.running {
                theme::ACCENT
            } else {
                theme::BORDER_SUBTLE
            },
            if m.running {
                theme::ACCENT_HOVER
            } else {
                theme::TEXT_MUTED
            },
        )),
    ]
    .align_y(Alignment::Center);

    let mut col = column![
        header_row,
        text("Mines directly to your unlocked wallet's primary receive address using frozen gram-pow Argon2d v1.3 (8 MiB, t=1, p=1) on background worker threads.")
            .size(13)
            .color(theme::TEXT_SECONDARY),
        rule::horizontal(1).style(theme::divider_style),
    ]
    .spacing(14);

    if !m.available_in_mode {
        let mainnet_locked = app.current_network().is_prelaunch_locked();
        let heading = if mainnet_locked {
            "Solo CPU Mining Locked on Mainnet (Pre-Launch)"
        } else {
            "Solo CPU Mining Unavailable in Wallet-Only Remote Mode"
        };
        let reason = m
            .unavailable_reason
            .as_deref()
            .unwrap_or("CPU mining is unavailable in Wallet-Only Remote Mode.");
        let hint = if mainnet_locked {
            "Create or unlock a Testnet or Regtest wallet to test solo CPU mining prior to the v1.0.0 launch."
        } else {
            "To solo mine, switch to Embedded Local Node in the Node & Network tab."
        };
        col = col.push(
            container(
                column![
                    text(heading)
                        .size(15)
                        .color(theme::WARNING),
                    text(reason).size(13).color(theme::TEXT_PRIMARY),
                    text(hint)
                        .size(12)
                        .color(theme::TEXT_SECONDARY),
                ]
                .spacing(6),
            )
            .padding(16)
            .width(Length::Fill)
            .style(theme::banner_style(
                theme::WARNING_BG,
                theme::WARNING,
                theme::TEXT_PRIMARY,
            )),
        );
    } else {
        let dec_threads = app.draft_miner_threads.saturating_sub(1).max(1);
        let inc_threads = (app.draft_miner_threads + 1).min(max_threads);

        let mut start_btn = button(text("Start CPU Mining").size(14))
            .padding([10, 20])
            .style(theme::primary_button);
        let mut stop_btn = button(text("Stop Mining").size(14))
            .padding([10, 20])
            .style(theme::danger_button);
        if m.running {
            stop_btn = stop_btn.on_press(Message::StopMiner);
        } else {
            start_btn = start_btn.on_press(Message::StartMiner);
        }

        let controls = row![
            text("Worker Threads:").size(13).color(theme::TEXT_SECONDARY),
            button(text("-").size(14))
                .padding([6, 12])
                .style(theme::secondary_button)
                .on_press(Message::MinerThreadsChanged(dec_threads)),
            container(
                text(format!("{} / {} CPUs", app.draft_miner_threads, max_threads))
                    .size(13)
                    .color(theme::TEXT_PRIMARY)
            )
            .padding([6, 14])
            .style(theme::card_alt_style),
            button(text("+").size(14))
                .padding([6, 12])
                .style(theme::secondary_button)
                .on_press(Message::MinerThreadsChanged(inc_threads)),
            space().width(Length::Fill),
            start_btn,
            stop_btn,
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let stats_row = row![
            stat_tile(
                "HASHRATE",
                &format!("{:.2} H/s", m.hashrate_hps),
                theme::ACCENT_HOVER
            ),
            stat_tile(
                "ACCEPTED BLOCKS",
                &format_u64_commas(m.shares_accepted),
                theme::CYAN
            ),
            stat_tile(
                "CANDIDATES FOUND",
                &format_u64_commas(m.blocks_found),
                theme::TEXT_PRIMARY
            ),
            stat_tile(
                "TOTAL HASHES",
                &format_u64_commas(m.hashes_total),
                theme::TEXT_SECONDARY
            ),
        ]
        .spacing(12);

        let payout_display = m
            .payout_address
            .as_deref()
            .map(|a| truncate_middle(a, 24, 16))
            .unwrap_or_else(|| "(unlock wallet)".to_string());
        let job_display = m
            .active_job_id
            .as_deref()
            .unwrap_or("(idle)");

        col = col
            .push(controls)
            .push(stats_row)
            .push(
                container(
                    column![
                        detail_row("Payout Address", &payout_display),
                        detail_row("Active Job ID", job_display),
                        detail_row("Rejected Shares", &m.shares_rejected.to_string()),
                    ]
                    .spacing(6),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card_alt_style),
            );

        if let Some(err) = &m.last_error {
            col = col.push(
                container(text(format!("Miner error: {err}")).size(12).color(theme::DANGER))
                    .padding(10)
                    .width(Length::Fill)
                    .style(theme::banner_style(
                        theme::DANGER_BG,
                        theme::DANGER,
                        theme::DANGER,
                    )),
            );
        }
    }

    container(col)
        .padding(22)
        .width(Length::Fill)
        .style(theme::card_style)
        .into()
}

fn stat_tile<'a>(label: &'a str, value: &str, ink: iced::Color) -> Element<'a, Message> {
    container(
        column![
            text(label).size(10).color(theme::TEXT_MUTED),
            text(value.to_string()).size(20).color(ink),
        ]
        .spacing(6),
    )
    .padding(14)
    .width(Length::Fill)
    .style(theme::card_alt_style)
    .into()
}
