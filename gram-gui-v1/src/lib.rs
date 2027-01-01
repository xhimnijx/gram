#![forbid(unsafe_code)]
//! `gram-gui-v1` — Pure-CPU `iced` desktop wallet, embedded `NodeV1`,
//! V1-7a public wallet RPC gateway, and integrated `gram-miner` CPU miner
//! for Gram `pool_v1`.

pub mod app;
pub mod backend;
pub mod brand;
pub mod config;
pub mod rpc;
pub mod sanitize;
pub mod theme;
pub mod views;
pub mod wallet_ops;

use iced::{window, Size};

use crate::app::{GramApp, LaunchOptions};

/// Launch the desktop GUI window using pure-CPU `tiny-skia` rendering.
pub fn run_gui(options: LaunchOptions) -> iced::Result {
    iced::application(
        move || GramApp::boot(options.clone()),
        GramApp::update,
        GramApp::view,
    )
    .title(GramApp::title)
    .subscription(GramApp::subscription)
    .theme(GramApp::theme)
    .window(window::Settings {
        size: Size::new(1120.0, 760.0),
        position: window::Position::Centered,
        exit_on_close_request: false,
        icon: brand::window_icon(),
        ..Default::default()
    })
    .run()
}
