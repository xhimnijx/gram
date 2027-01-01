//! Crisp, high-contrast dark theme palette and reusable `iced 0.14` styles.
//! Pure-CPU `tiny-skia` friendly: crisp pixel-snapped borders, clean spacing,
//! high legibility, zero GPU shaders.

use iced::widget::{button, container, progress_bar, qr_code, rule, text_input};
use iced::{Background, Border, Color, Shadow, Theme};

// Core surface & ink palette
pub const BG_CANVAS: Color = Color::from_rgb(0.055, 0.067, 0.090); // #0E1117
pub const BG_SIDEBAR: Color = Color::from_rgb(0.075, 0.090, 0.122); // #13171F
pub const BG_CARD: Color = Color::from_rgb(0.098, 0.118, 0.157); // #191E28
pub const BG_CARD_ALT: Color = Color::from_rgb(0.122, 0.145, 0.192); // #1F2531
pub const BG_INPUT: Color = Color::from_rgb(0.067, 0.082, 0.110); // #11151C
pub const BG_OVERLAY: Color = Color::from_rgba(0.02, 0.03, 0.05, 0.80);

pub const BORDER_SUBTLE: Color = Color::from_rgb(0.180, 0.212, 0.275); // #2E3646
pub const BORDER_STRONG: Color = Color::from_rgb(0.260, 0.306, 0.388); // #424E63

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.949, 0.961, 0.980); // #F2F5FA
pub const TEXT_SECONDARY: Color = Color::from_rgb(0.675, 0.722, 0.800); // #ACB8CC
pub const TEXT_MUTED: Color = Color::from_rgb(0.490, 0.541, 0.627); // #7D8AA0

pub const ACCENT: Color = Color::from_rgb(0.125, 0.788, 0.592); // #20C997 (emerald)
pub const ACCENT_HOVER: Color = Color::from_rgb(0.220, 0.851, 0.663); // #38D9A9
pub const ACCENT_DIM: Color = Color::from_rgb(0.075, 0.260, 0.212);
pub const CYAN: Color = Color::from_rgb(0.220, 0.741, 0.973); // #38BDF8
pub const CYAN_BG: Color = Color::from_rgb(0.067, 0.165, 0.227);
pub const GOLD: Color = Color::from_rgb(0.984, 0.749, 0.141); // #FBBF24 (mined coinbase)
pub const GOLD_BG: Color = Color::from_rgb(0.235, 0.173, 0.043);
pub const CORAL: Color = Color::from_rgb(0.980, 0.443, 0.443); // #FA7171 (sent transfer)
pub const WARNING: Color = Color::from_rgb(0.961, 0.620, 0.043); // #F59E0B
pub const WARNING_BG: Color = Color::from_rgb(0.220, 0.157, 0.055);
pub const DANGER: Color = Color::from_rgb(0.937, 0.267, 0.267); // #EF4444
pub const DANGER_BG: Color = Color::from_rgb(0.240, 0.082, 0.094);
pub const SUCCESS_BG: Color = Color::from_rgb(0.071, 0.212, 0.157);

/// Construct the custom Gram high-contrast dark `iced::Theme`.
pub fn gram_theme() -> Theme {
    Theme::custom(
        "Gram Obsidian".to_string(),
        iced::theme::Palette {
            background: BG_CANVAS,
            text: TEXT_PRIMARY,
            primary: ACCENT,
            success: ACCENT,
            warning: WARNING,
            danger: DANGER,
        },
    )
}

pub fn topbar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SIDEBAR)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 0.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn sidebar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SIDEBAR)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 0.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn card_alt_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD_ALT)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn pill_style(bg: Color, border: Color, text: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(text),
        border: Border {
            color: border,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn banner_style(bg: Color, border: Color, text: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(text),
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn modal_backdrop_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_OVERLAY)),
        text_color: Some(TEXT_PRIMARY),
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: ACCENT,
            width: 1.5,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn detail_modal_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SIDEBAR)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_STRONG,
            width: 1.5,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn tx_row_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Active => (BG_CARD_ALT, BORDER_SUBTLE),
        button::Status::Hovered => (Color::from_rgb(0.153, 0.184, 0.243), ACCENT),
        button::Status::Pressed => (BG_CARD, ACCENT_HOVER),
        button::Status::Disabled => (BG_CARD, BORDER_SUBTLE),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn filter_pill_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let (bg, border, text_color) = if active {
            (ACCENT_DIM, ACCENT, ACCENT_HOVER)
        } else {
            match status {
                button::Status::Hovered => (BG_CARD_ALT, BORDER_STRONG, TEXT_PRIMARY),
                button::Status::Pressed => (BG_CARD, ACCENT, TEXT_PRIMARY),
                _ => (BG_INPUT, BORDER_SUBTLE, TEXT_SECONDARY),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color,
            border: Border {
                color: border,
                width: 1.0,
                radius: 999.0.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn progress_warning_style(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: Background::Color(BG_INPUT),
        bar: Background::Color(GOLD),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 6.0.into(),
        },
    }
}

pub fn qr_box_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::WHITE)),
        text_color: Some(Color::BLACK),
        border: Border {
            color: BORDER_STRONG,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn qr_code_style(_theme: &Theme) -> qr_code::Style {
    qr_code::Style {
        cell: Color::BLACK,
        background: Color::WHITE,
    }
}

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Active => ACCENT,
        button::Status::Hovered => ACCENT_HOVER,
        button::Status::Pressed => Color::from_rgb(0.095, 0.650, 0.485),
        button::Status::Disabled => Color::from_rgb(0.18, 0.25, 0.23),
    };
    let text_color = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => Color::from_rgb(0.035, 0.065, 0.055),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn secondary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Active => (BG_CARD_ALT, BORDER_STRONG),
        button::Status::Hovered => (Color::from_rgb(0.165, 0.196, 0.255), ACCENT),
        button::Status::Pressed => (BG_CARD, ACCENT),
        button::Status::Disabled => (BG_CARD, BORDER_SUBTLE),
    };
    let text_color = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => TEXT_PRIMARY,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border,
            width: 1.0,
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn danger_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Active => (DANGER_BG, DANGER),
        button::Status::Hovered => (DANGER, DANGER),
        button::Status::Pressed => (Color::from_rgb(0.75, 0.18, 0.18), DANGER),
        button::Status::Disabled => (BG_CARD, BORDER_SUBTLE),
    };
    let text_color = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => TEXT_PRIMARY,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border,
            width: 1.0,
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn nav_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let (bg, border, text_color) = if active {
            (ACCENT_DIM, ACCENT, ACCENT_HOVER)
        } else {
            match status {
                button::Status::Hovered => (BG_CARD_ALT, BORDER_SUBTLE, TEXT_PRIMARY),
                button::Status::Pressed => (BG_CARD, BORDER_SUBTLE, TEXT_PRIMARY),
                _ => (Color::TRANSPARENT, Color::TRANSPARENT, TEXT_SECONDARY),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color,
            border: Border {
                color: border,
                width: if active { 1.0 } else { 0.0 },
                radius: 7.0.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Active => BORDER_SUBTLE,
        text_input::Status::Hovered => BORDER_STRONG,
        text_input::Status::Focused { .. } => ACCENT,
        text_input::Status::Disabled => BORDER_SUBTLE,
    };
    text_input::Style {
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 7.0.into(),
        },
        icon: TEXT_SECONDARY,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: ACCENT_DIM,
    }
}

pub fn progress_style(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: Background::Color(BG_INPUT),
        bar: Background::Color(ACCENT),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 6.0.into(),
        },
    }
}

pub fn divider_style(_theme: &Theme) -> rule::Style {
    rule::Style {
        color: BORDER_SUBTLE,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}
