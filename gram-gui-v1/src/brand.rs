//! Official Gram bell-jar brand mark and window icon (pure-CPU `tiny-skia`,
//! zero GPU crates, zero external image decoders).
//!
//! - Window icon: 32x32 raw RGBA pixels rasterized from `website/assets/gram-logo.png`
//!   and passed directly to `iced::window::icon::from_rgba`.
//! - UI mark: vector `iced::widget::canvas` rendering matching the exact 1000x1000
//!   geometry of `website/assets/gram-mark.svg` in `#23C982` emerald.

use std::f32::consts::PI;

use iced::widget::canvas::{self, Canvas, Geometry, Path, Stroke};
use iced::{mouse, Color, Element, Length, Point, Radians, Rectangle, Renderer, Size, Theme};

/// Official Gram emerald accent (`#23C982`) matching `website/assets/gram-mark.svg`.
pub const BRAND_EMERALD: Color = Color::from_rgb(0.137, 0.788, 0.510);

/// Pixel dimensions of the embedded raw RGBA window icon.
pub const WINDOW_ICON_SIZE: u32 = 32;

/// Raw 32x32 RGBA window icon pixels generated from `website/assets/gram-logo.png`.
pub const WINDOW_ICON_RGBA: &[u8] = include_bytes!("../assets/gram-icon-32x32.rgba");

/// Build the native desktop window/taskbar icon from the embedded 32x32 RGBA buffer.
pub fn window_icon() -> Option<iced::window::Icon> {
    iced::window::icon::from_rgba(
        WINDOW_ICON_RGBA.to_vec(),
        WINDOW_ICON_SIZE,
        WINDOW_ICON_SIZE,
    )
    .ok()
}

/// Render the official Gram bell-jar mark as a pure-CPU crisp vector widget at `size` px.
pub fn bell_jar_mark<'a, Message: 'a>(size: f32) -> Element<'a, Message> {
    Canvas::new(BellJarProgram)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .into()
}

#[derive(Debug, Default)]
struct BellJarProgram;

impl<Message> canvas::Program<Message> for BellJarProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let side = bounds.width.min(bounds.height);
        if side <= 0.0 {
            return vec![frame.into_geometry()];
        }
        let s = side / 1000.0;
        let ox = (bounds.width - side) * 0.5;
        let oy = (bounds.height - side) * 0.5;
        let pt = |x: f32, y: f32| Point::new(ox + x * s, oy + y * s);

        // 1. Bell-jar dome finial knob: cx=500, cy=217, r=42.5
        let knob = Path::circle(pt(500.0, 217.0), 42.5 * s);
        frame.fill(&knob, BRAND_EMERALD);

        // 2. Bell-jar dome arch & walls: centerline radius 250.5, width 37.0
        //    (outer r=269, inner r=232, walls at x=231..268 and x=732..769 down to y=775).
        let dome = Path::new(|b| {
            b.move_to(pt(249.5, 775.0));
            b.line_to(pt(249.5, 519.0));
            b.arc(canvas::path::Arc {
                center: pt(500.0, 519.0),
                radius: 250.5 * s,
                start_angle: Radians(PI),
                end_angle: Radians(2.0 * PI),
            });
            b.line_to(pt(750.5, 775.0));
        });
        frame.stroke(
            &dome,
            Stroke::default()
                .with_color(BRAND_EMERALD)
                .with_width(37.0 * s),
        );

        // 3. Calibration plinth base bar: x=200, y=775, w=600, h=50
        frame.fill_rectangle(pt(200.0, 775.0), Size::new(600.0 * s, 50.0 * s), BRAND_EMERALD);

        // 4. Calibration weight body: x=398, y=531, w=204, h=244, rx=16
        let body = Path::new(|b| {
            b.rounded_rectangle(
                pt(398.0, 531.0),
                Size::new(204.0 * s, 244.0 * s),
                (16.0 * s).into(),
            );
        });
        frame.fill(&body, BRAND_EMERALD);

        // 5. Calibration weight collar & handle:
        //    - Collar flange: x=430.5..569.5, y=510..533, r=8
        //    - Neck: x=465..535, y=466.5..512 (flaring smoothly into collar)
        //    - Top pill grip: x=443..557, y=424.5..466.5, r=21
        let collar = Path::new(|b| {
            b.rounded_rectangle(
                pt(430.5, 510.0),
                Size::new(139.0 * s, 23.0 * s),
                (8.0 * s).into(),
            );
        });
        frame.fill(&collar, BRAND_EMERALD);

        let neck = Path::new(|b| {
            b.move_to(pt(468.0, 466.5));
            b.line_to(pt(532.0, 466.5));
            b.quadratic_curve_to(pt(530.0, 504.0), pt(554.0, 512.0));
            b.line_to(pt(446.0, 512.0));
            b.quadratic_curve_to(pt(470.0, 504.0), pt(468.0, 466.5));
            b.close();
        });
        frame.fill(&neck, BRAND_EMERALD);

        let grip = Path::new(|b| {
            b.rounded_rectangle(
                pt(443.0, 424.5),
                Size::new(114.0 * s, 42.0 * s),
                (21.0 * s).into(),
            );
        });
        frame.fill(&grip, BRAND_EMERALD);

        vec![frame.into_geometry()]
    }
}
