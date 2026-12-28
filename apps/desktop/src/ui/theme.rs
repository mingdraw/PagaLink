//! Tech-dashboard design tokens shared by the main window and the tray popover.
use gpui_kit::*;
use pagalink_contracts::Phase;

pub(crate) const BLUE: u32 = 0x3b82f6;
pub(crate) const BLUE_HOVER: u32 = 0x2563eb;
pub(crate) const WHITE: u32 = 0xffffff;

#[derive(Clone, Copy)]
pub(crate) struct Colors {
    pub(crate) dark: bool,
    pub(crate) rail: u32,
    pub(crate) base: u32,
    pub(crate) card: u32,
    pub(crate) surface_alt: u32,
    pub(crate) elevated: u32,
    pub(crate) ink: u32,
    pub(crate) sub: u32,
    pub(crate) muted: u32,
    pub(crate) line: u32,
    pub(crate) border_glow: u32,
    pub(crate) blue: u32,
    pub(crate) tint: u32,
    pub(crate) cyan: u32,
    pub(crate) violet: u32,
    pub(crate) good: u32,
    pub(crate) warn: u32,
    pub(crate) bad: u32,
}

impl Colors {
    pub(crate) fn new(dark: bool) -> Self {
        let color = |light, night| if dark { night } else { light };
        Self {
            dark,
            rail: color(0xe8eef8, 0x0c1220),
            base: color(0xf0f4fa, 0x090d16),
            card: color(0xffffff, 0x111827),
            surface_alt: color(0xf4f7fc, 0x151e30),
            elevated: color(0xffffff, 0x1b263d),
            ink: color(0x0f172a, 0xf1f5fb),
            sub: color(0x52637d, 0x8c9cb8),
            muted: color(0x8494ad, 0x5a6b87),
            line: color(0xd8e2f0, 0x1f2d45),
            border_glow: color(0xc5d5eb, 0x2b3e60),
            blue: color(0x2563eb, 0x3b82f6),
            tint: color(0xe8f0ff, 0x162646),
            cyan: color(0x0891b2, 0x22d3ee),
            violet: color(0x7c3aed, 0xa78bfa),
            good: color(0x059669, 0x34d399),
            warn: color(0xd97706, 0xfbbf24),
            bad: color(0xe11d48, 0xfb7185),
        }
    }

    /// Blend an accent over the card surface for crisp status wells.
    pub(crate) fn soft(self, color: u32) -> u32 {
        let mix = |shift: u32| {
            let a = (self.card >> shift) & 255;
            let b = (color >> shift) & 255;
            let opacity = if self.dark { 17 } else { 10 };
            (a * (100 - opacity) + b * opacity) / 100
        };
        mix(16) << 16 | mix(8) << 8 | mix(0)
    }

    /// Blend an accent over the card surface for subtle highlighted borders.
    pub(crate) fn edge(self, color: u32) -> u32 {
        let mix = |shift: u32| {
            let a = (self.card >> shift) & 255;
            let b = (color >> shift) & 255;
            let opacity = if self.dark { 42 } else { 28 };
            (a * (100 - opacity) + b * opacity) / 100
        };
        mix(16) << 16 | mix(8) << 8 | mix(0)
    }

    pub(crate) fn state(self, phase: Phase) -> u32 {
        match phase {
            Phase::Ready => self.good,
            Phase::Offline => self.muted,
            Phase::Unsupported | Phase::Failed | Phase::ForcedOffline => self.bad,
            Phase::Waiting
            | Phase::Reauthenticate
            | Phase::Degraded
            | Phase::SessionTimedOut
            | Phase::SessionEnded => self.warn,
            _ => self.cyan,
        }
    }

    pub(crate) fn rail_bg(self) -> Rgba {
        if cfg!(target_os = "macos") {
            rgba_hex(self.rail, if self.dark { 0xdc } else { 0xde })
        } else {
            rgb(self.rail)
        }
    }

    #[cfg(any(
        not(target_os = "linux"),
        test,
        all(feature = "visual-check", debug_assertions)
    ))]
    pub(crate) fn popover_bg(self) -> Rgba {
        if cfg!(target_os = "macos") {
            rgba_hex(self.card, if self.dark { 0xe8 } else { 0xec })
        } else {
            rgb(self.card)
        }
    }

    pub(crate) fn card_shadow(self) -> Vec<BoxShadow> {
        vec![
            BoxShadow {
                inset: false,
                color: rgba(if self.dark { 0x02061266 } else { 0x0f172a0f }).into(),
                offset: point(px(0.), px(4.)),
                blur_radius: px(14.),
                spread_radius: px(-2.),
            },
            BoxShadow {
                inset: true,
                color: rgba(if self.dark { 0xffffff0d } else { 0xffffff80 }).into(),
                offset: point(px(0.), px(1.)),
                blur_radius: px(0.),
                spread_radius: px(0.),
            },
        ]
    }

    pub(crate) fn glow_shadow(self, color: u32) -> Vec<BoxShadow> {
        vec![BoxShadow {
            inset: false,
            color: rgba_hex(color, if self.dark { 0x38 } else { 0x24 }).into(),
            offset: point(px(0.), px(0.)),
            blur_radius: px(10.),
            spread_radius: px(0.),
        }]
    }
}

pub(crate) fn rgba_hex(color: u32, alpha: u8) -> Rgba {
    rgba((color << 8) | u32::from(alpha))
}

pub(crate) fn mono_font() -> &'static str {
    match std::env::consts::OS {
        "windows" => "Consolas",
        "macos" => "Menlo",
        _ => "monospace",
    }
}

pub(crate) fn style_controls(dark: bool, cx: &mut App) {
    let c = Colors::new(dark);
    gpui_kit::component::Theme::update(cx, |theme| {
        theme.colors.ring = rgb(c.cyan).into();
        theme.colors.input = rgb(if dark { 0x2b3e60 } else { 0xc5d5eb }).into();
        theme.colors.foreground = rgb(c.ink).into();
        theme.colors.background = rgb(c.surface_alt).into();
        theme.colors.muted_foreground = rgb(c.sub).into();
        theme.radius = px(8.);
    });
}
