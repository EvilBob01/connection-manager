//! The look of the app: egui's light and dark themes with rounder, raised
//! buttons, an accent colour on hover and selection, and more room inside
//! widgets.

use eframe::egui::{self, Color32, CornerRadius, Shadow, Stroke, Visuals};

const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);

/// Install the theme (and the SVG loader the icons need) on `ctx`.
pub fn apply(ctx: &egui::Context, dark: bool) {
    egui_extras::install_image_loaders(ctx);
    // Style both themes and pick one: otherwise egui (in the browser, where
    // it follows the system theme) can show the one that was not styled.
    ctx.set_visuals_of(egui::Theme::Dark, visuals(true));
    ctx.set_visuals_of(egui::Theme::Light, visuals(false));
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    if super::MOBILE {
        // Fingers are less steady than a mouse.
        ctx.options_mut(|o| {
            o.input_options.max_click_dist = 12.0;
            o.input_options.max_double_click_delay = 0.4;
        });
    }
    ctx.all_styles_mut(|s| {
        s.spacing.button_padding = egui::vec2(8.0, 4.0);
        s.spacing.item_spacing = egui::vec2(6.0, 5.0);
        s.spacing.menu_margin = egui::Margin::same(8);
        s.spacing.interact_size.y = 22.0;
        if super::MOBILE {
            // Sized for fingers and a narrow screen.
            s.spacing.button_padding = egui::vec2(10.0, 8.0);
            s.spacing.item_spacing = egui::vec2(8.0, 8.0);
            s.spacing.interact_size.y = 36.0;
            s.spacing.icon_width = 20.0;
            s.interaction.interact_radius = 12.0;
            for (style, size) in [
                (egui::TextStyle::Body, 14.0),
                (egui::TextStyle::Button, 14.0),
                (egui::TextStyle::Small, 12.0),
            ] {
                if let Some(f) = s.text_styles.get_mut(&style) {
                    f.size = size;
                }
            }
        }
    });
}

fn visuals(dark: bool) -> Visuals {
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    let r = CornerRadius::same(6);
    // Buttons sit slightly above the panel, with a hairline border, so they
    // read as buttons rather than as text.
    let (rest, rest_border, hover) = if dark {
        (
            Color32::from_rgb(52, 55, 62),
            Color32::from_rgb(72, 76, 86),
            Color32::from_rgb(45, 62, 92),
        )
    } else {
        (
            Color32::from_rgb(250, 251, 253),
            Color32::from_rgb(203, 208, 217),
            Color32::from_rgb(225, 236, 254),
        )
    };
    let w = &mut v.widgets;
    for wv in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        wv.corner_radius = r;
    }
    w.inactive.weak_bg_fill = rest;
    w.inactive.bg_stroke = Stroke::new(1.0, rest_border);
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.0, ACCENT.gamma_multiply(0.8));
    w.hovered.expansion = 0.0;
    w.active.weak_bg_fill = ACCENT.gamma_multiply(if dark { 0.45 } else { 0.25 });
    w.active.bg_stroke = Stroke::new(1.0, ACCENT);
    w.active.expansion = 0.0;
    w.open.weak_bg_fill = hover;

    v.selection.bg_fill = ACCENT.gamma_multiply(if dark { 0.55 } else { 0.3 });
    v.selection.stroke = Stroke::new(
        1.0,
        if dark {
            Color32::WHITE
        } else {
            Color32::from_rgb(20, 40, 90)
        },
    );
    v.hyperlink_color = ACCENT;

    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.window_shadow = Shadow {
        offset: [0, 6],
        blur: 22,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 110 } else { 45 }),
    };
    v.popup_shadow = Shadow {
        offset: [0, 3],
        blur: 12,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 90 } else { 35 }),
    };
    if !dark {
        v.panel_fill = Color32::from_rgb(243, 245, 248);
        v.window_fill = Color32::from_rgb(252, 252, 253);
    }
    v
}
