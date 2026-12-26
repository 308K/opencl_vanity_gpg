use iced::{
    border, color, font,
    theme::Palette,
    widget::{button, checkbox, overlay::menu, pick_list, text_input},
    Border, Color, Font, Theme,
};

pub const INK: Color = color!(0x161616);
pub const SECONDARY: Color = color!(0x525252);
pub const MUTED: Color = color!(0x6f6f6f);
pub const DIVIDER: Color = color!(0xe0e0e0);
pub const SURFACE: Color = color!(0xf4f4f4);
pub const BLUE: Color = color!(0x0f62fe);
pub const BLUE_DARK: Color = color!(0x0043ce);
pub const BLUE_LIGHT: Color = color!(0xedf5ff);
pub const GREEN: Color = color!(0x198038);
pub const RED: Color = color!(0xda1e28);
pub const BOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..Font::DEFAULT
};
#[cfg(windows)]
pub const NUMBERS: Font = Font::with_name("Consolas");
#[cfg(not(windows))]
pub const NUMBERS: Font = Font::MONOSPACE;

pub fn theme() -> Theme {
    Theme::custom(
        "Carbon Gray 10",
        Palette {
            background: SURFACE,
            text: INK,
            primary: BLUE,
            success: GREEN,
            danger: RED,
            ..Palette::LIGHT
        },
    )
}

pub fn primary(_: &Theme, status: button::Status) -> button::Style {
    use button::Status::*;
    let (background, text_color) = match status {
        Active => (BLUE, Color::WHITE),
        Hovered => (color!(0x0050e6), Color::WHITE),
        Pressed => (color!(0x002d9c), Color::WHITE),
        Disabled => (color!(0xc6c6c6), SECONDARY),
    };
    button::Style {
        text_color,
        ..button::Style::default().with_background(background)
    }
}

pub fn navigation(_: &Theme, status: button::Status) -> button::Style {
    use button::Status::*;
    let background = match status {
        Active | Disabled => INK,
        Hovered => color!(0x353535),
        Pressed => SECONDARY,
    };
    button::Style {
        text_color: if status == Disabled {
            color!(0x8d8d8d)
        } else {
            SURFACE
        },
        ..button::Style::default().with_background(background)
    }
}

pub fn ghost(_: &Theme, status: button::Status) -> button::Style {
    use button::Status::*;
    let background = match status {
        Active | Disabled => Color::TRANSPARENT,
        Hovered => BLUE_LIGHT,
        Pressed => color!(0xd0e2ff),
    };
    button::Style {
        text_color: BLUE_DARK,
        ..button::Style::default().with_background(background)
    }
}

pub fn outline(theme: &Theme, status: button::Status) -> button::Style {
    button::Style {
        border: border::width(1).color(BLUE),
        ..ghost(theme, status)
    }
}

fn focus_border(focused: bool) -> Border {
    if focused {
        border::width(2).color(BLUE)
    } else {
        Border::default()
    }
}

pub fn input(_: &Theme, status: text_input::Status) -> text_input::Style {
    use text_input::Status::*;
    text_input::Style {
        background: if status == Hovered {
            color!(0xe8e8e8)
        } else {
            SURFACE
        }
        .into(),
        border: focus_border(matches!(status, Focused { .. })),
        value: INK,
        icon: SECONDARY,
        placeholder: MUTED,
        selection: color!(0xa6c8ff),
    }
}

pub fn picker(_: &Theme, status: pick_list::Status) -> pick_list::Style {
    use pick_list::Status::*;
    pick_list::Style {
        background: if status == Hovered {
            color!(0xe8e8e8)
        } else {
            SURFACE
        }
        .into(),
        border: focus_border(matches!(status, Opened { .. })),
        text_color: INK,
        handle_color: INK,
        placeholder_color: MUTED,
    }
}

pub fn menu(theme: &Theme) -> menu::Style {
    menu::Style {
        background: SURFACE.into(),
        border: border::width(1).color(DIVIDER),
        text_color: INK,
        selected_background: BLUE.into(),
        selected_text_color: Color::WHITE,
        ..menu::default(theme)
    }
}

pub fn check(_: &Theme, status: checkbox::Status) -> checkbox::Style {
    use checkbox::Status::*;
    let (is_checked, color) = match status {
        Active { is_checked } => (is_checked, INK),
        Hovered { is_checked } => (is_checked, BLUE),
        Disabled { is_checked } => (is_checked, MUTED),
    };
    checkbox::Style {
        background: if is_checked { color } else { Color::WHITE }.into(),
        border: border::rounded(2).width(2).color(color),
        icon_color: Color::WHITE,
        text_color: Some(INK),
    }
}
