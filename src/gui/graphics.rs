use super::{style::DIVIDER, Message};
use iced::{
    mouse,
    time::{Duration, Instant},
    widget::{
        canvas::{self, Action, Frame, Geometry, LineCap, Path, Stroke},
        progress_bar,
    },
    window, Color, Element, Event, Fill, Point, Rectangle, Renderer, Size, Theme, Vector,
};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq)]
pub enum Icon {
    Key,
    Add,
    Folder,
    Settings,
    Activity,
    Save,
    Copy,
    Lock,
    Chevron(bool),
    Arrow,
    Pause,
    Fingerprint,
}

#[derive(Clone, Copy, PartialEq)]
struct Drawing(Icon, Color);

#[derive(Default)]
struct IconCache {
    drawing: Cell<Option<Drawing>>,
    geometry: canvas::Cache,
}

impl Icon {
    pub fn view(self, size: u32, color: Color) -> Element<'static, Message> {
        iced::widget::canvas(Drawing(self, color))
            .width(size)
            .height(size)
            .into()
    }
}

impl canvas::Program<Message> for Drawing {
    type State = IconCache;

    fn draw(
        &self,
        cache: &IconCache,
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry> {
        // iced tracks size changes. The same widget slot can also change icon or color.
        if cache.drawing.replace(Some(*self)) != Some(*self) {
            cache.geometry.clear();
        }
        vec![cache
            .geometry
            .draw(renderer, bounds.size(), |frame| self.paint(frame))]
    }
}

impl Drawing {
    fn paint(&self, frame: &mut Frame) {
        let stroke = Stroke::default()
            .with_color(self.1)
            .with_width(frame.width() * 0.075);
        frame.scale(frame.width() / 20.0);
        let mut line = |points: &[(u8, u8)]| {
            let path = Path::new(|p| {
                p.move_to(Point::new(points[0].0 as f32, points[0].1 as f32));
                for &(x, y) in &points[1..] {
                    p.line_to(Point::new(x as f32, y as f32));
                }
            });
            frame.stroke(&path, stroke);
        };
        match self.0 {
            Icon::Key => {
                line(&[(9, 11), (2, 18)]);
                line(&[(3, 17), (1, 15)]);
                line(&[(5, 15), (3, 13)]);
                frame.stroke(&Path::circle(Point::new(13., 7.), 5.), stroke);
                frame.fill(&Path::circle(Point::new(14., 6.), 1.25), self.1);
            }
            Icon::Add => {
                line(&[(2, 10), (18, 10)]);
                line(&[(10, 2), (10, 18)]);
            }
            Icon::Folder => {
                line(&[(2, 16), (2, 4), (8, 4), (10, 6), (17, 6), (17, 9)]);
                line(&[(2, 16), (5, 9), (19, 9), (16, 16), (2, 16)]);
            }
            Icon::Settings => {
                for (x, y) in [(7, 4), (13, 10), (7, 16)] {
                    line(&[(2, y), (x - 2, y)]);
                    line(&[(x + 2, y), (18, y)]);
                    line(&[
                        (x - 2, y - 2),
                        (x + 2, y - 2),
                        (x + 2, y + 2),
                        (x - 2, y + 2),
                        (x - 2, y - 2),
                    ]);
                }
            }
            Icon::Activity => line(&[(1, 10), (5, 10), (8, 3), (12, 17), (15, 10), (19, 10)]),
            Icon::Save => {
                line(&[(3, 3), (14, 3), (17, 6), (17, 17), (3, 17), (3, 3)]);
                line(&[(6, 3), (6, 8), (13, 8), (13, 3)]);
                line(&[(6, 17), (6, 12), (14, 12), (14, 17)]);
            }
            Icon::Copy => {
                line(&[(6, 6), (17, 6), (17, 17), (6, 17), (6, 6)]);
                line(&[(3, 14), (3, 3), (14, 3)]);
            }
            Icon::Lock => {
                line(&[(4, 9), (16, 9), (16, 18), (4, 18), (4, 9)]);
                line(&[(10, 12), (10, 15)]);
                frame.stroke(
                    &Path::new(|p| {
                        p.move_to(Point::new(6., 9.));
                        p.line_to(Point::new(6., 6.));
                        p.bezier_curve_to(
                            Point::new(6., 1.),
                            Point::new(14., 1.),
                            Point::new(14., 6.),
                        );
                        p.line_to(Point::new(14., 9.));
                    }),
                    stroke,
                );
            }
            Icon::Chevron(true) => line(&[(4, 13), (10, 7), (16, 13)]),
            Icon::Chevron(false) => line(&[(4, 7), (10, 13), (16, 7)]),
            Icon::Arrow => {
                line(&[(2, 10), (18, 10)]);
                line(&[(11, 3), (18, 10), (11, 17)]);
            }
            Icon::Pause => {
                line(&[(7, 3), (7, 17)]);
                line(&[(13, 3), (13, 17)]);
            }
            Icon::Fingerprint => fingerprint(frame, stroke),
        }
    }
}

// A decorative, fixed pictogram. It never represents data from a key.
fn fingerprint(frame: &mut Frame, stroke: Stroke<'_>) {
    frame.translate(Vector::new(10., 10.));
    let corners = Path::new(|path| {
        for x in [-1., 1.] {
            for y in [-1., 1.] {
                path.move_to(Point::new(6. * x, 9. * y));
                path.line_to(Point::new(9. * x, 9. * y));
                path.line_to(Point::new(9. * x, 6. * y));
            }
        }
    });
    let scale = frame.width() / 20.;
    frame.stroke(&corners, stroke.with_width(0.4 * scale));
    frame.rotate(0.22);
    let ridges = Path::new(|path| {
        path.move_to(Point::new(-4.8, -5.35));
        path.quadratic_curve_to(Point::new(0., -9.), Point::new(4.8, -5.35));
        for i in 1..=4 {
            let r = i as f32 * 1.4;
            path.move_to(Point::new(-r - 1.4, 7.2 - r * 0.8));
            path.quadratic_curve_to(Point::new(-r, 2.), Point::new(-r, 0.));
            path.bezier_curve_to(
                Point::new(-r, -r * 1.35),
                Point::new(r, -r * 1.35),
                Point::new(r, 0.),
            );
            if i == 3 {
                path.move_to(Point::new(r + 0.15, 1.4));
            }
            path.quadratic_curve_to(Point::new(r + 0.25, 3.), Point::new(r + 1.5, 7. - r * 0.72));
        }
        path.move_to(Point::ORIGIN);
        path.quadratic_curve_to(Point::new(0., 4.), Point::new(-1.4, 7.));
        path.move_to(Point::new(0.25, 4.7));
        path.line_to(Point::new(1.1, 7.));
    });
    frame.stroke(
        &ridges,
        stroke
            .with_width(0.52 * scale)
            .with_line_cap(LineCap::Round),
    );
}

pub enum Track {
    Fixed(f32, Color),
    Busy(Color),
}

impl Track {
    pub fn view(self) -> Element<'static, Message> {
        match self {
            Self::Fixed(value, color) => progress_bar(0.0..=1.0, value)
                .girth(6)
                .style(move |_| progress_bar::Style {
                    background: DIVIDER.into(),
                    bar: color.into(),
                    border: Default::default(),
                })
                .into(),
            Self::Busy(color) => iced::widget::canvas(BusyBar(color))
                .width(Fill)
                .height(6)
                .into(),
        }
    }
}

struct BusyBar(Color);

#[derive(Default)]
struct Animation {
    start: Option<Instant>,
    unfocused: bool,
}

impl canvas::Program<Message> for BusyBar {
    type State = Animation;

    fn update(
        &self,
        state: &mut Self::State,
        event: &Event,
        _: Rectangle,
        _: mouse::Cursor,
    ) -> Option<Action<Message>> {
        // In the background, rely on the regular progress updates for redraws.
        match event {
            Event::Window(window::Event::Unfocused) => state.unfocused = true,
            Event::Window(window::Event::Focused) => {
                state.unfocused = false;
                return Some(Action::request_redraw());
            }
            Event::Window(window::Event::RedrawRequested(now)) if !state.unfocused => {
                state.start.get_or_insert(*now);
                return Some(Action::request_redraw_at(*now + Duration::from_millis(33)));
            }
            _ => {}
        }
        None
    }

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        frame.fill_rectangle(Point::ORIGIN, bounds.size(), DIVIDER);
        let t = state.start.map_or(0., |s| s.elapsed().as_secs_f32());
        let x = (t / 1.6).fract() * 1.4 - 0.4;
        let (left, right) = (x.max(0.), (x + 0.4).min(1.));
        if right > left {
            frame.fill_rectangle(
                Point::new(left * bounds.width, 0.),
                Size::new((right - left) * bounds.width, bounds.height),
                self.0,
            );
        }
        vec![frame.into_geometry()]
    }
}
