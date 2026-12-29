use super::*;
use iced::{mouse, widget::container, Element, Event, Font, Padding, Pixels, Point, Renderer};
use iced_runtime::{core::clipboard, UserInterface};
use std::time::Instant;
use tempfile::tempdir;

#[test]
fn a_slow_window_reads_the_latest_report_only_once() {
    let reports = LatestProgress::default();
    let mut sample = Progress::default();
    for i in 1..=200 {
        sample.batches = i;
        sample.elapsed = Duration::from_millis(i);
        if i == 150 {
            sample.found = 1;
            sample.last_fingerprint = Some("A".repeat(40));
        }
        reports.publish(&sample);
    }
    assert_eq!(reports.take(), Some(sample));
    assert_eq!(reports.take(), None);
}

#[test]
fn cached_icons_follow_shape_and_color_changes() {
    use graphics::Icon;
    use iced_runtime::core::renderer::{Headless, Style};

    let mut renderer = Renderer::new(Font::DEFAULT, Pixels(16.));
    let mut cache = Default::default();
    let theme = style::theme();
    let mut draw = |icon: Icon, color| {
        let mut ui = UserInterface::build(
            icon.view(20, color),
            Size::new(20., 20.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        ui.draw(
            &mut renderer,
            &theme,
            &Style::default(),
            mouse::Cursor::Unavailable,
        );
        cache = ui.into_cache();
        renderer.screenshot(Size::new(20, 20), 1., style::SURFACE)
    };
    let arrow = draw(Icon::Arrow, style::BLUE);
    assert_eq!(arrow, draw(Icon::Arrow, style::BLUE));
    assert_ne!(arrow, draw(Icon::Arrow, style::GREEN));
    let pause = draw(Icon::Pause, style::BLUE);
    assert_ne!(pause, draw(Icon::Arrow, style::BLUE));
}

#[test]
fn animation_stops_requesting_frames_in_the_background() {
    use iced_runtime::{core::window::RedrawRequest, user_interface::State};

    let mut renderer = Renderer::new(Font::DEFAULT, Pixels(16.));
    let mut ui = UserInterface::build(
        graphics::Track::Busy(style::BLUE).view(),
        Size::new(300., 6.),
        Default::default(),
        &mut renderer,
    );
    let mut send = |event| {
        let (State::Updated { redraw_request, .. }, _) = ui.update(
            &[Event::Window(event)],
            mouse::Cursor::Unavailable,
            &mut renderer,
            &mut clipboard::Null,
            &mut Vec::new(),
        ) else {
            panic!("unexpected rebuild")
        };
        redraw_request
    };
    let frame = || window::Event::RedrawRequested(Instant::now());
    assert!(matches!(send(frame()), RedrawRequest::At(_)));
    send(window::Event::Unfocused);
    assert_eq!(send(frame()), RedrawRequest::Wait);
    assert_eq!(send(window::Event::Focused), RedrawRequest::NextFrame);
    assert!(matches!(send(frame()), RedrawRequest::At(_)));
}

#[test]
fn primary_action_remains_visible_with_advanced_fields_and_an_error() {
    let mut app = App::default();
    let _ = app.update(Message::Devices(Ok(vec![Device {
        id: 0,
        backend: "OpenCL",
        name: "Test device".into(),
    }])));
    let _ = app.update(Message::Advanced);
    app.error = Some("请检查输出目录".into());
    let size = Size::new(840., 540.);
    let position = Point::new(size.width - 60., size.height - 40.);
    let messages = click(app.view(), size, &[position]);
    assert!(matches!(messages.as_slice(), [Message::Start]));
}

#[test]
fn last_cipher_is_visible_without_scrolling_in_a_short_window() {
    // Place the field just below the midpoint so the menu opens upwards.
    let size = Size::new(153.0, 540.0);
    let top = 255.0;
    let picker = view::cipher_picker(CipherSuite::Ed25519, size.height);
    let root = container(picker).padding(Padding::ZERO.top(top));
    let messages = click(
        root.into(),
        size,
        &[Point::new(50., top + 15.), Point::new(50., top - 10.)],
    );
    assert!(matches!(
        messages.as_slice(),
        [Message::Cipher(CipherSuite::EcdsaP521)]
    ));
}

fn click(root: Element<'_, Message>, size: Size, positions: &[Point]) -> Vec<Message> {
    let mut renderer = Renderer::new(Font::DEFAULT, Pixels(16.0));
    let mut ui = UserInterface::build(root, size, Default::default(), &mut renderer);
    let mut messages = Vec::new();
    for &position in positions {
        let _ = ui.update(
            &[
                Event::Mouse(mouse::Event::CursorMoved { position }),
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ],
            mouse::Cursor::Available(position),
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
    }
    messages
}

#[test]
fn invalid_input_does_not_create_a_checkpoint() -> Result<()> {
    let dir = tempdir()?;
    let mut form = Form {
        output: dir.path().display().to_string(),
        ..Form::default()
    };
    for (field, value) in [
        (Field::Threads, "0"),
        (Field::Timestamp, "-1"),
        (Field::Iterations, "1.5"),
        (Field::Timeout, "NaN"),
        (Field::Pattern, " "),
    ] {
        let mut invalid = Form {
            output: form.output.clone(),
            ..Form::default()
        };
        invalid.edit(field, value.into());
        assert!(invalid.create().is_err());
    }
    assert_eq!(dir.path().read_dir()?.count(), 0);
    form.timeout = "0.15".into();
    let job = form.create()?;
    let loaded = Job::load(job.path.unwrap())?;
    assert_eq!(loaded.args.timeout, Some(0.15));
    assert!(loaded.args.no_secret_key_logging);
    assert!(loaded.args.oneshot);
    Ok(())
}

#[test]
fn opening_a_file_never_starts_a_worker_or_runs_custom_code() -> Result<()> {
    let dir = tempdir()?;
    let mut app = App::default();
    app.form.output = dir.path().display().to_string();
    let mut job = app.form.create()?;
    let path = job.path.clone().unwrap();
    app.open(path.clone())?;
    assert!(app.worker.is_none());
    assert_eq!(
        app.job.as_ref().unwrap().args.start_timestamp,
        job.args.start_timestamp
    );

    job.args.filter = Some("true".into());
    job.save()?;
    assert!(app.open(path).is_err());
    assert!(app.job.as_ref().unwrap().args.filter.is_none());
    assert!(app.worker.is_none());
    Ok(())
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn pause_reload_and_close_wait_for_a_saved_batch() -> Result<()> {
    let dir = tempdir()?;
    let mut app = App::default();
    app.form.output = dir.path().display().to_string();
    app.form.pattern = "XXXYYYZZZWWW".into();
    app.form.iterations = "2".into();
    app.form.threads = "16".into();
    app.form.oneshot = false;
    app.form.timeout = "15".into();
    app.start()?;
    let path = app.job.as_ref().unwrap().path.clone().unwrap();
    let timestamp = app.job.as_ref().unwrap().args.start_timestamp;
    let mut last = Progress::default();

    for action in [Message::Pause, Message::Close] {
        assert_eq!(app.run_base, Some(last.elapsed));
        let deadline = Instant::now() + Duration::from_secs(30);
        while app.job.as_ref().unwrap().progress.batches == last.batches {
            app.tick()?;
            ensure!(
                app.worker.is_some() && Instant::now() < deadline,
                "no batch reported"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let closing = matches!(action, Message::Close);
        let _ = app.update(action);
        assert_eq!(app.closing, closing);
        while app.worker.is_some() {
            ensure!(Instant::now() < deadline, "worker did not pause");
            app.tick()?;
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(app.stop, Some(Stop::Paused));
        let saved = Job::load(path.clone())?;
        assert_eq!(saved.progress, app.job.as_ref().unwrap().progress);
        assert_eq!(saved.args.start_timestamp, timestamp);
        assert!(saved.progress.elapsed > last.elapsed);
        assert!(saved.progress.batches > last.batches);
        assert_eq!(saved.progress.hashes, saved.progress.batches * 32);
        last = saved.progress;
        if !closing {
            app = App::default();
            app.open(path.clone())?;
            app.start()?;
        }
    }
    Ok(())
}
