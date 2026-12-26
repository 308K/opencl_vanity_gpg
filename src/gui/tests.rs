use super::*;
use std::time::Instant;
use tempfile::tempdir;

#[test]
fn last_cipher_is_visible_without_scrolling_in_a_short_window() {
    use iced::{mouse, widget::container, Event, Font, Padding, Pixels, Point, Renderer};
    use iced_runtime::{core::clipboard, UserInterface};

    // Place the field just below the midpoint so the menu opens upwards.
    let size = Size::new(153.0, 540.0);
    let top = 255.0;
    let picker = view::cipher_picker(CipherSuite::Ed25519, size.height);
    let root = container(picker).padding(Padding::ZERO.top(top));
    let mut renderer = Renderer::new(Font::DEFAULT, Pixels(16.0));
    let mut ui = UserInterface::build(root, size, Default::default(), &mut renderer);
    let mut messages = Vec::new();
    for y in [top + 15.0, top - 10.0] {
        let position = Point::new(50.0, y);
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
    assert!(matches!(
        messages.as_slice(),
        [Message::Cipher(CipherSuite::EcdsaP521)]
    ));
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
