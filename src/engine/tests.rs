use super::*;
use crate::utils::Args;
use rand::{rngs::StdRng, SeedableRng};
use std::cell::Cell;

struct DropProbe<'a>(&'a Cell<bool>);

impl Drop for DropProbe<'_> {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

#[test]
fn partial_submission_finishes_before_releasing_host_buffers() {
    let dropped = Cell::new(false);
    let finished = Cell::new(false);
    let submit = || -> ocl::Result<()> {
        let _guard = QueueGuard::new(vec![DropProbe(&dropped)], || {
            assert!(!dropped.get());
            finished.set(true);
            Ok(())
        });
        // Simulate an error after the write was accepted but before a read event exists.
        Err("kernel enqueue failed".into())
    };
    assert!(submit().is_err());
    assert!(finished.get() && dropped.get());
}

#[test]
fn failed_finish_keeps_host_buffers_alive() {
    let dropped = Cell::new(false);
    let guard = QueueGuard::new(vec![DropProbe(&dropped)], || Err("finish failed".into()));
    drop(guard);
    assert!(!dropped.get());
}

#[test]
fn completed_reads_release_buffers_without_finishing_again() {
    let dropped = Cell::new(false);
    let mut guard = QueueGuard::new(vec![DropProbe(&dropped)], || panic!("already drained"));
    guard.all_reads_completed();
    drop(guard);
    assert!(dropped.get());
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn kernel_enqueue_error_drains_the_first_nonblocking_write() -> Result<()> {
    let devices = DeviceList::for_backend(Backend::Opencl)?;
    let device = devices.first().context("no OpenCL device")?;
    let DeviceBackend::OpenCl {
        platform,
        device: ocl_dev,
        ..
    } = device.backend
    else {
        unreachable!();
    };
    let pro_que = ProQue::builder()
        .src(include_str!("../shader.cl"))
        .platform(platform)
        .device(ocl_dev)
        .dims(1)
        .build()?;
    let mut slots = [DeviceSlot::new(&pro_que, 16, 0, 0)?];
    // ocl rejects the dispatch synchronously, after the real write has been queued.
    slots[0]
        .kernel
        .set_default_global_work_size(ocl::SpatialDims::Unspecified);
    let finished = Cell::new(false);
    let expected = vec![0x1234_5678; 16];
    let submission = {
        let mut guard = QueueGuard::new(vec![HostSlot::default()], || {
            pro_que.queue().finish()?;
            finished.set(true);
            Ok(())
        });
        guard.enqueue(&slots, 0, expected.clone())
    };
    assert!(submission.is_err());
    assert!(finished.get());
    let mut actual = vec![0u32; 16];
    slots[0].hashdata.read(&mut actual).enq()?;
    assert_eq!(actual, expected);
    Ok(())
}

fn make_args(
    backend: Backend,
    suite: CipherSuite,
    pattern: Option<&str>,
    filter: Option<&str>,
    future: bool,
    max_time_range: Option<u32>,
) -> Args {
    Args {
        cipher_suite: suite,
        user_id: "Test <test@example.com>".into(),
        pattern: pattern.map(str::to_string),
        filter: filter.map(str::to_string),
        output: None,
        backend,
        device: Some(0),
        thread: Some(65536),
        iteration: 64,
        timeout: Some(15.0),
        oneshot: true,
        no_progress: true,
        no_secret_key_logging: true,
        future_timestamp: future,
        start_timestamp: Some(1_790_000_003), // intentionally non-4-aligned
        max_time_range,
    }
}

fn verify_kernel_finds_valid_keys(backend: Backend) {
    let cases = [
        // CHUNK=1 partial_h4 / min_word=0,1,2,3,4 / wildcard / custom filter / future
        (CipherSuite::Ed25519, Some("DEAD"), None, false, None),
        (
            CipherSuite::Ed25519,
            Some("BEEF"),
            None,
            true,
            Some(500_000),
        ),
        (CipherSuite::Ed25519, Some("AB****CD"), None, false, None),
        (CipherSuite::Ed25519, Some("AB********"), None, false, None), // MIN_WORD=3, HAS_STAGE_4=0
        (
            CipherSuite::Ed25519,
            Some("AB****************"),
            None,
            false,
            None,
        ), // MIN_WORD=2, HAS_STAGE_4=0
        (
            CipherSuite::Ed25519,
            Some("AB************************"),
            None,
            false,
            None,
        ), // MIN_WORD=1, HAS_STAGE_4=0
        (
            CipherSuite::Ed25519,
            Some("AB********************************"),
            None,
            false,
            None,
        ), // MIN_WORD=0, HAS_STAGE_4=0
        (
            CipherSuite::Ed25519,
            Some("A0***********************************F"),
            None,
            false,
            None,
        ), // deferred stage 4 -> stage 0
        (CipherSuite::Ed25519, Some("11XXYY"), None, false, None),     // wildcard
        (
            CipherSuite::Ed25519,
            None,
            Some("(h[0] & 0xFFFFu) == 0x1234u"),
            false,
            None,
        ), // custom filter
        // CHUNK=2 (subkey & primary)
        (CipherSuite::Cv25519, Some("CAFE"), None, false, None),
        (
            CipherSuite::EcdsaP256,
            Some("1234"),
            None,
            true,
            Some(500_000),
        ),
        (
            CipherSuite::EcdsaP256,
            Some("AB************************"),
            None,
            false,
            None,
        ), // MIN_WORD=1 on CHUNK=2
        (CipherSuite::EcdhP256, Some("5678"), None, false, None),
        // CHUNK=3 (primary & subkey)
        (CipherSuite::EcdsaP521, Some("9ABC"), None, false, None),
        (CipherSuite::EcdhP521, Some("DEF0"), None, false, None),
    ];

    let pause = AtomicBool::new(false);
    for (suite, pat, filt, future, range) in cases {
        let mut job = Job::new(make_args(backend, suite, pat, filt, future, range)).unwrap();
        let stop = run(&mut job, &pause, |_| {}).unwrap();
        assert_eq!(
            stop,
            Stop::Completed,
            "backend={backend}: failed to find match for suite={suite}, pat={pat:?}, filt={filt:?}, future={future}"
        );
        assert_eq!(job.progress.found, 1);
        let fingerprint = job.progress.last_fingerprint.unwrap();
        if filt.is_some() {
            assert_eq!(&fingerprint[4..8], "1234");
        }
    }
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn kernel_finds_valid_keys_across_modes_and_ciphers() {
    verify_kernel_finds_valid_keys(Backend::Opencl);
}

fn cuda_available() -> bool {
    match crate::cuda::list_devices() {
        Ok(devs) if !devs.is_empty() => true,
        other => {
            assert!(
                std::env::var_os("REQUIRE_CUDA_TESTS").is_none(),
                "REQUIRE_CUDA_TESTS is set, but CUDA is unavailable: {other:?}"
            );
            false
        }
    }
}

#[test]
#[ignore = "requires a working CUDA device and NVRTC"]
fn cuda_kernel_finds_valid_keys_across_modes_and_ciphers() {
    if !cuda_available() {
        return;
    }
    verify_kernel_finds_valid_keys(Backend::Cuda);
}

// Use the same first candidate in the OpenPGP reference calculation and the engine.
// Keep test keys ephemeral. A miss requests a pause so regressions cannot spin forever.
fn first_batch(args: Args) -> Result<(Stop, Progress)> {
    let mut job = Job::new(args)?;
    let pause = AtomicBool::new(false);
    let stop = run_with(
        &mut job,
        &pause,
        |_| pause.store(true, Ordering::Relaxed),
        StdRng::seed_from_u64(42),
        Instant::now,
    )?;
    Ok((stop, job.progress))
}

fn verify_exact_suffix_at_limits(backend: Backend) -> Result<()> {
    for (timestamp, future) in [(0, false), (u32::MAX, true)] {
        let mut args = make_args(backend, CipherSuite::Ed25519, None, None, future, None);
        args.start_timestamp = Some(timestamp.into());
        args.thread = Some(4);
        let mut rng = StdRng::seed_from_u64(42);
        let candidate =
            VanityCandidate::new(args.cipher_suite, args.user_id.clone(), timestamp, &mut rng);
        assert_eq!(manually_prepare_sha1(candidate.hashdata()).len(), 16);
        let key = candidate.finalize(timestamp, &mut rng);
        let expected = hex::encode_upper(key.secret_key.fingerprint().as_bytes());
        let suffix = &expected[32..];
        let pattern = suffix.parse::<HashPattern>()?;
        let defs = build_kernel_defines(&pattern.filter, Some(&pattern), true, 1, future);
        assert!(defs.contains("#define USE_EXACT_H4_FAST (1)"));
        args.pattern = Some(suffix.into());

        let (stop, progress) = first_batch(args)?;
        assert_eq!(stop, Stop::Completed, "backend={backend} timestamp {timestamp}");
        assert_eq!(progress.hashes, 1);
        assert_eq!(
            progress.last_fingerprint.as_deref(),
            Some(expected.as_str())
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn exact_suffix_at_both_timestamp_limits_matches_openpgp() -> Result<()> {
    verify_exact_suffix_at_limits(Backend::Opencl)
}

#[test]
#[ignore = "requires a working CUDA device and NVRTC"]
fn cuda_exact_suffix_at_both_timestamp_limits_matches_openpgp() -> Result<()> {
    if !cuda_available() {
        return Ok(());
    }
    verify_exact_suffix_at_limits(Backend::Cuda)
}

fn verify_custom_filter_timestamp(backend: Backend) -> Result<()> {
    for suite in [CipherSuite::Ed25519, CipherSuite::EcdsaP256] {
        for (filter, expected) in [
            ("ts == 100u", Stop::Paused),
            ("ts == 101u", Stop::Completed),
        ] {
            let mut args = make_args(backend, suite, None, Some(filter), false, None);
            args.start_timestamp = Some(101);
            args.thread = Some(1);
            args.iteration = 1;
            let (stop, progress) = first_batch(args)?;
            assert_eq!(stop, expected, "{backend}/{suite}: {filter}");
            assert_eq!(progress.found, u64::from(expected == Stop::Completed));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn custom_filter_uses_candidate_timestamp_in_single_and_multi_chunk_keys() -> Result<()> {
    verify_custom_filter_timestamp(Backend::Opencl)
}

#[test]
#[ignore = "requires a working CUDA device and NVRTC"]
fn cuda_custom_filter_uses_candidate_timestamp_in_single_and_multi_chunk_keys() -> Result<()> {
    if !cuda_available() {
        return Ok(());
    }
    verify_custom_filter_timestamp(Backend::Cuda)
}

fn verify_stop_drains(backend: Backend) -> Result<()> {
    for reason in [Stop::Paused, Stop::Timeout, Stop::Completed] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("checkpoint.json");
        let mut args = make_args(backend, CipherSuite::Ed25519, Some("*"), None, false, None);
        args.output = Some(dir.path().to_owned());
        args.thread = Some(1);
        args.iteration = 1;
        args.oneshot = reason == Stop::Completed;
        args.timeout = Some(1.0);
        let mut job = Job::new(args)?.save_as(path.clone())?;
        let pause = AtomicBool::new(false);
        let start = Instant::now();
        let clock = Cell::new(start);
        let mut reports = Vec::new();
        let stop = run_with(
            &mut job,
            &pause,
            |progress| {
                reports.push(progress.clone());
                // The second batch is already enqueued when the first report arrives.
                if progress.batches == 1 {
                    if reason == Stop::Paused {
                        pause.store(true, Ordering::Relaxed);
                    } else {
                        clock.set(start + Duration::from_secs(2));
                    }
                }
            },
            rand::thread_rng(),
            || clock.get(),
        )?;
        let expected = if reason == Stop::Completed { 1 } else { 2 };
        assert_eq!(stop, reason);
        assert_eq!(job.progress.batches, expected);
        assert_eq!(job.progress.hashes, expected);
        assert_eq!(job.progress.found, expected);
        if reason == Stop::Timeout {
            assert_eq!(job.progress.elapsed, Duration::from_secs(2));
        }
        assert_eq!(reports.len() as u64, expected);
        assert_eq!(reports.last(), Some(&job.progress));
        assert_eq!(Job::load(path)?.progress, job.progress);
        assert_eq!(fs::read_dir(dir.path())?.count() as u64, expected + 1);
        for report in reports {
            let fingerprint = report.last_fingerprint.unwrap();
            assert!(dir.path().join(format!("{fingerprint}-sec.asc")).is_file());
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires a working OpenCL device"]
fn stop_drains_queued_hits_and_saves_progress_without_duplicating_oneshot() -> Result<()> {
    verify_stop_drains(Backend::Opencl)
}

#[test]
#[ignore = "requires a working CUDA device and NVRTC"]
fn cuda_stop_drains_queued_hits_and_saves_progress_without_duplicating_oneshot() -> Result<()> {
    if !cuda_available() {
        return Ok(());
    }
    verify_stop_drains(Backend::Cuda)
}

#[test]
#[ignore = "requires a working CUDA device and NVRTC"]
fn cuda_and_opencl_find_identical_key_for_same_seed_and_opencl_filter_helpers() -> Result<()> {
    if !cuda_available() {
        return Ok(());
    }
    let start_ts = 1_790_000_003u32;
    let target_ts = start_ts - 12_345;
    for suite in [
        CipherSuite::Ed25519,
        CipherSuite::Cv25519,
        CipherSuite::EcdsaP521,
    ] {
        let mut rng = StdRng::seed_from_u64(42);
        let candidate = VanityCandidate::new(
            suite,
            "Test <test@example.com>".into(),
            start_ts,
            &mut rng,
        );
        let key = candidate.finalize(target_ts, &mut rng);
        let target_fp = if suite == CipherSuite::Cv25519 {
            hex::encode_upper(key.secret_key.secret_subkeys[0].fingerprint().as_bytes())
        } else {
            hex::encode_upper(key.secret_key.fingerprint().as_bytes())
        };
        let suffix = &target_fp[24..]; // 16 hex chars -> unique within batch

        let mut ocl_args = make_args(Backend::Opencl, suite, Some(suffix), None, false, None);
        ocl_args.start_timestamp = Some(start_ts.into());
        ocl_args.thread = Some(1024);
        ocl_args.iteration = 64;
        let mut cuda_args = ocl_args.clone();
        cuda_args.backend = Backend::Cuda;
        let (ocl_stop, ocl_prog) = first_batch(ocl_args)?;
        let (cuda_stop, cuda_prog) = first_batch(cuda_args)?;
        assert_eq!(ocl_stop, Stop::Completed, "OpenCL missed target on {suite}");
        assert_eq!(cuda_stop, Stop::Completed, "CUDA missed target on {suite}");
        // Subkey suites (e.g. Cv25519) generate a fresh primary key on finalize via thread_rng(),
        // so `last_fingerprint` (primary key) differs while both matched the unique 16-hex subkey suffix.
        if suite != CipherSuite::Cv25519 {
            assert_eq!(
                cuda_prog.last_fingerprint.as_deref(),
                Some(target_fp.as_str()),
                "CUDA fingerprint mismatch on {suite}"
            );
            assert_eq!(
                cuda_prog.last_fingerprint, ocl_prog.last_fingerprint,
                "fingerprint mismatch between CUDA and OpenCL on {suite}"
            );
        }
    }
    // Verify OpenCL helper functions (`rotate`, `bitselect`) work in CUDA custom --filter.
    let mut args = make_args(
        Backend::Cuda,
        CipherSuite::Ed25519,
        None,
        Some("(rotate(h[4], 8u) & 0xFFu) == bitselect(0xAAu, 0x55u, 0x0Fu)"),
        false,
        None,
    );
    args.thread = Some(4096);
    args.iteration = 64;
    let mut job = Job::new(args)?;
    let pause = AtomicBool::new(false);
    let stop = run(&mut job, &pause, |_| {})?;
    assert_eq!(stop, Stop::Completed);
    assert_eq!(job.progress.found, 1);
    Ok(())
}
