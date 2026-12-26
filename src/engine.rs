use crate::{
    job::{Job, Progress},
    utils::{
        format_number, manually_prepare_sha1, CipherSuite, DeviceList, HashPattern, VanityCandidate,
    },
};
use anyhow::{ensure, Context, Result};
use log::{info, warn};
use ocl::{Buffer, Event, ProQue, Queue};
use pgp::types::PublicKeyTrait;
use std::{
    fs,
    io::Write,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const SAVE_INTERVAL: Duration = Duration::from_secs(10);
const SLOTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Completed,
    Paused,
    Timeout,
}

/// Ensures any in-flight async OpenCL reads/writes complete before host buffers are dropped.
struct QueueGuard {
    queue: Queue,
    active: bool,
}

impl Drop for QueueGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.queue.finish();
        }
    }
}

fn build_kernel_defines(
    filter: &str,
    pattern: Option<&HashPattern>,
    use_pattern: bool,
    chunks: usize,
    future_mode: bool,
) -> String {
    let mut defs = vec![
        format!("#define FILTER(h) ({filter})"),
        format!("#define CHUNK ({chunks})"),
        format!("#define FUTURE_MODE ({})", u8::from(future_mode)),
    ];

    if use_pattern {
        if let Some(pat) = pattern {
            let s = &pat.staged;
            defs.push("#define USE_STAGED_FILTER (1)".into());
            defs.push(format!("#define MIN_WORD ({})", s.min_word));
            if chunks == 1 {
                if let Some(val) = s.exact_h4 {
                    let target_e = val.wrapping_sub(0xC3D2E1F0u32).rotate_left(2);
                    defs.push("#define USE_EXACT_H4_FAST (1)".into());
                    defs.push(format!("#define EXACT_H4_TARGET (0x{target_e:08X}u)"));
                } else {
                    defs.push("#define USE_EXACT_H4_FAST (0)".into());
                    defs.push("#define EXACT_H4_TARGET (0u)".into());
                }
            } else {
                defs.push("#define USE_EXACT_H4_FAST (0)".into());
                defs.push("#define EXACT_H4_TARGET (0u)".into());
            }
            for w in 0..=4 {
                match &s.stage_expr[w] {
                    Some(expr) => {
                        defs.push(format!("#define HAS_STAGE_{w} (1)"));
                        defs.push(format!("#define STAGE_{w}(h) ({expr})"));
                    }
                    None => {
                        defs.push(format!("#define HAS_STAGE_{w} (0)"));
                        defs.push(format!("#define STAGE_{w}(h) (true)"));
                    }
                }
            }
            return defs.join("\n");
        }
    }

    defs.push("#define USE_STAGED_FILTER (0)".into());
    defs.push("#define MIN_WORD (0)".into());
    defs.push("#define USE_EXACT_H4_FAST (0)".into());
    defs.push("#define EXACT_H4_TARGET (0u)".into());
    for w in 0..=4 {
        defs.push(format!("#define HAS_STAGE_{w} (0)"));
        defs.push(format!("#define STAGE_{w}(h) (true)"));
    }
    defs.join("\n")
}

pub fn run(job: &mut Job, pause: &AtomicBool, mut report: impl FnMut(&Progress)) -> Result<Stop> {
    ensure!(!job.completed(), "该任务已完成");
    let args = &job.args;
    let devices = DeviceList::new()?;
    let device = match args.device {
        Some(i) => devices
            .get(i)
            .with_context(|| format!("找不到 OpenCL 设备 #{i}"))?,
        None => {
            let platform = ocl::core::default_platform()?;
            devices
                .iter()
                .find(|d| *d.platform.as_core() == platform)
                .context("找不到可用的 OpenCL 设备")?
        }
    };
    info!("Using device: {}", device.name);
    let dimension = args.thread.unwrap_or_else(|| {
        let size = device
            .max_work_item_sizes
            .iter()
            .take(2)
            .product::<usize>()
            .max(1048576);
        info!("Auto set thread: {size}");
        size
    });
    let timestamp = args.start_timestamp.context("缺少起始时间")? as u32;
    info!(
        "Using base timestamp: {timestamp}, future: {}, max range: {:?}",
        args.future_timestamp, args.max_time_range
    );

    if let Some(output) = &args.output {
        fs::create_dir_all(output)
            .with_context(|| format!("无法创建输出目录 {}", output.display()))?;
    } else if args.no_secret_key_logging {
        warn!("No output directory and secret key logging disabled. Keys will be discarded.");
    } else {
        warn!("No output directory. Generated keys will not be saved.");
    }

    let pattern = args
        .pattern
        .as_deref()
        .map(str::parse::<HashPattern>)
        .transpose()?;
    let use_pattern = args.filter.is_none() && pattern.is_some();
    let filter = args
        .filter
        .as_ref()
        .or_else(|| pattern.as_ref().map(|p| &p.filter))
        .context("No filter or pattern given")?;

    if matches!(
        args.cipher_suite,
        CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096
    ) {
        warn!("Generating RSA vanity keys is not recommended. Too slow!");
    }

    // The kernel includes both ends of the range. Matches may end a work item early.
    let limit = if args.future_timestamp {
        u32::MAX - timestamp
    } else {
        timestamp
    };
    let range = args.max_time_range.filter(|&n| n != 0).unwrap_or(limit);
    let batch_size =
        (dimension as u64 * args.iteration as u64).min(u64::from(limit.min(range)) + 1);
    let span = (batch_size - 1) as u32;
    let (ts_min, ts_max) = if args.future_timestamp {
        (timestamp, timestamp + span)
    } else {
        (timestamp - span, timestamp)
    };

    let mut rng = rand::thread_rng();
    let mut make_candidate = || {
        let key =
            VanityCandidate::new(args.cipher_suite, args.user_id.clone(), timestamp, &mut rng);
        let data = manually_prepare_sha1(key.hashdata());
        (key, data)
    };
    let (first_candidate, first_hashdata) = make_candidate();
    let chunks = first_hashdata.len() / 16;
    let defines = build_kernel_defines(
        filter,
        pattern.as_ref(),
        use_pattern,
        chunks,
        args.future_timestamp,
    );

    let pro_que = ProQue::builder()
        .src(include_str!("shader.cl").replace("#define __INJECTS__", &defines))
        .platform(device.platform)
        .device(device.device)
        .dims(dimension)
        .build()?;

    let queue = pro_que.queue().clone();
    let mut buffer_results = Vec::with_capacity(SLOTS);
    let mut buffer_hashdatas = Vec::with_capacity(SLOTS);
    let mut kernels = Vec::with_capacity(SLOTS);
    for _ in 0..SLOTS {
        // result[0] = found flag (0/1), result[1] = matching timestamp (allows ts == 0)
        let buf_res = Buffer::<u32>::builder()
            .queue(queue.clone())
            .len(2)
            .fill_val(0u32)
            .build()?;
        let buf_data = Buffer::<u32>::builder()
            .queue(queue.clone())
            .len(first_hashdata.len())
            .build()?;
        let kernel = pro_que
            .kernel_builder("vanity_sha1")
            .arg(&buf_data)
            .arg(&buf_res)
            .arg(ts_min)
            .arg(ts_max)
            .build()?;
        buffer_results.push(buf_res);
        buffer_hashdatas.push(buf_data);
        kernels.push(kernel);
    }

    let previous = job.progress.elapsed;
    let start = Instant::now();
    let mut last_save = start;

    if pause.load(Ordering::Relaxed) {
        job.save()?;
        return Ok(Stop::Paused);
    }

    // Double-buffered async host storage (heap-allocated so addresses stay stable across moves).
    let mut host_hashdatas: [Vec<u32>; SLOTS] = [first_hashdata, Vec::new()];
    let mut host_results: [Box<[u32; 2]>; SLOTS] = [Box::new([0u32; 2]), Box::new([0u32; 2])];
    let mut candidates: [Option<VanityCandidate>; SLOTS] = [Some(first_candidate), None];
    let mut events: [Option<Event>; SLOTS] = [None, None];
    let mut needs_reset = [false; SLOTS];

    let mut guard = QueueGuard {
        queue: queue.clone(),
        active: false,
    };

    // Enqueue slot 0
    {
        let mut ev = Event::empty();
        unsafe {
            buffer_hashdatas[0]
                .write(&host_hashdatas[0])
                .block(false)
                .enq()?;
            kernels[0].enq()?;
            buffer_results[0]
                .read(&mut host_results[0][..])
                .block(false)
                .enew(&mut ev)
                .enq()?;
        }
        queue.flush()?;
        events[0] = Some(ev);
        guard.active = true;
    }

    let mut cur = 0usize;
    loop {
        let next_slot = 1 - cur;

        // Prepare and enqueue the next batch before blocking on the current batch,
        // keeping the GPU fed with zero inter-batch host/sync bubble.
        if events[next_slot].is_none() && !pause.load(Ordering::Relaxed) {
            let (next_cand, next_data) = make_candidate();
            candidates[next_slot] = Some(next_cand);
            host_hashdatas[next_slot] = next_data;

            let mut ev = Event::empty();
            if needs_reset[next_slot] {
                buffer_results[next_slot].cmd().fill(0u32, None).enq()?;
                needs_reset[next_slot] = false;
            }
            unsafe {
                buffer_hashdatas[next_slot]
                    .write(&host_hashdatas[next_slot])
                    .block(false)
                    .enq()?;
                kernels[next_slot].enq()?;
                buffer_results[next_slot]
                    .read(&mut host_results[next_slot][..])
                    .block(false)
                    .enew(&mut ev)
                    .enq()?;
            }
            queue.flush()?;
            events[next_slot] = Some(ev);
        }

        if let Some(ev) = events[cur].take() {
            ev.wait_for()?;
        }

        let found_flag = host_results[cur][0];
        let found_ts = host_results[cur][1];
        let candidate = candidates[cur].take().unwrap();
        let mut hit = None;
        if found_flag != 0 {
            needs_reset[cur] = true;
            let key = candidate.finalize(found_ts, rand::thread_rng());
            if pattern.as_ref().is_none_or(|p| key.check_pattern(p)) {
                key.log_state(args.no_secret_key_logging);
                let fingerprint = hex::encode_upper(key.secret_key.fingerprint().as_bytes());
                if let Some(dir) = &args.output {
                    let path = dir.join(format!("{fingerprint}-sec.asc"));
                    let mut file = tempfile::NamedTempFile::new_in(dir)?;
                    file.write_all(key.to_armored_string()?.as_bytes())?;
                    file.as_file().sync_all()?;
                    file.persist_noclobber(&path)
                        .with_context(|| format!("无法保存私钥 {}", path.display()))?;
                }
                hit = Some(fingerprint);
            }
        }

        let elapsed = start.elapsed();
        let progress = &mut job.progress;
        progress.batches = progress.batches.saturating_add(1);
        progress.hashes = progress.hashes.saturating_add(batch_size);
        progress.elapsed = previous.saturating_add(elapsed);
        if let Some(fingerprint) = &hit {
            progress.found = progress.found.saturating_add(1);
            progress.last_fingerprint = Some(fingerprint.clone());
            info!(
                "Hashed: {} Time: {:.02}s Speed: {} hash/s",
                format_number(progress.hashes as f64),
                progress.elapsed.as_secs_f64(),
                format_number(progress.speed())
            );
        }
        report(progress);

        let stop = if job.completed() {
            Some(Stop::Completed)
        } else if pause.load(Ordering::Relaxed) {
            Some(Stop::Paused)
        } else if args.timeout.is_some_and(|s| elapsed.as_secs_f64() >= s) {
            Some(Stop::Timeout)
        } else {
            None
        };

        if stop.is_some() || hit.is_some() || last_save.elapsed() >= SAVE_INTERVAL {
            job.save()?;
            last_save = Instant::now();
        }
        if let Some(stop) = stop {
            // Drain any speculative in-flight slot cleanly before dropping host buffers.
            if let Some(ev) = events[next_slot].take() {
                ev.wait_for()?;
            }
            guard.active = false;
            return Ok(stop);
        }

        cur = next_slot;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::Args;
    use std::sync::atomic::AtomicBool;

    fn make_args(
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

    #[test]
    #[ignore = "requires a working OpenCL device"]
    fn kernel_finds_valid_keys_across_modes_and_ciphers() {
        let cases = [
            // CHUNK=1 exact_h4 / partial_h4 / min_word=0,1,2,3,4 / wildcard / custom filter / future
            (CipherSuite::Ed25519, Some("DEAD"), None, false, None),
            (CipherSuite::Ed25519, Some("BEEF"), None, true, Some(500_000)),
            (CipherSuite::Ed25519, Some("AB****CD"), None, false, None),
            (CipherSuite::Ed25519, Some("AB********"), None, false, None), // MIN_WORD=3, HAS_STAGE_4=0
            (CipherSuite::Ed25519, Some("AB****************"), None, false, None), // MIN_WORD=2, HAS_STAGE_4=0
            (CipherSuite::Ed25519, Some("AB************************"), None, false, None), // MIN_WORD=1, HAS_STAGE_4=0
            (CipherSuite::Ed25519, Some("AB********************************"), None, false, None), // MIN_WORD=0, HAS_STAGE_4=0
            (CipherSuite::Ed25519, Some("A0***********************************F"), None, false, None), // deferred stage 4 -> stage 0
            (CipherSuite::Ed25519, Some("11XXYY"), None, false, None), // wildcard
            (CipherSuite::Ed25519, None, Some("(h[0] & 0xFFFFu) == 0x1234u"), false, None), // custom filter
            // CHUNK=2 (subkey & primary)
            (CipherSuite::Cv25519, Some("CAFE"), None, false, None),
            (CipherSuite::EcdsaP256, Some("1234"), None, true, Some(500_000)),
            (CipherSuite::EcdsaP256, Some("AB************************"), None, false, None), // MIN_WORD=1 on CHUNK=2
            (CipherSuite::EcdhP256, Some("5678"), None, false, None),
            // CHUNK=3 (primary & subkey)
            (CipherSuite::EcdsaP521, Some("9ABC"), None, false, None),
            (CipherSuite::EcdhP521, Some("DEF0"), None, false, None),
        ];

        let pause = AtomicBool::new(false);
        for (suite, pat, filt, future, range) in cases {
            let mut job = Job::new(make_args(suite, pat, filt, future, range)).unwrap();
            let stop = run(&mut job, &pause, |_| {}).unwrap();
            assert_eq!(
                stop,
                Stop::Completed,
                "failed to find match for suite={suite}, pat={pat:?}, filt={filt:?}, future={future}"
            );
            assert_eq!(job.progress.found, 1);
            assert!(job.progress.last_fingerprint.is_some());
        }
    }
}
