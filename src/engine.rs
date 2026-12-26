use crate::{
    job::{Job, Progress},
    utils::{
        format_number, manually_prepare_sha1, CipherSuite, DeviceList, HashPattern, VanityCandidate,
    },
};
use anyhow::{ensure, Context, Result};
use log::{info, warn};
use ocl::{Buffer, Event, Kernel, ProQue, Queue};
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

#[derive(Default)]
struct HostSlot {
    hashdata: Vec<u32>,
    result: Box<[u32; 2]>,
}

struct DeviceSlot {
    queue: Queue,
    hashdata: Buffer<u32>,
    result: Buffer<u32>,
    kernel: Kernel,
}

impl DeviceSlot {
    fn new(pro_que: &ProQue, words: usize, ts_min: u32, ts_max: u32) -> ocl::Result<Self> {
        let queue = pro_que.queue().clone();
        let hashdata = Buffer::builder().queue(queue.clone()).len(words).build()?;
        // Separate the found flag from the timestamp so zero is a valid result.
        let result = Buffer::builder()
            .queue(queue.clone())
            .len(2)
            .fill_val(0u32)
            .build()?;
        let kernel = pro_que
            .kernel_builder("vanity_sha1")
            .arg(&hashdata)
            .arg(&result)
            .arg(ts_min)
            .arg(ts_max)
            .build()?;
        Ok(Self {
            queue,
            hashdata,
            result,
            kernel,
        })
    }
}

/// Own the transfer buffers from before the first enqueue, including partial submissions.
/// Candidates (and their secret key material) are deliberately kept outside this guard.
struct QueueGuard<T, F: FnOnce() -> ocl::Result<()>> {
    buffers: Vec<T>,
    finish: Option<F>,
}

impl<T, F: FnOnce() -> ocl::Result<()>> QueueGuard<T, F> {
    fn new(buffers: Vec<T>, finish: F) -> Self {
        Self {
            buffers,
            finish: Some(finish),
        }
    }

    fn all_reads_completed(mut self) {
        self.finish = None;
    }
}

impl<T, F: FnOnce() -> ocl::Result<()>> Drop for QueueGuard<T, F> {
    fn drop(&mut self) {
        if let Some(finish) = self.finish.take() {
            if let Err(err) = finish() {
                // The driver may still have the host pointers. Never free them in this case.
                std::mem::forget(std::mem::take(&mut self.buffers));
                log::error!("OpenCL queue finish failed, retaining transfer buffers: {err}");
            }
        }
    }
}

impl<F: FnOnce() -> ocl::Result<()>> QueueGuard<HostSlot, F> {
    fn enqueue(
        &mut self,
        devices: &[DeviceSlot],
        slot: usize,
        data: Vec<u32>,
    ) -> ocl::Result<Event> {
        let device = &devices[slot];
        let host = &mut self.buffers[slot];
        host.hashdata = data;
        if host.result[0] != 0 {
            device.result.cmd().fill(0u32, None).enq()?;
        }
        let mut ev = Event::empty();
        // SAFETY: the in-order queue makes the read event cover the preceding write
        // and kernel. The caller waits for it before reusing a slot. The guard owns
        // both heap allocations even if any of these commands or flush fails.
        unsafe {
            device.hashdata.write(&host.hashdata).block(false).enq()?;
            device.kernel.enq()?;
            device
                .result
                .read(&mut host.result[..])
                .block(false)
                .enew(&mut ev)
                .enq()?;
        }
        device.queue.flush()?;
        Ok(ev)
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
            for (w, stage) in s.stage_expr.iter().enumerate() {
                match stage {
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

pub fn run(job: &mut Job, pause: &AtomicBool, report: impl FnMut(&Progress)) -> Result<Stop> {
    run_with(job, pause, report, rand::thread_rng(), Instant::now)
}

fn run_with(
    job: &mut Job,
    pause: &AtomicBool,
    mut report: impl FnMut(&Progress),
    mut rng: impl rand::Rng + rand::CryptoRng,
    now: impl Fn() -> Instant,
) -> Result<Stop> {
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

    let slots = (0..SLOTS)
        .map(|_| DeviceSlot::new(&pro_que, first_hashdata.len(), ts_min, ts_max))
        .collect::<ocl::Result<Vec<_>>>()?;

    let previous = job.progress.elapsed;
    let start = now();
    let mut last_save = start;

    let requested_stop = || {
        if pause.load(Ordering::Relaxed) {
            Some(Stop::Paused)
        } else if args
            .timeout
            .is_some_and(|s| now().duration_since(start).as_secs_f64() >= s)
        {
            Some(Stop::Timeout)
        } else {
            None
        }
    };
    if pause.load(Ordering::Relaxed) {
        job.save()?;
        return Ok(Stop::Paused);
    }

    let mut guard = QueueGuard::new((0..SLOTS).map(|_| HostSlot::default()).collect(), || {
        pro_que.queue().finish()
    });

    let mut cur = 0usize;
    let mut current = (first_candidate, guard.enqueue(&slots, cur, first_hashdata)?);
    loop {
        let next_slot = 1 - cur;
        // Stop submitting on pause/timeout, but process every batch already queued.
        let mut next = None;
        let mut stop = requested_stop();
        if stop.is_none() {
            let (candidate, data) = make_candidate();
            // Key generation can take long enough to cross the deadline.
            stop = requested_stop();
            if stop.is_none() {
                let event = guard.enqueue(&slots, next_slot, data)?;
                next = Some((candidate, event));
            }
        }

        let (candidate, event) = current;
        event.wait_for()?;
        let [found_flag, found_ts] = *guard.buffers[cur].result;
        let mut hit = None;
        if found_flag != 0 {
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

        let mut drain_result = Ok(());
        if args.oneshot && hit.is_some() {
            // Only a successful oneshot may discard a speculative result.
            if let Some((_, event)) = next.take() {
                drain_result = event.wait_for();
            }
            stop = Some(Stop::Completed);
        }
        let elapsed = now().duration_since(start);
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

        if let Some(stop) = stop {
            // A later device error must not undo the checkpoint for an already saved key.
            job.save()?;
            drain_result?;
            guard.all_reads_completed();
            return Ok(stop);
        }
        if hit.is_some() || now().duration_since(last_save) >= SAVE_INTERVAL {
            job.save()?;
            last_save = now();
        }

        cur = next_slot;
        current = next.expect("a running job always has a queued batch");
    }
}

#[cfg(test)]
mod tests;
