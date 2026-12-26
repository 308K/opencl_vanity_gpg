use crate::{
    job::{Job, Progress},
    utils::{
        format_number, manually_prepare_sha1, CipherSuite, DeviceList, HashPattern, VanityCandidate,
    },
};
use anyhow::{ensure, Context, Result};
use log::{info, warn};
use ocl::{Buffer, ProQue};
use pgp::types::PublicKeyTrait;
use std::{
    fs,
    io::Write,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const SAVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Completed,
    Paused,
    Timeout,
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

    let mut rng = rand::thread_rng();
    let mut make_candidate = || {
        let key =
            VanityCandidate::new(args.cipher_suite, args.user_id.clone(), timestamp, &mut rng);
        let data = manually_prepare_sha1(key.hashdata());
        (key, data)
    };
    let (mut candidate, mut hashdata) = make_candidate();
    let pro_que = ProQue::builder()
        .src(
            include_str!("shader.cl").replace(
                "#define __INJECTS__",
                &[
                    format!("#define FILTER(h) ({filter})"),
                    format!("#define CHUNK ({})", hashdata.len() / 16),
                    format!("#define FUTURE_MODE ({})", u8::from(args.future_timestamp)),
                ]
                .join("\n"),
            ),
        )
        .platform(device.platform)
        .device(device.device)
        .dims(dimension)
        .build()?;

    let buffer_result = Buffer::<u32>::builder()
        .queue(pro_que.queue().clone())
        .len(1)
        .build()?;
    let buffer_hashdata = Buffer::<u32>::builder()
        .queue(pro_que.queue().clone())
        .len(hashdata.len())
        .build()?;
    let kernel = pro_que
        .kernel_builder("vanity_sha1")
        .arg(&buffer_hashdata)
        .arg(&buffer_result)
        .arg(args.iteration as u64)
        .arg(args.max_time_range.unwrap_or(0))
        .build()?;

    // The kernel includes both ends of the range. Matches may end a work item early.
    let limit = if args.future_timestamp {
        u32::MAX - timestamp
    } else {
        timestamp
    };
    let range = args.max_time_range.filter(|&n| n != 0).unwrap_or(limit);
    let batch_size =
        (dimension as u64 * args.iteration as u64).min(u64::from(limit.min(range)) + 1);
    let previous = job.progress.elapsed;
    let start = Instant::now();
    let mut last_save = start;
    let mut result = [0u32];

    loop {
        if pause.load(Ordering::Relaxed) {
            job.save()?;
            return Ok(Stop::Paused);
        }
        buffer_result.cmd().fill(0, None).enq()?;
        buffer_hashdata.write(&hashdata).enq()?;
        // Buffers and kernel arguments live through the blocking read below.
        unsafe { kernel.enq()? };
        pro_que.queue().flush()?;
        // Keep preparing the next candidate on the CPU while OpenCL runs.
        let next = make_candidate();
        buffer_result.read(&mut result[..]).enq()?;

        let mut hit = None;
        if result[0] != 0 {
            let key = candidate.finalize(result[0], rand::thread_rng());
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
            return Ok(stop);
        }
        (candidate, hashdata) = next;
    }
}
