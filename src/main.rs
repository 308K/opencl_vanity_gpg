mod cuda;
mod engine;
mod gui;
mod job;
mod utils;

use anyhow::Result;
use clap::Parser;
use job::Job;
use log::info;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use utils::{init_logger, init_progress_bar, Cli, DeviceList, HashPattern};

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.gui || std::env::args_os().len() == 1 {
        return gui::run().map_err(|e| anyhow::anyhow!("{e}"));
    }

    let bars = init_logger();
    if cli.list_device {
        for (i, device) in DeviceList::for_backend(cli.args.backend)?.iter().enumerate() {
            println!("Device #{i} - {device:?}");
        }
        return Ok(());
    }

    let mut job = if let Some(path) = cli.resume {
        Job::load(path)?
    } else {
        let new_job = Job::new(cli.args)?;
        match cli.checkpoint {
            Some(path) => new_job.save_as(path)?,
            None => new_job,
        }
    };
    let pause = Arc::new(AtomicBool::new(false));
    if let Some(path) = &job.path {
        info!(
            "Job: {} ({} batches). Press Ctrl+C to save and pause.",
            path.display(),
            job.progress.batches
        );
        let flag = pause.clone();
        ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))?;
    }

    let bar = if job.args.no_progress {
        None
    } else {
        let estimate = if job.args.filter.is_none() {
            job.args
                .pattern
                .as_deref()
                .map(str::parse::<HashPattern>)
                .transpose()?
                .map(|p| p.possibliity)
        } else {
            None
        };
        let bar = init_progress_bar(estimate);
        // On Windows a saved duration can exceed uptime after a reboot.
        let bar = if std::time::Instant::now()
            .checked_sub(job.progress.elapsed)
            .is_some()
        {
            bar.with_elapsed(job.progress.elapsed)
        } else {
            bar
        };
        let bar = bars.add(bar);
        bar.set_position(job.progress.hashes);
        Some(bar)
    };

    let stop = engine::run(&mut job, &pause, |progress| {
        if let Some(bar) = &bar {
            bar.set_position(progress.hashes);
        }
    })?;
    bars.clear()?;
    info!(
        "{stop:?} · {} batches · {} keys",
        job.progress.batches, job.progress.found
    );
    Ok(())
}
