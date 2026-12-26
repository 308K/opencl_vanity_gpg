use crate::utils::{Args, HashPattern};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;

const VERSION: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub batches: u64,
    pub hashes: u64,
    pub elapsed: Duration,
    pub found: u64,
    pub last_fingerprint: Option<String>,
}

#[cfg(test)]
mod tests;

impl Progress {
    pub fn speed(&self) -> f64 {
        self.hashes as f64 / self.elapsed.as_secs_f64().max(0.001)
    }
}

// Each completed batch uses an independent random candidate. The next batch
// needs only these settings and counters, never a private key or RNG state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    version: u32,
    pub args: Args,
    pub progress: Progress,
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

impl Job {
    pub fn new(mut args: Args) -> Result<Self> {
        args.start_timestamp
            .get_or_insert_with(|| chrono::Utc::now().timestamp());
        if let Some(dir) = &mut args.output {
            ensure!(!dir.as_os_str().is_empty(), "输出目录不能为空");
            *dir = std::path::absolute(&*dir)?;
        }
        let job = Self {
            version: VERSION,
            args,
            progress: Progress::default(),
            path: None,
        };
        job.validate()?;
        Ok(job)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "不支持的任务版本 {}", self.version);
        let args = &self.args;
        ensure!(!args.user_id.trim().is_empty(), "用户 ID 不能为空");
        ensure!(
            args.start_timestamp
                .is_some_and(|t| u32::try_from(t).is_ok()),
            "起始时间必须在 0 到 4294967295 之间"
        );
        ensure!(
            args.thread
                .is_none_or(|n| (1..=u32::MAX as usize).contains(&n)),
            "线程数必须在 1 到 4294967295 之间"
        );
        ensure!(
            (1..=u32::MAX as usize).contains(&args.iteration),
            "迭代次数必须在 1 到 4294967295 之间"
        );
        ensure!(
            args.timeout.is_none_or(|s| s.is_finite() && s > 0.0),
            "超时秒数必须大于 0"
        );
        if let Some(pattern) = &args.pattern {
            ensure!(
                !pattern.trim().is_empty() && pattern.is_ascii(),
                "请输入有效的指纹模式"
            );
            pattern.parse::<HashPattern>()?;
        }
        ensure!(
            args.pattern.is_some() || args.filter.is_some(),
            "No filter or pattern given"
        );
        ensure!(
            self.progress.found <= self.progress.batches
                && self.progress.last_fingerprint.is_some() == (self.progress.found > 0)
                && self
                    .progress
                    .last_fingerprint
                    .as_ref()
                    .is_none_or(|fp| fp.len() == 40 && fp.bytes().all(|b| b.is_ascii_hexdigit())),
            "任务进度无效"
        );
        if self.path.is_some() {
            ensure!(
                args.output.as_ref().is_some_and(|p| p.is_absolute()),
                "保存任务需要指定绝对输出目录"
            );
        }
        Ok(())
    }

    pub fn completed(&self) -> bool {
        self.args.oneshot && self.progress.found > 0
    }

    pub fn load(path: PathBuf) -> Result<Self> {
        let mut job: Self = serde_json::from_reader(
            fs::File::open(&path).with_context(|| format!("无法打开任务 {}", path.display()))?,
        )
        .context("任务文件格式错误")?;
        job.path = Some(path);
        job.validate()?;
        Ok(job)
    }

    pub fn save_as(mut self, path: PathBuf) -> Result<Self> {
        self.path = Some(path);
        self.validate()?;
        self.write(true)?;
        Ok(self)
    }

    pub fn save(&self) -> Result<()> {
        self.write(false)
    }

    fn write(&self, create: bool) -> Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let parent = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(&mut tmp, self)?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        // Keep the previous checkpoint intact until the replacement is complete.
        if create {
            tmp.persist_noclobber(path).with_context(|| {
                format!("无法新建任务 {}，请检查路径或使用 --resume", path.display())
            })?;
        } else {
            tmp.persist(path)
                .with_context(|| format!("无法保存任务 {}", path.display()))?;
        }
        Ok(())
    }
}
