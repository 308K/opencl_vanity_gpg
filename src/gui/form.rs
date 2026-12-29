use crate::{
    job::Job,
    utils::{Args, Backend, CipherSuite},
};
use anyhow::{ensure, Result};
use std::{path::PathBuf, str::FromStr};

#[derive(Debug, Clone, Copy)]
pub enum Field {
    Pattern,
    UserId,
    Output,
    Threads,
    Iterations,
    Timestamp,
    Range,
    Timeout,
}

pub struct Form {
    pub pattern: String,
    pub user_id: String,
    pub output: String,
    pub cipher: CipherSuite,
    pub device: Option<usize>,
    pub threads: String,
    pub iterations: String,
    pub timestamp: String,
    pub range: String,
    pub timeout: String,
    pub future: bool,
    pub oneshot: bool,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            pattern: "11XXYYZZ".into(),
            user_id: "Dummy <dummy@example.com>".into(),
            output: std::env::home_dir()
                .unwrap_or_default()
                .join("VanityGPG")
                .display()
                .to_string(),
            cipher: CipherSuite::Ed25519,
            device: None,
            threads: String::new(),
            iterations: "512".into(),
            timestamp: String::new(),
            range: String::new(),
            timeout: String::new(),
            future: false,
            oneshot: true,
        }
    }
}

fn number<T: FromStr>(value: &str, label: &str) -> Result<Option<T>> {
    let s = value.trim();
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        s.parse().map_err(|_| anyhow::anyhow!("{label}格式错误"))?,
    ))
}

impl Form {
    pub fn edit(&mut self, field: Field, value: String) {
        let target = match field {
            Field::Pattern => &mut self.pattern,
            Field::UserId => &mut self.user_id,
            Field::Output => &mut self.output,
            Field::Threads => &mut self.threads,
            Field::Iterations => &mut self.iterations,
            Field::Timestamp => &mut self.timestamp,
            Field::Range => &mut self.range,
            Field::Timeout => &mut self.timeout,
        };
        *target = value;
    }

    pub fn create(&self) -> Result<Job> {
        ensure!(!self.output.trim().is_empty(), "请先选择输出目录");
        let job = Job::new(Args {
            cipher_suite: self.cipher,
            user_id: self.user_id.trim().to_owned(),
            output: Some(PathBuf::from(self.output.trim())),
            pattern: Some(self.pattern.trim().to_owned()),
            filter: None,
            backend: Backend::Auto,
            device: self.device,
            thread: number(&self.threads, "线程数")?,
            iteration: number(&self.iterations, "迭代次数")?.unwrap_or(512),
            timeout: number(&self.timeout, "超时秒数")?,
            oneshot: self.oneshot,
            no_progress: false,
            no_secret_key_logging: true,
            future_timestamp: self.future,
            start_timestamp: number(&self.timestamp, "起始时间")?,
            max_time_range: number(&self.range, "时间范围")?,
        })?;
        let name = format!(
            "vanity-{}-{:08x}.json",
            chrono::Utc::now().format("%Y%m%d-%H%M%S"),
            rand::random::<u32>()
        );
        let path = job.args.output.as_ref().unwrap().join(name);
        job.save_as(path)
    }
}
