mod form;
mod graphics;
mod style;
#[cfg(test)]
mod tests;
mod view;

use crate::{
    engine::{self, Stop},
    job::{Job, Progress},
    utils::{Backend, CipherSuite, DeviceList},
};
use anyhow::{ensure, Result};
use form::{Field, Form};
use iced::{
    time,
    widget::{operation, scrollable::RelativeOffset},
    window, Size, Subscription, Task,
};
use std::{
    fmt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub fn run() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title("Vanity GPG")
        .window(window::Settings {
            size: Size::new(980.0, 690.0),
            min_size: Some(Size::new(840.0, 540.0)),
            position: window::Position::Centered,
            exit_on_close_request: false,
            ..Default::default()
        })
        .theme(style::theme())
        .subscription(App::subscription)
        .run()
}

#[derive(Clone, Debug, PartialEq)]
struct Device {
    id: usize,
    backend: &'static str,
    name: String,
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{} [{}] {}", self.id, self.backend, self.name)
    }
}

// A slow window needs the latest report, not a backlog of every batch.
// Final progress is always returned separately by the worker's join handle.
#[derive(Default)]
struct LatestProgress(Mutex<Option<Progress>>);

impl LatestProgress {
    fn publish(&self, progress: &Progress) {
        let Ok(mut pending) = self.0.try_lock() else {
            return;
        };
        // Reuse the pending fingerprint allocation between UI refreshes.
        let mut last_fingerprint = pending.take().and_then(|p| p.last_fingerprint);
        last_fingerprint.clone_from(&progress.last_fingerprint);
        *pending = Some(Progress {
            last_fingerprint,
            ..*progress
        });
    }

    fn take(&self) -> Option<Progress> {
        self.0.try_lock().ok()?.take()
    }
}

struct Worker {
    pause: Arc<AtomicBool>,
    progress: Arc<LatestProgress>,
    handle: JoinHandle<(Progress, Result<Stop>)>,
}

impl Worker {
    fn start(mut job: Job) -> Result<Self> {
        let pause = Arc::new(AtomicBool::new(false));
        let flag = pause.clone();
        let progress = Arc::new(LatestProgress::default());
        let reports = progress.clone();
        let handle = thread::Builder::new()
            .name("vanity-job".into())
            .spawn(move || {
                let result = engine::run(&mut job, &flag, |p| reports.publish(p));
                (job.progress, result)
            })?;
        Ok(Self {
            pause,
            progress,
            handle,
        })
    }
}

#[derive(Debug, Clone)]
enum Message {
    Devices(Result<Vec<Device>, String>),
    Edit(Field, String),
    Cipher(CipherSuite),
    Device(Device),
    Future(bool),
    Oneshot(bool),
    Advanced,
    Browse,
    Folder(Option<PathBuf>),
    Open,
    File(Option<PathBuf>),
    New,
    Start,
    Pause,
    Tick,
    Close,
    Copy(String),
}

#[derive(Default)]
struct App {
    form: Form,
    devices: Vec<Device>,
    device_error: Option<String>,
    advanced: bool,
    job: Option<Job>,
    // A timeout applies to one run, while checkpoints store cumulative time.
    run_base: Option<Duration>,
    worker: Option<Worker>,
    closing: bool,
    error: Option<String>,
    stop: Option<Stop>,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let devices = Task::perform(
            async {
                DeviceList::new()
                    .map(|list| {
                        list.iter()
                            .enumerate()
                            .map(|(id, d)| Device {
                                id,
                                backend: d.backend_label(),
                                name: d.name.clone(),
                            })
                            .collect()
                    })
                    .map_err(|e| e.to_string())
            },
            Message::Devices,
        );
        (Self::default(), devices)
    }

    fn subscription(&self) -> Subscription<Message> {
        let close = window::close_requests().map(|_| Message::Close);
        if self.worker.is_some() {
            Subscription::batch([
                close,
                time::every(Duration::from_millis(200)).map(|_| Message::Tick),
            ])
        } else {
            close
        }
    }

    fn open(&mut self, path: PathBuf) -> Result<()> {
        let mut job = Job::load(path)?;
        ensure!(
            job.args.filter.is_none(),
            "此任务包含自定义内核代码，请确认来源后用命令行 --resume 打开"
        );
        job.args.no_secret_key_logging = true;
        self.job = Some(job);
        self.run_base = None;
        self.stop = None;
        Ok(())
    }

    fn resolve_device(&self, backend: Backend, id: Option<usize>) -> Option<&Device> {
        let idx = id?;
        match backend {
            Backend::Auto => self.devices.iter().find(|d| d.id == idx),
            Backend::Cuda => self
                .devices
                .iter()
                .filter(|d| d.backend == "CUDA")
                .nth(idx),
            Backend::Opencl => self
                .devices
                .iter()
                .filter(|d| d.backend == "OpenCL")
                .nth(idx),
        }
    }

    fn start(&mut self) -> Result<()> {
        if self.job.is_none() {
            self.job = Some(self.form.create()?);
        }
        let job = self.job.as_ref().unwrap();
        ensure!(!job.completed(), "任务已经完成");
        self.worker = Some(Worker::start(job.clone())?);
        self.run_base = Some(job.progress.elapsed);
        self.stop = None;
        Ok(())
    }

    fn tick(&mut self) -> Result<()> {
        let (Some(worker), Some(job)) = (&self.worker, &mut self.job) else {
            return Ok(());
        };
        if let Some(progress) = worker.progress.take() {
            job.progress = progress;
        }
        if worker.handle.is_finished() {
            let worker = self.worker.take().unwrap();
            let (progress, stop) = worker
                .handle
                .join()
                .map_err(|_| anyhow::anyhow!("后台任务意外中断，可从最近一次存档继续"))?;
            job.progress = progress;
            self.stop = Some(stop?);
        }
        Ok(())
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        let editing = self.job.is_none();
        match message {
            Message::Close | Message::Pause => {
                if let Some(worker) = &self.worker {
                    worker.pause.store(true, Ordering::Relaxed);
                    self.closing |= matches!(message, Message::Close);
                } else if matches!(message, Message::Close) {
                    return iced::exit();
                }
            }
            Message::Tick => {
                if let Err(e) = self.tick() {
                    self.closing = false;
                    self.error = Some(format!("{e:#}"));
                } else if self.closing && self.worker.is_none() {
                    return iced::exit();
                }
            }
            Message::Copy(value) => return iced::clipboard::write(value),
            Message::Devices(Ok(devices)) if !devices.is_empty() => {
                self.form.device = Some(devices[0].id);
                self.devices = devices;
            }
            Message::Devices(result) => {
                self.device_error = Some(
                    result
                        .err()
                        .unwrap_or_else(|| "未检测到可用的 CUDA 或 OpenCL 设备".into()),
                );
            }
            _ if self.worker.is_some() => {}
            Message::Start => self.error = self.start().err().map(|e| format!("{e:#}")),
            Message::New => {
                self.job = None;
                self.run_base = None;
                self.stop = None;
                self.error = None;
            }
            Message::Open => {
                let dir = PathBuf::from(&self.form.output);
                return Task::perform(
                    async move {
                        let mut dialog = rfd::AsyncFileDialog::new()
                            .set_title("打开任务")
                            .add_filter("Vanity GPG", &["json"]);
                        if dir.is_dir() {
                            dialog = dialog.set_directory(dir);
                        }
                        dialog.pick_file().await.map(|f| f.path().to_owned())
                    },
                    Message::File,
                );
            }
            Message::File(path) => {
                if let Some(path) = path {
                    self.error = self.open(path).err().map(|e| format!("{e:#}"));
                }
            }
            Message::Browse => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("选择输出目录")
                            .pick_folder()
                            .await
                            .map(|f| f.path().to_owned())
                    },
                    Message::Folder,
                );
            }
            Message::Folder(Some(path)) => self.form.output = path.display().to_string(),
            Message::Folder(None) => {}
            Message::Edit(field, value) => {
                self.error = None;
                self.form.edit(field, value);
            }
            Message::Cipher(cipher) => self.form.cipher = cipher,
            Message::Device(device) => {
                if let Some(job) = &mut self.job {
                    job.args.backend = Backend::Auto;
                    job.args.device = Some(device.id);
                } else {
                    self.form.device = Some(device.id);
                }
                self.error = None;
            }
            Message::Future(future) => self.form.future = future,
            Message::Oneshot(oneshot) => self.form.oneshot = oneshot,
            Message::Advanced => {
                self.advanced = !self.advanced;
                if self.advanced {
                    return operation::snap_to_end("settings");
                }
                return operation::snap_to("settings", RelativeOffset::START);
            }
        }
        if editing != self.job.is_none() {
            return operation::snap_to("settings", RelativeOffset::START);
        }
        Task::none()
    }
}
