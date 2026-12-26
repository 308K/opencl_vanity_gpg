mod form;
#[cfg(test)]
mod tests;
mod view;

use crate::{
    engine::{self, Stop},
    job::{Job, Progress},
    utils::{CipherSuite, DeviceList},
};
use anyhow::{ensure, Result};
use form::{Field, Form};
use iced::{time, window, Size, Subscription, Task};
use std::{
    fmt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
        Arc,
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
        .theme(view::theme)
        .subscription(App::subscription)
        .run()
}

#[derive(Clone, Debug, PartialEq)]
struct Device {
    id: usize,
    name: String,
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}  {}", self.id, self.name)
    }
}

struct Worker {
    pause: Arc<AtomicBool>,
    progress: Receiver<Progress>,
    handle: JoinHandle<(Progress, Result<Stop>)>,
}

impl Worker {
    fn start(mut job: Job) -> Result<Self> {
        let pause = Arc::new(AtomicBool::new(false));
        let flag = pause.clone();
        // A slow or minimized window must never stall the worker or build up a queue.
        let (tx, progress) = mpsc::sync_channel(1);
        let handle = thread::Builder::new()
            .name("vanity-job".into())
            .spawn(move || {
                let result = engine::run(&mut job, &flag, |p| {
                    let _ = tx.try_send(p.clone());
                });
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
            "此任务包含自定义 OpenCL 代码，请确认来源后用命令行 --resume 打开"
        );
        job.args.no_secret_key_logging = true;
        self.job = Some(job);
        self.stop = None;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        if self.job.is_none() {
            self.job = Some(self.form.create()?);
        }
        let job = self.job.as_ref().unwrap();
        ensure!(!job.completed(), "任务已经完成");
        self.worker = Some(Worker::start(job.clone())?);
        self.stop = None;
        Ok(())
    }

    fn tick(&mut self) -> Result<()> {
        let (Some(worker), Some(job)) = (&self.worker, &mut self.job) else {
            return Ok(());
        };
        if let Ok(progress) = worker.progress.try_recv() {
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
                        .unwrap_or_else(|| "未检测到 OpenCL 设备".into()),
                );
            }
            _ if self.worker.is_some() => {}
            Message::Start => self.error = self.start().err().map(|e| format!("{e:#}")),
            Message::New => {
                self.job = None;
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
                    job.args.device = Some(device.id);
                } else {
                    self.form.device = Some(device.id);
                }
                self.error = None;
            }
            Message::Future(future) => self.form.future = future,
            Message::Oneshot(oneshot) => self.form.oneshot = oneshot,
            Message::Advanced => self.advanced = !self.advanced,
        }
        Task::none()
    }
}
