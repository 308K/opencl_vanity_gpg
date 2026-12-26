use super::{heading, label, App, Icon, Message};
use crate::{
    engine::Stop,
    gui::{
        graphics::Track,
        style::{BLUE, BLUE_DARK, BLUE_LIGHT, DIVIDER, GREEN, NUMBERS, RED, SECONDARY},
    },
    job::Job,
    utils::format_number,
};
use iced::{
    border, color,
    widget::{column, container, row, space, text},
    Center, Color, Element, Fill,
};
use std::{sync::atomic::Ordering, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    Detecting,
    Ready,
    Starting,
    Running,
    Saving,
    Paused,
    TimedOut,
    Complete,
    Error,
}

impl Stage {
    fn badge(self) -> Element<'static, Message> {
        let (title, foreground, background) = match self {
            Self::Detecting => ("检测设备", SECONDARY, DIVIDER),
            Self::Ready => ("待启动", SECONDARY, DIVIDER),
            Self::Starting => ("启动中", BLUE_DARK, color!(0xd0e2ff)),
            Self::Running => ("运行中", BLUE_DARK, color!(0xd0e2ff)),
            Self::Saving => ("保存中", BLUE_DARK, color!(0xd0e2ff)),
            Self::Paused => ("已暂停", SECONDARY, DIVIDER),
            Self::TimedOut => ("已超时", color!(0x684e00), color!(0xfcf4d6)),
            Self::Complete => ("已完成", color!(0x0e6027), color!(0xa7f0ba)),
            Self::Error => ("请检查", color!(0xa2191f), color!(0xffd7d9)),
        };
        let dot = container(space())
            .width(7)
            .height(7)
            .style(move |_| container::background(foreground).border(border::rounded(4)));
        container(
            row![dot, text(title).size(13).color(foreground)]
                .align_y(Center)
                .spacing(6),
        )
        .padding([4, 10])
        .style(move |_| container::background(background).border(border::rounded(16)))
        .into()
    }
}

fn metric(title: &'static str, value: String, unit: &'static str) -> Element<'static, Message> {
    column![
        label(title),
        row![text(value).font(NUMBERS).size(23), label(unit),]
            .align_y(Center)
            .spacing(6),
    ]
    .spacing(4)
    .width(Fill)
    .into()
}

fn clock(seconds: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn remaining(seconds: f64) -> String {
    if seconds < 1. && seconds > 0. {
        "不足 1 秒".into()
    } else {
        clock(seconds.ceil() as u64)
    }
}

impl App {
    fn stage(&self) -> Stage {
        if let Some(worker) = &self.worker {
            if worker.pause.load(Ordering::Relaxed) {
                Stage::Saving
            } else if self.run_elapsed() == Duration::ZERO {
                Stage::Starting
            } else {
                Stage::Running
            }
        } else if self.error.is_some() {
            Stage::Error
        } else if self.job.as_ref().is_some_and(Job::completed) {
            Stage::Complete
        } else if self.stop == Some(Stop::Timeout) {
            Stage::TimedOut
        } else if self.job.is_some() {
            Stage::Paused
        } else if self.device_error.is_some() {
            Stage::Error
        } else if self.devices.is_empty() {
            Stage::Detecting
        } else {
            Stage::Ready
        }
    }

    fn run_elapsed(&self) -> Duration {
        match (&self.job, self.run_base) {
            (Some(job), Some(base)) => job.progress.elapsed.saturating_sub(base),
            _ => Duration::ZERO,
        }
    }

    // Only a time limit has a known denominator. Each resume gets a fresh limit.
    fn track(&self, stage: Stage) -> (Track, String, String) {
        let empty = Track::Fixed(0., BLUE);
        match stage {
            Stage::Complete => {
                return (
                    Track::Fixed(1., GREEN),
                    "密钥已保存到输出目录".into(),
                    String::new(),
                )
            }
            Stage::TimedOut => {
                return (
                    Track::Fixed(1., color!(0xb28600)),
                    "已达本次时限，进度已保存".into(),
                    "已用 100%".into(),
                )
            }
            Stage::Error => {
                return (
                    Track::Fixed(0., RED),
                    "请查看下方提示".into(),
                    String::new(),
                )
            }
            Stage::Starting => return (Track::Busy(BLUE), "等待首批结果".into(), String::new()),
            Stage::Saving => {
                return (
                    Track::Busy(BLUE),
                    "已提交的批次结束后将保存进度".into(),
                    String::new(),
                )
            }
            _ => {}
        }

        let timeout = match &self.job {
            Some(job) => job.args.timeout,
            None => self
                .form
                .timeout
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|s| s.is_finite() && *s > 0.),
        };
        if let Some(limit) = timeout {
            if self.run_base.is_none() {
                if stage == Stage::Paused {
                    return (
                        empty,
                        format!("继续时重新计时，时限 {limit} 秒"),
                        String::new(),
                    );
                }
                return (empty, format!("单次运行时限  {limit} 秒"), "0%".into());
            }
            let used = self.run_elapsed().as_secs_f64().min(limit);
            let fraction = used / limit;
            let caption = if stage == Stage::Paused {
                "继续任务时将重新计时".to_owned()
            } else {
                format!("本次时限剩余  {}", remaining(limit - used))
            };
            return (
                Track::Fixed(fraction as f32, BLUE),
                caption,
                format!("已用 {}%", (fraction * 100.).floor() as u32),
            );
        }

        let (track, caption) = match stage {
            Stage::Running => (Track::Busy(BLUE), "正在生成密钥"),
            Stage::Paused => (empty, "进度已保存，可继续任务"),
            _ if self.form.oneshot => (empty, "单次生成"),
            _ => (empty, "持续生成"),
        };
        (track, caption.into(), "不限时".into())
    }

    pub(super) fn dashboard(&self, compact: bool) -> Element<'_, Message> {
        let stage = self.stage();
        let (track, caption, amount) = self.track(stage);
        let p = self.job.as_ref().map(|j| &j.progress);
        let oneshot = self
            .job
            .as_ref()
            .map_or(self.form.oneshot, |j| j.args.oneshot);
        let elapsed = p.map_or(Duration::ZERO, |p| p.elapsed);
        let time = if !elapsed.is_zero() && elapsed.as_secs() == 0 && self.worker.is_none() {
            format!("{} ms", elapsed.as_millis().max(1))
        } else {
            clock(elapsed.as_secs())
        };
        let hashes = p.map_or(0, |p| p.hashes);
        let pad = if compact { 16 } else { 24 };
        let gap = if compact { 10 } else { 20 };
        let (tint, accent) = if stage == Stage::Complete {
            (color!(0xdefbe6), GREEN)
        } else {
            (BLUE_LIGHT, BLUE)
        };
        let timer = row![
            column![
                label("累计运行时间"),
                text(time)
                    .font(NUMBERS)
                    .size(if compact { 34 } else { 40 })
                    .color(accent),
            ]
            .spacing(4),
            space().width(Fill),
            Icon::Fingerprint.view(if compact { 66 } else { 80 }, accent),
        ]
        .align_y(Center);
        let progress = column![
            container(timer)
                .padding([12, 16])
                .width(Fill)
                .style(move |_| container::background(tint)),
            track.view(),
            space().height(8),
            row![
                text(caption).size(13).color(SECONDARY),
                space().width(Fill),
                text(amount).size(13).color(SECONDARY)
            ]
            .align_y(Center)
        ];

        let stats = row![
            column![
                metric(
                    "已生成密钥",
                    p.map_or(0, |p| p.found).to_string(),
                    if oneshot { "/ 1 把" } else { "把" }
                ),
                metric(
                    "平均速度",
                    format_number(p.map_or(0., |p| p.speed())),
                    "hash/s"
                ),
            ]
            .width(Fill)
            .spacing(gap),
            container(space())
                .width(1)
                .height(Fill)
                .style(|_| container::background(DIVIDER)),
            column![
                metric("已完成批次", p.map_or(0, |p| p.batches).to_string(), ""),
                metric(
                    "估算计算量",
                    if hashes < 1000 {
                        hashes.to_string()
                    } else {
                        format_number(hashes as f64)
                    },
                    "hash"
                ),
            ]
            .width(Fill)
            .spacing(gap),
        ]
        .spacing(16);
        container(
            column![
                row![
                    heading(Icon::Activity, "任务进度"),
                    space().width(Fill),
                    stage.badge()
                ]
                .align_y(Center),
                progress,
                stats,
            ]
            .spacing(gap),
        )
        .padding(pad)
        .width(Fill)
        .style(|_| container::background(Color::WHITE))
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use tempfile::tempdir;

    #[test]
    fn time_limit_excludes_previous_runs_and_resets_on_reload() -> Result<()> {
        let dir = tempdir()?;
        let mut app = App::default();
        app.form.output = dir.path().display().to_string();
        app.form.timeout = "20".into();
        let mut job = app.form.create()?;
        job.progress.elapsed = Duration::from_secs(125);
        job.save()?;
        let path = job.path.clone().unwrap();
        app.job = Some(job);
        app.run_base = Some(Duration::from_secs(120));

        let (track, caption, amount) = app.track(Stage::Running);
        assert!(matches!(track, Track::Fixed(0.25, _)));
        assert!(caption.contains("00:00:15"));
        assert!(amount.contains("25%"));

        app.stop = Some(Stop::Timeout);
        assert_eq!(app.stage(), Stage::TimedOut);
        assert!(matches!(app.track(app.stage()).0, Track::Fixed(1., _)));
        app.open(path)?;
        assert_eq!(app.stage(), Stage::Paused);
        assert_eq!(app.run_elapsed(), Duration::ZERO);
        assert_eq!(app.job.as_ref().unwrap().progress.elapsed.as_secs(), 125);
        assert!(matches!(app.track(app.stage()).0, Track::Fixed(0., _)));
        Ok(())
    }

    #[test]
    fn untimed_work_shows_activity_until_the_goal_is_met() -> Result<()> {
        let dir = tempdir()?;
        let mut app = App::default();
        app.form.output = dir.path().display().to_string();
        let mut job = app.form.create()?;
        job.progress.batches = 1000;
        job.progress.found = 1;
        job.args.oneshot = false;
        app.job = Some(job);
        let (track, _, amount) = app.track(Stage::Running);
        assert!(matches!(track, Track::Busy(_)));
        assert!(!amount.contains('%'));
        assert_eq!(app.stage(), Stage::Paused);

        app.job.as_mut().unwrap().args.oneshot = true;
        assert_eq!(app.stage(), Stage::Complete);
        assert!(matches!(app.track(app.stage()).0, Track::Fixed(1., GREEN)));
        Ok(())
    }
}
