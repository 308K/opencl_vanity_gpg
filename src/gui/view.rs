use super::{App, Field, Message, Stop};
use crate::{
    job::Job,
    utils::{format_number, CipherSuite},
};
use clap::ValueEnum;
use iced::{
    border, color,
    theme::Palette,
    widget::{
        button, checkbox, column, container, pick_list, responsive, row, rule, scrollable, space,
        text, text_input,
    },
    Center, Color, Element, Fill, FillPortion, Font, Pixels, Theme,
};
use std::sync::atomic::Ordering;

const INK: Color = color!(0x172f3d);
const MUTED: Color = color!(0x50677a);
const TEAL: Color = color!(0x00766b);
const ERROR: Color = color!(0xb23334);
#[cfg(windows)]
const NUMBERS: Font = Font::with_name("Consolas");
#[cfg(not(windows))]
const NUMBERS: Font = Font::MONOSPACE;

pub(super) fn theme(_: &App) -> Theme {
    Theme::custom(
        "Jade",
        Palette {
            background: color!(0xf2f6f8),
            text: INK,
            primary: TEAL,
            success: TEAL,
            ..Palette::LIGHT
        },
    )
}

fn panel(_: &Theme) -> container::Style {
    container::Style::default()
        .background(Color::WHITE)
        .border(border::rounded(12).color(color!(0xdce5e9)).width(1))
}

fn label(s: &str) -> iced::widget::Text<'_> {
    text(s).size(14).color(MUTED)
}

fn input<'a>(field: Field, value: &'a str, hint: &str) -> Element<'a, Message> {
    text_input(hint, value)
        .padding(10)
        .size(15)
        .on_input(move |s| Message::Edit(field, s))
        .into()
}

fn detail(title: &str, value: impl ToString) -> Element<'_, Message> {
    column![label(title), text(value.to_string()).size(16)]
        .spacing(4)
        .width(Fill)
        .into()
}

fn metric(title: &str, value: impl ToString) -> Element<'_, Message> {
    column![
        text(title).size(13).color(color!(0xaecbd2)),
        text(value.to_string())
            .size(19)
            .font(NUMBERS)
            .color(Color::WHITE)
    ]
    .spacing(5)
    .width(Fill)
    .into()
}

pub(super) fn cipher_picker(
    selected: CipherSuite,
    window_height: f32,
) -> Element<'static, Message> {
    let options = CipherSuite::value_variants();
    let size = Pixels(15.0);
    let line = text::LineHeight::default().to_absolute(size).0;
    let field_height = line + 20.0;

    // iced opens on the roomier side. Fit every row even when the field is
    // centered so tiny-skia never paints a partial row over the field.
    let available = (window_height - field_height) / 2.0;
    let row_height = (available / options.len() as f32)
        .floor()
        .clamp(line, field_height);
    let padding = (row_height - line) / 2.0;

    // In iced 0.14 padding is shared, but text_line_height only sizes the field.
    pick_list(options, Some(selected), Message::Cipher)
        .text_size(size)
        .padding([padding, 10.0])
        .text_line_height(Pixels(field_height - 2.0 * padding))
        .width(Fill)
        .into()
}

impl App {
    fn editor(&self, window_height: f32) -> Element<'_, Message> {
        let f = &self.form;
        let selected = self.devices.iter().find(|d| Some(d.id) == f.device);
        let mut fields = column![
            text("生成设置").size(21),
            column![
                label("指纹模式"),
                input(Field::Pattern, &f.pattern, "例如 11XXYYZZ"),
                label("0–9、A–F 为固定值。重复的 G–Z 字母代表相同的值，* 占一位。"),
            ]
            .spacing(6),
            column![
                label("用户 ID"),
                input(Field::UserId, &f.user_id, "姓名 <邮箱>")
            ]
            .spacing(6),
            row![
                column![label("密钥算法"), cipher_picker(f.cipher, window_height)]
                    .spacing(6)
                    .width(153),
                column![
                    label("OpenCL 设备"),
                    pick_list(self.devices.as_slice(), selected, Message::Device)
                        .placeholder(if self.device_error.is_some() {
                            "无可用设备"
                        } else {
                            "正在检测…"
                        })
                        .padding(10)
                        .text_size(15)
                        .width(Fill)
                ]
                .spacing(6)
                .width(Fill),
            ]
            .spacing(14),
            column![
                label("输出目录"),
                row![
                    input(Field::Output, &f.output, "选择本地目录"),
                    button("浏览…")
                        .on_press(Message::Browse)
                        .style(button::secondary)
                        .padding([10, 15]),
                ]
                .align_y(Center)
                .spacing(8),
                label("私钥会以未加密的 .asc 文件保存，请妥善保管。"),
            ]
            .spacing(6),
            checkbox(f.oneshot)
                .label("生成一把密钥后停止")
                .on_toggle(Message::Oneshot)
                .size(18),
            button(if self.advanced {
                "收起高级设置  −"
            } else {
                "高级设置  +"
            })
            .on_press(Message::Advanced)
            .style(button::text)
            .padding(0),
        ]
        .spacing(17);
        if self.advanced {
            fields = fields.push(
                column![
                    row![
                        column![label("线程数"), input(Field::Threads, &f.threads, "自动")]
                            .spacing(5)
                            .width(Fill),
                        column![
                            label("每线程迭代次数"),
                            input(Field::Iterations, &f.iterations, "512")
                        ]
                        .spacing(5)
                        .width(Fill),
                    ]
                    .spacing(12),
                    row![
                        column![
                            label("起始时间戳（Unix 秒）"),
                            input(Field::Timestamp, &f.timestamp, "当前时间")
                        ]
                        .spacing(5)
                        .width(Fill),
                        column![
                            label("最大时间范围（秒）"),
                            input(Field::Range, &f.range, "自动")
                        ]
                        .spacing(5)
                        .width(Fill),
                    ]
                    .spacing(12),
                    label("单次运行时限（秒）"),
                    input(Field::Timeout, &f.timeout, "不限"),
                    checkbox(f.future)
                        .label("使用未来时间戳")
                        .on_toggle(Message::Future)
                        .size(18),
                ]
                .spacing(12),
            );
        }
        fields.into()
    }

    fn summary<'a>(&'a self, job: &'a Job) -> Element<'a, Message> {
        let a = &job.args;
        let selected = a.device.and_then(|i| self.devices.get(i));
        let default = a
            .device
            .map_or_else(|| "自动".to_owned(), |i| format!("#{i} · 请重新选择"));
        let device: Element<'_, Message> = if self.worker.is_some() || job.completed() {
            text(selected.map_or(default, ToString::to_string))
                .size(15)
                .into()
        } else {
            pick_list(self.devices.as_slice(), selected, Message::Device)
                .placeholder(default)
                .padding(8)
                .text_size(15)
                .width(Fill)
                .into()
        };
        let range = a
            .max_time_range
            .filter(|&n| n != 0)
            .map_or_else(|| "自动".to_owned(), |s| format!("{s} 秒"));
        let direction = if a.future_timestamp {
            "向未来"
        } else {
            "向过去"
        };
        let threads = a
            .thread
            .map_or_else(|| "自动".to_owned(), |n| n.to_string());
        let timeout = a
            .timeout
            .map_or_else(|| "不限".to_owned(), |s| format!("{s} 秒"));
        let mut details = column![
            text("任务设置").size(21),
            detail("指纹模式", a.pattern.as_deref().unwrap_or_default()),
            detail("用户 ID", &a.user_id),
            row![
                container(detail("密钥算法", a.cipher_suite)).width(145),
                column![label("OpenCL 设备"), device].spacing(4).width(Fill),
            ]
            .spacing(12),
            row![
                detail("起始时间戳", a.start_timestamp.unwrap_or_default()),
                detail("时间范围", format!("{direction} · {range}")),
            ]
            .spacing(12),
            row![
                detail("线程数 / 迭代次数", format!("{threads} / {}", a.iteration)),
                detail("单次运行时限", timeout),
            ]
            .spacing(12),
            detail(
                "生成模式",
                if a.oneshot {
                    "生成一把后停止"
                } else {
                    "持续生成"
                }
            ),
            detail("输出目录", a.output.as_ref().unwrap().display()),
            rule::horizontal(1),
        ]
        .spacing(15);
        if let Some(fp) = &job.progress.last_fingerprint {
            details = details.push(
                column![
                    label("最近生成的主密钥指纹"),
                    text(fp).font(NUMBERS).size(15).color(TEAL),
                    button("复制指纹")
                        .style(button::text)
                        .padding(0)
                        .on_press(Message::Copy(fp.clone())),
                ]
                .spacing(8),
            );
        } else {
            details = details.push(label(
                "生成的私钥会保存在输出目录中，文件名以 -sec.asc 结尾。",
            ));
        }
        details.into()
    }

    fn status(&self) -> &'static str {
        if let Some(worker) = &self.worker {
            if worker.pause.load(Ordering::Relaxed) {
                "正在保存"
            } else {
                "运行中"
            }
        } else if self.error.is_some() {
            "请检查"
        } else if self.job.as_ref().is_some_and(Job::completed) {
            "已完成"
        } else if self.stop == Some(Stop::Timeout) {
            "已超时并保存"
        } else if self.job.is_some() {
            "已暂停"
        } else {
            "待启动"
        }
    }

    fn dashboard(&self) -> Element<'_, Message> {
        let p = self.job.as_ref().map(|j| &j.progress);
        let seconds = p.map_or(0, |p| p.elapsed.as_secs());
        let stats = column![
            row![
                text("平均速度").color(color!(0xaecbd2)).size(15),
                space().width(Fill),
                text(self.status()).color(color!(0x7fe2cd)).size(15),
            ],
            row![
                text(p.map_or_else(|| "0.00".to_string(), |p| format_number(p.speed())))
                    .size(38)
                    .font(NUMBERS)
                    .color(Color::WHITE),
                text("hash/s").size(15).color(color!(0xaecbd2)),
            ]
            .spacing(9)
            .align_y(Center),
            row![
                metric(
                    "累计运行",
                    format!(
                        "{:02}:{:02}:{:02}",
                        seconds / 3600,
                        seconds / 60 % 60,
                        seconds % 60
                    )
                ),
                metric("已完成批次", p.map_or(0, |p| p.batches)),
            ]
            .spacing(10),
            row![
                metric(
                    "估算计算量",
                    format_number(p.map_or(0, |p| p.hashes) as f64)
                ),
                metric("已生成密钥", p.map_or(0, |p| p.found)),
            ]
            .spacing(10),
        ]
        .spacing(16);
        container(stats)
            .padding(22)
            .width(Fill)
            .style(|_| {
                container::Style::default()
                    .background(INK)
                    .border(border::rounded(12))
            })
            .into()
    }

    fn storage(&self) -> Element<'_, Message> {
        let mut content = column![text("任务存档").size(18)].spacing(10);
        if let Some(path) = self.job.as_ref().and_then(|j| j.path.as_ref()) {
            content = content
                .push(
                    text(path.display().to_string())
                        .size(14)
                        .wrapping(text::Wrapping::Glyph)
                        .color(MUTED),
                )
                .push(
                    button("复制路径")
                        .style(button::text)
                        .padding(0)
                        .on_press(Message::Copy(path.display().to_string())),
                );
        } else {
            content = content.push(label(
                "开始后会在输出目录创建 JSON 文件。下次点击“打开任务”选择该文件即可继续。",
            ));
        }
        if self.worker.is_some() {
            content = content.push(label(
                "每 10 秒自动保存。暂停或关闭窗口时会等待当前批次结束。",
            ));
        }
        if let Some(msg) = self.error.as_ref().or(self.device_error.as_ref()) {
            content = content.push(text(msg).size(14).color(ERROR));
        }
        container(content)
            .width(Fill)
            .padding(20)
            .style(panel)
            .into()
    }

    pub(super) fn view(&self) -> Element<'_, Message> {
        responsive(|size| self.layout(size.height)).into()
    }

    fn layout(&self, window_height: f32) -> Element<'_, Message> {
        let idle = self.worker.is_none();
        let header = row![
            text("Vanity GPG").size(27).color(INK),
            text("OpenPGP 密钥生成器").size(15).color(MUTED),
            space().width(Fill),
            button("新建任务")
                .style(button::text)
                .padding([9, 14])
                .on_press_maybe((idle && self.job.is_some()).then_some(Message::New)),
            button("打开任务…")
                .style(button::secondary)
                .padding([9, 16])
                .on_press_maybe(idle.then_some(Message::Open)),
        ]
        .align_y(Center)
        .spacing(12);
        let left = match &self.job {
            None => self.editor(window_height),
            Some(job) => self.summary(job),
        };
        let (title, action) = if let Some(worker) = &self.worker {
            if worker.pause.load(Ordering::Relaxed) {
                ("等待当前批次结束…", None)
            } else {
                ("暂停并保存", Some(Message::Pause))
            }
        } else if self.job.as_ref().is_some_and(Job::completed) {
            ("新建任务", Some(Message::New))
        } else {
            let title = if self.job.is_none() {
                "开始生成"
            } else {
                "继续任务"
            };
            (title, (!self.devices.is_empty()).then_some(Message::Start))
        };
        let action = button(text(title).size(17).width(Fill).align_x(Center))
            .padding(14)
            .width(Fill)
            .on_press_maybe(action);
        let body = row![
            container(scrollable(container(left).padding(22)))
                .style(panel)
                .height(Fill)
                .width(FillPortion(6)),
            column![
                self.dashboard(),
                scrollable(self.storage()).height(Fill),
                action,
            ]
            .spacing(16)
            .width(FillPortion(4)),
        ]
        .spacing(20)
        .height(Fill);
        container(column![header, body].spacing(20).max_width(1200))
            .padding(24)
            .center_x(Fill)
            .height(Fill)
            .into()
    }
}
