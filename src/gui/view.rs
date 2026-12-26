mod dashboard;

use super::{
    graphics::Icon,
    style::{self, BLUE, BLUE_DARK, BOLD, DIVIDER, INK, NUMBERS, RED, SECONDARY, SURFACE},
    App, Field, Message,
};
use crate::{job::Job, utils::CipherSuite};
use clap::ValueEnum;
use iced::{
    color, padding,
    widget::{
        button, checkbox, column, container, pick_list, responsive, row, rule, scrollable, space,
        text, text_input,
    },
    Center, Color, Element, Fill, FillPortion, Font, Pixels, Size,
};
use std::sync::atomic::Ordering;

fn heading(icon: Icon, title: &str) -> Element<'_, Message> {
    row![icon.view(20, BLUE), text(title).size(19).font(BOLD)]
        .spacing(10)
        .align_y(Center)
        .into()
}

fn label(s: &str) -> iced::widget::Text<'_> {
    text(s).size(13).color(SECONDARY)
}

fn line(color: Color) -> Element<'static, Message> {
    rule::horizontal(1)
        .style(move |theme| rule::Style {
            color,
            ..rule::default(theme)
        })
        .into()
}

fn field<'a>(title: &'a str, control: Element<'a, Message>) -> iced::widget::Column<'a, Message> {
    column![label(title), underlined(control)].spacing(6)
}

fn underlined(control: Element<'_, Message>) -> Element<'_, Message> {
    column![control, line(color!(0x8d8d8d))].width(Fill).into()
}

fn scroller<'a>(content: impl Into<Element<'a, Message>>) -> iced::widget::Scrollable<'a, Message> {
    scrollable(content)
        .height(Fill)
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new().width(6).scroller_width(6),
        ))
}

fn input<'a>(field: Field, value: &'a str, hint: &str) -> Element<'a, Message> {
    text_input(hint, value)
        .padding([10, 12])
        .size(15)
        .line_height(Pixels(19.))
        .font(if matches!(field, Field::Pattern) {
            NUMBERS
        } else {
            Font::DEFAULT
        })
        .style(style::input)
        .on_input(move |s| Message::Edit(field, s))
        .into()
}

fn detail(title: &str, value: impl ToString) -> Element<'_, Message> {
    column![
        label(title),
        text(value.to_string())
            .size(15)
            .wrapping(text::Wrapping::WordOrGlyph)
    ]
    .spacing(5)
    .width(Fill)
    .into()
}

fn copy_button(title: &str, value: String) -> Element<'_, Message> {
    button(
        row![Icon::Copy.view(16, BLUE_DARK), text(title).size(13)]
            .spacing(6)
            .align_y(Center),
    )
    .style(style::ghost)
    .padding([5, 6])
    .on_press(Message::Copy(value))
    .into()
}

fn check(title: &str, on: bool, change: fn(bool) -> Message) -> Element<'_, Message> {
    checkbox(on)
        .label(title)
        .size(17)
        .spacing(10)
        .text_size(14)
        .style(style::check)
        .on_toggle(change)
        .into()
}

pub(super) fn cipher_picker(
    selected: CipherSuite,
    window_height: f32,
) -> Element<'static, Message> {
    let options = CipherSuite::value_variants();
    let size = Pixels(14.0);
    let line = text::LineHeight::default().to_absolute(size).0;
    let field_height = 39.0;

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
        .padding([padding, 12.0])
        .text_line_height(Pixels(field_height - 2.0 * padding))
        .style(style::picker)
        .menu_style(style::menu)
        .width(Fill)
        .into()
}

impl App {
    fn device_picker(&self, id: Option<usize>) -> Element<'_, Message> {
        let selected = self.devices.iter().find(|d| Some(d.id) == id);
        let hint = if self.device_error.is_some() {
            "无可用设备".to_owned()
        } else if self.devices.is_empty() {
            "正在检测…".to_owned()
        } else {
            id.map_or_else(|| "自动".to_owned(), |i| format!("#{i} · 请重新选择"))
        };
        pick_list(self.devices.as_slice(), selected, Message::Device)
            .placeholder(hint)
            .text_size(14)
            .text_line_height(Pixels(19.))
            .padding([10, 12])
            .width(Fill)
            .style(style::picker)
            .menu_style(style::menu)
            .into()
    }

    fn editor(&self, window_height: f32, compact: bool) -> Element<'_, Message> {
        let f = &self.form;
        let mut fields = column![
            heading(Icon::Settings, "生成设置"),
            column![
                row![
                    field(
                        "指纹模式",
                        input(Field::Pattern, &f.pattern, "例如 11XXYYZZ")
                    )
                    .width(Fill),
                    field("密钥算法", cipher_picker(f.cipher, window_height)).width(136),
                ]
                .spacing(16),
                label("0–9、A–F 为固定值，重复的 G–Z 字母表示相同值，* 占一位。"),
            ]
            .spacing(6),
            field("用户 ID", input(Field::UserId, &f.user_id, "姓名 <邮箱>")),
            field("OpenCL 设备", self.device_picker(f.device)),
            column![
                label("输出目录"),
                row![
                    underlined(input(Field::Output, &f.output, "选择本地目录")),
                    button(
                        row![text("浏览").size(14), Icon::Folder.view(17, BLUE_DARK)]
                            .spacing(12)
                            .align_y(Center)
                    )
                    .on_press(Message::Browse)
                    .style(style::outline)
                    .padding([11, 14]),
                ]
                .align_y(Center)
                .spacing(8),
                row![
                    Icon::Lock.view(15, SECONDARY),
                    label("私钥将以未加密的 .asc 文件保存，请妥善保管。"),
                ]
                .spacing(6)
                .align_y(Center),
            ]
            .spacing(6),
            check("生成一把密钥后停止", f.oneshot, Message::Oneshot),
            column![
                line(DIVIDER),
                button(
                    row![
                        text("高级设置").size(14).color(INK),
                        space().width(Fill),
                        Icon::Chevron(self.advanced).view(18, INK)
                    ]
                    .align_y(Center)
                )
                .on_press(Message::Advanced)
                .style(style::ghost)
                .padding([if compact { 9 } else { 13 }, 0])
                .width(Fill),
                line(DIVIDER)
            ],
        ]
        .spacing(if compact { 10 } else { 22 });
        if self.advanced {
            fields = fields.push(
                column![
                    row![
                        field("线程数", input(Field::Threads, &f.threads, "自动")).width(Fill),
                        field(
                            "每线程迭代次数",
                            input(Field::Iterations, &f.iterations, "512")
                        )
                        .width(Fill),
                    ]
                    .spacing(16),
                    row![
                        field(
                            "起始时间戳（Unix 秒）",
                            input(Field::Timestamp, &f.timestamp, "当前时间")
                        )
                        .width(Fill),
                        field("最大时间范围（秒）", input(Field::Range, &f.range, "自动"))
                            .width(Fill),
                    ]
                    .spacing(16),
                    field(
                        "单次运行时限（秒）",
                        input(Field::Timeout, &f.timeout, "不限")
                    ),
                    check("使用未来时间戳", f.future, Message::Future),
                ]
                .spacing(16),
            );
        }
        fields.into()
    }

    fn summary<'a>(&'a self, job: &'a Job, compact: bool) -> Element<'a, Message> {
        let a = &job.args;
        let device = if self.worker.is_some() || job.completed() {
            let name = a.device.map_or_else(
                || "自动".to_owned(),
                |id| {
                    self.devices
                        .iter()
                        .find(|d| d.id == id)
                        .map_or_else(|| format!("#{id}"), ToString::to_string)
                },
            );
            detail("OpenCL 设备", name)
        } else {
            field("OpenCL 设备", self.device_picker(a.device))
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
            heading(Icon::Settings, "任务设置"),
            row![
                detail("指纹模式", a.pattern.as_deref().unwrap_or_default()),
                container(detail("密钥算法", a.cipher_suite)).width(136)
            ]
            .spacing(16),
            detail("用户 ID", &a.user_id),
            device,
            row![
                detail("起始时间戳", a.start_timestamp.unwrap_or_default()),
                detail("时间范围", format!("{direction} · {range}")),
            ]
            .spacing(16),
            row![
                detail("线程数 / 迭代次数", format!("{threads} / {}", a.iteration)),
                detail("单次运行时限", timeout),
            ]
            .spacing(16),
            detail(
                "生成模式",
                if a.oneshot {
                    "生成一把后停止"
                } else {
                    "持续生成"
                }
            ),
            detail("输出目录", a.output.as_ref().unwrap().display()),
            line(DIVIDER),
        ]
        .spacing(if compact { 10 } else { 16 });
        if let Some(fp) = &job.progress.last_fingerprint {
            details = details.push(
                column![
                    row![
                        label("最近生成的主密钥指纹"),
                        space().width(Fill),
                        copy_button("复制指纹", fp.clone()),
                    ]
                    .align_y(Center),
                    text(fp)
                        .font(NUMBERS)
                        .size(15)
                        .color(BLUE_DARK)
                        .wrapping(text::Wrapping::Glyph),
                ]
                .spacing(4),
            );
        } else {
            details = details.push(label("私钥将保存在输出目录中，文件名以 -sec.asc 结尾。"));
        }
        details.into()
    }

    fn header(&self) -> Element<'_, Message> {
        let idle = self.worker.is_none();
        let nav = |title: &'static str, icon: Icon, action: Option<Message>| {
            let color = if action.is_some() {
                SURFACE
            } else {
                color!(0x8d8d8d)
            };
            button(
                row![icon.view(18, color), text(title).size(14)]
                    .spacing(9)
                    .align_y(Center),
            )
            .style(style::navigation)
            .padding([15, 20])
            .on_press_maybe(action)
        };
        container(
            row![
                container(Icon::Key.view(26, Color::WHITE))
                    .center(48)
                    .style(|_| container::background(BLUE)),
                space().width(16),
                text("Vanity GPG").font(BOLD).size(18).color(Color::WHITE),
                space().width(16),
                container(space())
                    .width(1)
                    .height(20)
                    .style(|_| container::background(SECONDARY)),
                space().width(16),
                text("OpenPGP 密钥生成器").size(14).color(color!(0xc6c6c6)),
                space().width(Fill),
                nav(
                    "新建任务",
                    Icon::Add,
                    (idle && self.job.is_some()).then_some(Message::New)
                ),
                nav("打开任务", Icon::Folder, idle.then_some(Message::Open)),
            ]
            .align_y(Center),
        )
        .width(Fill)
        .height(48)
        .style(|_| container::background(INK))
        .into()
    }

    fn storage(&self, compact: bool) -> Element<'_, Message> {
        let mut title = row![
            Icon::Save.view(18, BLUE),
            text("任务存档").size(16).font(BOLD),
        ]
        .align_y(Center)
        .spacing(10);
        if compact && self.worker.is_some() {
            title = title.push(label("约每 10 秒保存"));
        }
        let mut body = column![].spacing(if compact { 4 } else { 8 });
        if let Some(path) = self.job.as_ref().and_then(|j| j.path.as_ref()) {
            title = title
                .push(space().width(Fill))
                .push(copy_button("复制路径", path.display().to_string()));
            let filename = path.file_name().unwrap_or_default().to_string_lossy();
            body = body.push(text(filename).size(14).wrapping(text::Wrapping::Glyph));
            if let Some(dir) = path.parent() {
                body = body.push(
                    text(dir.display().to_string())
                        .size(13)
                        .color(SECONDARY)
                        .wrapping(text::Wrapping::Glyph),
                );
            }
            if !compact && self.worker.is_some() {
                body = body.push(label(
                    "约每 10 秒自动保存，暂停或关闭时会等已提交的批次结束。",
                ));
            }
        } else {
            body = body.push(label(
                "进度约每 10 秒自动保存到输出目录。\n点击「打开任务」选择 JSON 存档即可继续。",
            ));
        }
        container(column![title, body].spacing(if compact { 4 } else { 8 }))
            .width(Fill)
            .padding(if compact { [6, 16] } else { [16, 24] })
            .style(|_| container::background(Color::WHITE))
            .into()
    }

    fn action(&self) -> Element<'_, Message> {
        let (title, icon, action) = if let Some(worker) = &self.worker {
            if worker.pause.load(Ordering::Relaxed) {
                ("等待已提交的批次结束…", Icon::Save, None)
            } else {
                ("暂停并保存", Icon::Pause, Some(Message::Pause))
            }
        } else if self.job.as_ref().is_some_and(Job::completed) {
            ("新建任务", Icon::Add, Some(Message::New))
        } else {
            let title = if self.job.is_none() {
                "开始生成"
            } else {
                "继续任务"
            };
            (
                title,
                Icon::Arrow,
                (!self.devices.is_empty()).then_some(Message::Start),
            )
        };
        let color = if action.is_some() {
            Color::WHITE
        } else {
            SECONDARY
        };
        button(
            row![
                text(title).size(16),
                space().width(Fill),
                icon.view(20, color)
            ]
            .align_y(Center),
        )
        .padding([16, 20])
        .width(Fill)
        .style(style::primary)
        .on_press_maybe(action)
        .into()
    }

    pub(super) fn view(&self) -> Element<'_, Message> {
        responsive(|size| self.layout(size)).into()
    }

    fn layout(&self, size: Size) -> Element<'_, Message> {
        let compact = size.height < 660.;
        let gap = if compact { 10 } else { 16 };
        let pad = if compact { [12, 16] } else { [24, 24] };
        let left = match &self.job {
            None => self.editor(size.height, compact),
            Some(job) => self.summary(job, compact),
        };
        let overview = column![
            self.dashboard(compact),
            container(space())
                .width(Fill)
                .height(gap)
                .style(|_| container::background(SURFACE)),
            self.storage(compact),
        ];
        let mut right =
            column![container(scroller(overview)).style(|_| container::background(Color::WHITE)),]
                .spacing(gap)
                .width(FillPortion(9));

        if let Some(msg) = self.error.as_ref().or(self.device_error.as_ref()) {
            let alert = container(scrollable(
                text(msg)
                    .size(14)
                    .color(INK)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ))
            .padding(12)
            .max_height(88)
            .width(Fill)
            .style(|_| container::background(color!(0xfff1f1)));
            right = right.push(
                container(alert)
                    .padding(padding::left(4))
                    .style(|_| container::background(RED)),
            );
        }

        let body = row![
            container(scroller(container(left).padding(pad)).id("settings"))
                .style(|_| container::background(Color::WHITE))
                .width(FillPortion(11)),
            right.push(self.action()),
        ]
        .spacing(16)
        .height(Fill);
        column![
            self.header(),
            container(container(body).max_width(1200).max_height(640))
                .center(Fill)
                .padding(pad)
        ]
        .into()
    }
}
