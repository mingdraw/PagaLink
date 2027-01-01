use super::*;
use crate::backend::transfer::{ExportItem, Plan, Request, Response, Scope, export_items};
use std::path::PathBuf;

pub(super) struct Dialog {
    id: Uuid,
    focus: FocusHandle,
    previous: Option<FocusHandle>,
    export: bool,
    include_passwords: bool,
    scope: Scope,
    checked: HashSet<ExportItem>,
    path: Option<PathBuf>,
    password: Entity<InputState>,
    confirm: Entity<InputState>,
    busy: bool,
    error: Option<String>,
    plan: Option<Box<Plan>>,
}

impl Dialog {
    fn selected(&self, config: &Settings) -> HashSet<ExportItem> {
        export_items(config, self.scope)
            .map(|(item, _)| item)
            .filter(|item| self.checked.contains(item))
            .collect()
    }

    fn checklist(&self, config: &Settings, c: Colors, cx: &mut Ui) -> Div {
        let items = export_items(config, self.scope).collect::<Vec<_>>();
        if items.is_empty() {
            return subtitle("当前范围没有可导出的配置", c);
        }
        let count = items
            .iter()
            .filter(|(item, _)| self.checked.contains(item))
            .count();
        let all = count == items.len();
        let header = row()
            .justify_between()
            .child(title(format!("已选 {count} / {}", items.len()), 13., c.ink))
            .child(btn(
                cx,
                c,
                "transfer-select-all",
                "",
                if all { "取消全选" } else { "全选" },
                Style::Link,
                move |s, _, _| {
                    let view = s.client.view();
                    if let Some(d) = &mut s.transfer {
                        for (item, _) in export_items(&view.config, d.scope) {
                            if all {
                                d.checked.remove(&item);
                            } else {
                                d.checked.insert(item);
                            }
                        }
                        d.error = None;
                    }
                },
            ));
        let list = col()
            .id("transfer-items")
            .gap(px(2.))
            .max_h(px(134.))
            .overflow_y_scroll()
            .bg(rgb(c.surface_alt))
            .p(px(4.))
            .rounded(px(8.));
        #[cfg(test)]
        let list = gpui_kit::test::TestSupportExt::test_support(list);
        let mut list = list;
        for (item, profile) in items {
            let (id, name, kind) = match profile {
                Some(p) => (
                    format!("transfer-item-{}", p.id),
                    p.alias.as_str(),
                    if p.protocol.is_egress() {
                        "流量出口"
                    } else {
                        p.protocol.label()
                    },
                ),
                None => (
                    "transfer-shared-egress".into(),
                    "共享分组和出口规则",
                    "流量出口",
                ),
            };
            let checked = self.checked.contains(&item);
            let choice = row().id(SharedString::from(id));
            #[cfg(test)]
            let choice = gpui_kit::test::TestSupportExt::test_support(choice);
            list = list.child(
                choice
                    .role(Role::Button)
                    .aria_label(format!(
                        "{} {kind} {name}",
                        if checked { "取消选择" } else { "选择" }
                    ))
                    .cursor_pointer()
                    .rounded(px(6.))
                    .hover(move |s| s.bg(rgb(c.tint)))
                    .flex_none()
                    .h(px(30.))
                    .px(px(8.))
                    .child(icon(
                        if checked { "square-check" } else { "square" },
                        16.,
                        if checked { c.blue } else { c.sub },
                    ))
                    .child(
                        text(name.to_owned(), 13., c.ink)
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(subtitle(kind, c))
                    .on_click(cx.listener(move |s, _, _, cx| {
                        if let Some(d) = &mut s.transfer {
                            if !d.checked.insert(item) {
                                d.checked.remove(&item);
                            }
                            d.error = None;
                            cx.notify();
                        }
                    })),
            );
        }
        col().gap(px(3.)).child(header).child(list)
    }
}

impl Dashboard {
    pub(super) fn transfer_card(&self, v: &View, c: Colors, cx: &mut Ui) -> Div {
        let style = if v.temporary || self.pending.is_some() {
            Style::Disabled
        } else {
            Style::Normal
        };
        card(c).child(
            row()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap(px(3.))
                        .child(title("配置迁移", 15., c.ink))
                        .child(subtitle(
                            if v.temporary {
                                "临时模式下无法导入或导出配置。"
                            } else {
                                "用加密文件迁移 VPN、手动路由和流量出口。"
                            },
                            c,
                        )),
                )
                .child(btn(
                    cx,
                    c,
                    "import-config",
                    "folder-open",
                    "导入配置",
                    style,
                    |s, w, cx| s.open_transfer(false, w, cx),
                ))
                .child(btn(
                    cx,
                    c,
                    "export-config",
                    "download",
                    "导出配置",
                    style,
                    |s, w, cx| s.open_transfer(true, w, cx),
                )),
        )
    }

    pub(crate) fn open_transfer(&mut self, export: bool, w: &mut Window, cx: &mut Ui) {
        let previous = w.focused(cx);
        let focus = cx.focus_handle();
        w.focus(&focus, cx);
        self.transfer = Some(Dialog {
            id: Uuid::new_v4(),
            focus,
            previous,
            export,
            include_passwords: false,
            scope: Scope::All,
            checked: if export {
                export_items(&self.client.view().config, Scope::All)
                    .map(|(item, _)| item)
                    .collect()
            } else {
                HashSet::new()
            },
            path: None,
            busy: false,
            error: None,
            plan: None,
            password: field(
                w,
                cx,
                if export {
                    "至少 8 个字符"
                } else {
                    "输入导出时设置的密码"
                },
                "",
                true,
            ),
            confirm: field(w, cx, "再次输入文件密码", "", true),
        });
    }

    fn close_transfer(&mut self, w: &mut Window, cx: &mut Ui) {
        if self.transfer.as_ref().is_some_and(|t| t.busy) {
            return;
        }
        if let Some(dialog) = self.transfer.take()
            && let Some(prev) = dialog.previous
        {
            w.focus(&prev, cx);
        }
        cx.notify();
    }

    fn choose_config_file(&mut self, w: &mut Window, cx: &mut Ui) {
        let Some(dialog) = &mut self.transfer else {
            return;
        };
        let id = dialog.id;
        let export = dialog.export;
        dialog.busy = true;
        dialog.error = None;
        cx.spawn_in(w, async move |this, cx| {
            let path = if export {
                let directory = std::env::home_dir().unwrap_or_default();
                let name = format!(
                    "PagaLink-{}.pagalink",
                    profiles::local_time(Some(now()), "%Y%m%d-%H%M%S")
                );
                let Ok(rx) = cx.update(|_, cx| cx.prompt_for_new_path(&directory, Some(&name)))
                else {
                    return;
                };
                rx.await
            } else {
                let Ok(rx) = cx.update(|_, cx| {
                    cx.prompt_for_paths(PathPromptOptions {
                        files: true,
                        directories: false,
                        multiple: false,
                        prompt: Some("选择配置文件".into()),
                    })
                }) else {
                    return;
                };
                rx.await
                    .map(|res| res.map(|paths| paths.and_then(|mut list| list.pop())))
            };
            let _ = this.update_in(cx, |s, w, cx| {
                if let Some(d) = s.transfer.as_mut().filter(|d| d.id == id) {
                    d.busy = false;
                    match path {
                        Ok(Ok(Some(path))) => {
                            d.path = Some(path);
                            d.password.update(cx, |input, cx| input.focus(w, cx));
                        }
                        Ok(Ok(None)) => (),
                        _ => d.error = Some("无法打开系统文件选择器".into()),
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn submit_transfer(&mut self, w: &mut Window, cx: &mut Ui) {
        let Some(d) = self.transfer.as_mut().filter(|d| !d.busy) else {
            return;
        };
        let view = self.client.view();
        let export = d.export.then(|| d.selected(&view.config));
        if export.as_ref().is_some_and(HashSet::is_empty) {
            d.error = Some("请至少勾选一项配置".into());
            return;
        }
        let Some(path) = d.path.clone() else {
            d.error = Some(
                if d.export {
                    "请先选择保存位置"
                } else {
                    "请先选择配置文件"
                }
                .into(),
            );
            return;
        };
        let command = if let Some(plan) = d.plan.take() {
            let refresh = plan.additions().iter().any(|p| p.protocol.is_egress());
            let message = if refresh {
                "已导入配置，请在「编辑订阅」中拉取并保存后启用出口"
            } else {
                "配置已导入"
            };
            (Action::ImportConfig(plan), None, message)
        } else {
            let password = Secret::new(d.password.read(cx).value().to_string());
            if password.expose().is_empty()
                || d.export && password.expose().trim().chars().count() < 8
            {
                d.error = Some(
                    if d.export {
                        pagalink_platform::backup::PASSWORD_HINT
                    } else {
                        "请输入文件密码"
                    }
                    .into(),
                );
                return;
            }
            if d.export && !password.matches(d.confirm.read(cx).value().as_bytes()) {
                d.error = Some("两次输入的文件密码不一致".into());
                return;
            }
            let request = Request {
                export,
                include_passwords: d.include_passwords && d.scope != Scope::Egress,
                scope: d.scope,
                path,
                password,
            };
            let (tx, rx) = async_channel::bounded(1);
            (Action::ConfigFile(request, tx), Some(rx), "配置已导出")
        };
        let (action, reply, message) = command;
        let id = d.id;
        d.busy = true;
        d.error = None;
        let client = self.client.clone();
        cx.spawn_in(w, async move |this, cx| {
            let result = if let Some(rx) = reply {
                match client.send(action) {
                    Ok(()) => rx
                        .recv()
                        .await
                        .unwrap_or_else(|_| Err("读取或写入配置已取消".into()))
                        .map(Some),
                    Err(error) => Err(error.to_string()),
                }
            } else {
                client
                    .dispatch(action)
                    .await
                    .map(|_| None)
                    .map_err(|e| e.to_string())
            };
            let _ = this.update_in(cx, |s, w, cx| {
                let Some(d) = s.transfer.as_mut().filter(|d| d.id == id) else {
                    return;
                };
                d.busy = false;
                match result {
                    Err(error) => d.error = Some(error),
                    Ok(Some(Response::Preview(plan))) => {
                        d.password
                            .update(cx, |input, cx| input.set_value("", w, cx));
                        d.plan = Some(plan);
                        w.focus(&d.focus, cx);
                    }
                    Ok(result) => {
                        let text = if let Some(Response::Exported(counts)) = result {
                            format!("{message}，{counts}")
                        } else {
                            message.to_owned()
                        };
                        s.close_transfer(w, cx);
                        s.toast = Some((Instant::now(), text));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn transfer_overlay(&self, c: Colors, cx: &mut Ui) -> Option<AnyElement> {
        let d = self.transfer.as_ref()?;
        let heading = if d.plan.is_some() {
            "确认导入"
        } else if d.export {
            "导出配置"
        } else {
            "导入配置"
        };
        let mut header = row()
            .flex_none()
            .child(mark("lock", c.cyan, c.tint))
            .child(title(heading, 18., c.ink).flex_1());
        let mut panel = col().gap(px(12.));
        let frame = col()
            .id("config-transfer-panel")
            .w(px(514.))
            .max_w(relative(0.92))
            .max_h(relative(0.95))
            .p(px(20.))
            .gap(px(12.))
            .rounded(px(14.))
            .bg(rgb(c.card))
            .border_1()
            .border_color(rgb(c.border_glow))
            .shadow(c.card_shadow())
            .on_click(|_, _, cx| cx.stop_propagation());
        if let Some(plan) = &d.plan {
            panel = panel.child(title(plan.summary.clone(), 13., c.ink));
            if plan.password_count > 0 {
                panel = panel.child(text(
                    format!("将把 {} 份 VPN 密码存入本机凭据库。", plan.password_count),
                    13.,
                    c.cyan,
                ));
            }
            let supplement = plan.supplements().next().is_some();
            if supplement {
                panel = panel.child(text(
                    "将为下方标记的已有 VPN 补充路由或映射。手动路由可能立即影响选路。",
                    13.,
                    c.warn,
                ));
            }
            if supplement || !plan.additions().is_empty() {
                let mut list = col()
                    .id("import-preview")
                    .max_h(px(134.))
                    .overflow_y_scroll()
                    .bg(rgb(c.surface_alt))
                    .p(px(10.))
                    .rounded(px(8.))
                    .gap(px(6.));
                for (p, existing) in plan
                    .supplements()
                    .map(|p| (p, true))
                    .chain(plan.additions().iter().map(|p| (p, false)))
                {
                    list = list.child(
                        row()
                            .flex_none()
                            .child(profile_icon(p, c))
                            .when(existing, |row| {
                                row.child(badge("补充已有 VPN", c.warn, c.tint))
                            })
                            .child(
                                title(p.alias.clone(), 13., c.ink)
                                    .flex_1()
                                    .min_w_0()
                                    .truncate(),
                            )
                            .child(
                                subtitle(p.gateway.clone(), c)
                                    .max_w(relative(0.53))
                                    .truncate(),
                            ),
                    );
                }
                panel = panel.child(list);
            }
            if plan.skipped > 0 {
                panel = panel.child(text(
                    format!("已跳过 {} 个同名或已存在的 VPN 和订阅。", plan.skipped),
                    13.,
                    c.warn,
                ));
            }
            if plan.missing_links > 0 {
                panel = panel.child(text(
                    format!("有 {} 份订阅需要重新填写链接。", plan.missing_links),
                    13.,
                    c.warn,
                ));
            }
            panel = panel.child(subtitle(
                "保留本机配置和凭据，新规则追加到末尾。固定映射默认停用，订阅需重新拉取并保存。",
                c,
            ));
        } else if !d.busy {
            let scope = segments(
                c,
                cx,
                d.scope,
                &[
                    (Scope::All, "transfer-all", "全部"),
                    (Scope::Vpn, "transfer-vpn", "仅 VPN"),
                    (Scope::Egress, "transfer-egress", "仅流量出口"),
                ],
                |s, scope| {
                    if let Some(dialog) = &mut s.transfer {
                        dialog.scope = scope;
                        dialog.error = None;
                    }
                },
            );
            let path = d
                .path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "未选择文件".into());
            let view = self.client.view();
            let selected = d.selected(&view.config);
            let mut vpn = false;
            let mut egress = selected.contains(&ExportItem::SharedEgress);
            for p in &view.config.profiles {
                if selected.contains(&ExportItem::Profile(p.id)) {
                    if p.protocol.is_egress() {
                        egress = true;
                    } else {
                        vpn = true;
                    }
                }
            }
            let choose = if d.export {
                "保存到…"
            } else {
                "选择文件…"
            };
            let note = match (d.export, vpn, egress) {
                (false, _, _) => {
                    "仅导入可信文件。同一 VPN 会补齐手动路由和固定映射，保留本机修改。仅同名的配置会跳过。"
                }
                (true, true, false) => {
                    "包含所选 VPN 的手动路由、冲突首选和固定映射。请妥善保管文件密码。"
                }
                (true, false, true) => {
                    "包含所选订阅的链接和策略，以及共享分组和出口规则。请妥善保管文件密码。"
                }
                (true, true, true) => {
                    "包含所选 VPN 的手动路由和固定映射、所选出口的订阅链接及共享分组和出口规则。请妥善保管文件密码。"
                }
                (true, false, false) => "勾选要导出的 VPN 或流量出口，可同时选择多项。",
            };
            if d.export {
                header = header.child(scope);
                panel = panel.child(d.checklist(&view.config, c, cx));
            } else {
                panel = panel.child(
                    row()
                        .justify_between()
                        .child(title("导入范围", 14., c.ink))
                        .child(scope),
                );
            }
            if d.export && vpn {
                let enabled = d.include_passwords;
                panel = panel.child(row().child(btn(
                    cx,
                    c,
                    "transfer-passwords",
                    if enabled { "square-check" } else { "square" },
                    "包含已保存的 VPN 密码",
                    if enabled { Style::On } else { Style::Normal },
                    |s, _, _| {
                        if let Some(dialog) = &mut s.transfer {
                            dialog.include_passwords = !dialog.include_passwords;
                        }
                    },
                )));
            }
            let picker = btn(
                cx,
                c,
                "transfer-path",
                "folder-open",
                choose,
                Style::Normal,
                Self::choose_config_file,
            );
            let inputs = col()
                .gap(px(6.))
                .child(title("文件密码", 14., c.ink))
                .child(
                    Input::new(&d.password)
                        .id("transfer-password")
                        .aria_label("文件密码")
                        .mask_toggle(),
                )
                .when(d.export, |e| {
                    e.child(
                        Input::new(&d.confirm)
                            .id("transfer-confirm")
                            .aria_label("确认文件密码")
                            .mask_toggle(),
                    )
                });
            panel = panel
                .child(
                    row()
                        .child(picker)
                        .child(subtitle(path, c).min_w_0().flex_1().truncate()),
                )
                .child(inputs)
                .child(subtitle(note, c));
        }
        let mut panel = frame.child(header).child(
            div()
                .id("transfer-scroll")
                .min_h_0()
                .overflow_y_scroll()
                .child(panel),
        );
        if let Some(error) = &d.error {
            let alert = text(error.clone(), 13., c.bad).id("transfer-error");
            #[cfg(test)]
            let alert = gpui_kit::test::TestSupportExt::test_support(alert);
            panel = panel.child(alert.role(Role::Alert).aria_label(error.clone()));
        }
        let submit = if d.busy {
            "处理中…"
        } else if d.plan.is_some() {
            "确认导入"
        } else if d.export {
            "加密导出"
        } else {
            "预览导入"
        };
        panel = panel.child(
            row()
                .flex_none()
                .justify_end()
                .child(btn(
                    cx,
                    c,
                    "transfer-cancel",
                    "",
                    "取消",
                    if d.busy {
                        Style::Disabled
                    } else {
                        Style::Normal
                    },
                    Self::close_transfer,
                ))
                .child(btn(
                    cx,
                    c,
                    "transfer-submit",
                    "",
                    submit,
                    if d.busy {
                        Style::Disabled
                    } else {
                        Style::Primary
                    },
                    Self::submit_transfer,
                )),
        );
        Some(alert_dialog(
            "config-transfer",
            heading,
            &d.focus,
            panel,
            cx,
            Self::close_transfer,
        ))
    }
}
