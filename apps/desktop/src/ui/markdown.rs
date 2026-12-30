//! Safe, zero-dependency Markdown renderer for GitHub release notes.
//! Remote images are never fetched and links are rendered as plain styled labels.
use super::*;
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AlertKind {
    Note,
    Tip,
    Important,
    Warning,
    Caution,
}

impl AlertKind {
    fn parse(line: &str) -> Option<Self> {
        match line.trim() {
            "[!NOTE]" => Some(Self::Note),
            "[!TIP]" => Some(Self::Tip),
            "[!IMPORTANT]" => Some(Self::Important),
            "[!WARNING]" => Some(Self::Warning),
            "[!CAUTION]" => Some(Self::Caution),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Note => "说明",
            Self::Tip => "提示",
            Self::Important => "重要",
            Self::Warning => "注意",
            Self::Caution => "警示",
        }
    }

    fn color(self, c: Colors) -> u32 {
        match self {
            Self::Note => c.blue,
            Self::Tip => c.good,
            Self::Important => c.violet,
            Self::Warning => c.warn,
            Self::Caution => c.bad,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Block {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph(String),
    ListItem {
        ordered: Option<u32>,
        indent: usize,
        text: String,
    },
    Quote {
        alert: Option<AlertKind>,
        lines: Vec<String>,
    },
    CodeBlock {
        lang: String,
        lines: Vec<String>,
    },
    Rule,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct InlineStyle {
    pub(super) bold: bool,
    pub(super) italic: bool,
    pub(super) strike: bool,
    pub(super) code: bool,
    pub(super) link: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct InlineSpan {
    pub(super) range: Range<usize>,
    pub(super) style: InlineStyle,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct InlineDoc {
    pub(super) text: String,
    pub(super) spans: Vec<InlineSpan>,
}

impl InlineDoc {
    fn new() -> Self {
        Self {
            text: String::new(),
            spans: Vec::new(),
        }
    }

    fn push_str(&mut self, segment: &str, style: InlineStyle) {
        if segment.is_empty() {
            return;
        }
        let start = self.text.len();
        self.text.push_str(segment);
        let end = self.text.len();
        if style == InlineStyle::default() {
            return;
        }
        if let Some(last) = self.spans.last_mut()
            && last.range.end == start
            && last.style == style
        {
            last.range.end = end;
        } else {
            self.spans.push(InlineSpan {
                range: start..end,
                style,
            });
        }
    }

    fn push_char(&mut self, ch: char, style: InlineStyle) {
        let mut buf = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut buf), style);
    }
}

fn is_rule(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let mut chars = trimmed.chars().filter(|c| !c.is_whitespace());
    let Some(marker) = chars.next() else {
        return false;
    };
    if !matches!(marker, '-' | '*' | '_') {
        return false;
    }
    let count = 1 + chars.clone().take_while(|&c| c == marker).count();
    count >= 3 && chars.all(|c| c == marker)
}

fn parse_heading(trimmed: &str) -> Option<(u8, String)> {
    let level = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = trimmed.get(level..)?;
    if !rest.starts_with(' ') && !rest.is_empty() {
        return None;
    }
    let text = rest.trim().trim_end_matches('#').trim_end();
    if text.is_empty() {
        return None;
    }
    Some((level.min(4) as u8, text.to_owned()))
}

fn parse_list_item(raw: &str) -> Option<(Option<u32>, usize, String)> {
    let lead = raw.bytes().take_while(|&b| b == b' ').count();
    let indent = (lead / 2).min(2);
    let trimmed = raw.get(lead..)?.trim_end();
    for marker in ["- ", "* ", "+ "] {
        if let Some(rest) = trimmed.strip_prefix(marker) {
            return Some((None, indent, rest.trim().to_owned()));
        }
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if (1..=6).contains(&digits) {
        let after = trimmed.get(digits..)?;
        if let Some(rest) = after
            .strip_prefix(". ")
            .or_else(|| after.strip_prefix(") "))
            && let Ok(num) = trimmed[..digits].parse::<u32>()
        {
            return Some((Some(num), indent, rest.trim().to_owned()));
        }
    }
    None
}

fn parse_quote_line(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix('>') {
        Some(rest.strip_prefix(' ').unwrap_or(rest).trim_end())
    } else {
        None
    }
}

pub(super) fn parse_blocks(source: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut paragraph: Vec<String> = Vec::new();
    let mut quote_lines: Vec<String> = Vec::new();
    let mut code_block: Option<(String, Vec<String>)> = None;

    let flush_paragraph = |blocks: &mut Vec<Block>, paragraph: &mut Vec<String>| {
        if !paragraph.is_empty() {
            blocks.push(Block::Paragraph(paragraph.join(" ")));
            paragraph.clear();
        }
    };
    let flush_quote = |blocks: &mut Vec<Block>, quote_lines: &mut Vec<String>| {
        if quote_lines.is_empty() {
            return;
        }
        let alert = AlertKind::parse(&quote_lines[0]);
        let lines = if alert.is_some() {
            quote_lines.drain(1..).collect()
        } else {
            std::mem::take(quote_lines)
        };
        quote_lines.clear();
        if alert.is_some() || lines.iter().any(|l| !l.trim().is_empty()) {
            blocks.push(Block::Quote { alert, lines });
        }
    };

    for raw in source.lines() {
        let trimmed = raw.trim();
        if let Some((lang, mut lines)) = code_block.take() {
            if trimmed.starts_with("```") {
                blocks.push(Block::CodeBlock { lang, lines });
            } else {
                lines.push(raw.to_owned());
                code_block = Some((lang, lines));
            }
            continue;
        }

        if let Some(after_fence) = trimmed.strip_prefix("```") {
            flush_paragraph(&mut blocks, &mut paragraph);
            flush_quote(&mut blocks, &mut quote_lines);
            code_block = Some((after_fence.trim().to_owned(), Vec::new()));
            continue;
        }

        if let Some(quoted) = parse_quote_line(trimmed) {
            flush_paragraph(&mut blocks, &mut paragraph);
            quote_lines.push(quoted.to_owned());
            continue;
        }
        flush_quote(&mut blocks, &mut quote_lines);

        if trimmed.is_empty() {
            flush_paragraph(&mut blocks, &mut paragraph);
            continue;
        }
        if is_rule(trimmed) {
            flush_paragraph(&mut blocks, &mut paragraph);
            blocks.push(Block::Rule);
            continue;
        }
        if let Some((level, text)) = parse_heading(trimmed) {
            flush_paragraph(&mut blocks, &mut paragraph);
            blocks.push(Block::Heading { level, text });
            continue;
        }
        if let Some((ordered, indent, text)) = parse_list_item(raw) {
            flush_paragraph(&mut blocks, &mut paragraph);
            blocks.push(Block::ListItem {
                ordered,
                indent,
                text,
            });
            continue;
        }
        paragraph.push(trimmed.to_owned());
    }

    if let Some((lang, lines)) = code_block {
        blocks.push(Block::CodeBlock { lang, lines });
    }
    flush_quote(&mut blocks, &mut quote_lines);
    flush_paragraph(&mut blocks, &mut paragraph);
    blocks
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn find_closing_delim(s: &str, delim: &str, require_boundary: bool) -> Option<usize> {
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += s[i..].chars().next().map_or(1, char::len_utf8);
            if i < bytes.len() {
                i += s[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if bytes[i] == b'`'
            && let Some(end) = s[i + 1..].find('`')
        {
            i += 1 + end + 1;
            continue;
        }
        if s[i..].starts_with(delim) && i > 0 {
            let prev = s[..i].chars().next_back();
            let after = s[i + delim.len()..].chars().next();
            let not_same = if delim.len() == 1 {
                prev != delim.chars().next() && after != delim.chars().next()
            } else {
                true
            };
            let boundary_ok = !require_boundary || !after.is_some_and(is_word_char);
            if not_same && boundary_ok && !prev.is_some_and(char::is_whitespace) {
                return Some(i);
            }
        }
        i += s[i..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

fn parse_link_or_image(s: &str, image: bool) -> Option<(&str, usize)> {
    let start = if image {
        s.strip_prefix("![")?
    } else {
        s.strip_prefix('[')?
    };
    let mut depth = 1usize;
    let mut label_end = None;
    let mut i = 0;
    while i < start.len() {
        let ch = start[i..].chars().next()?;
        match ch {
            '\\' => {
                i += ch.len_utf8();
                if let Some(next) = start[i..].chars().next() {
                    i += next.len_utf8();
                    continue;
                }
            }
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    label_end = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    let label_end = label_end?;
    let label = &start[..label_end];
    let after_label = &start[label_end + 1..];
    let url_part = after_label.strip_prefix('(')?;
    let url_end = url_part.find(')')?;
    let consumed = (if image { 2 } else { 1 }) + label_end + 1 + 1 + url_end + 1;
    Some((label, consumed))
}

fn parse_inline_into(input: &str, style: InlineStyle, out: &mut InlineDoc) {
    let mut rest = input;
    let mut prev_char: Option<char> = None;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('\\')
            && let Some(ch) = after.chars().next()
            && ch.is_ascii_punctuation()
        {
            out.push_char(ch, style);
            prev_char = Some(ch);
            rest = &after[ch.len_utf8()..];
            continue;
        }
        if let Some(after) = rest.strip_prefix('`')
            && let Some(end) = after.find('`')
            && end > 0
        {
            let mut code_style = style;
            code_style.code = true;
            out.push_str(&after[..end], code_style);
            prev_char = Some('`');
            rest = &after[end + 1..];
            continue;
        }
        if rest.starts_with("![")
            && let Some((alt, consumed)) = parse_link_or_image(rest, true)
        {
            if !alt.is_empty() {
                parse_inline_into(alt, style, out);
                prev_char = alt.chars().next_back();
            }
            rest = &rest[consumed..];
            continue;
        }
        if rest.starts_with('[')
            && let Some((label, consumed)) = parse_link_or_image(rest, false)
        {
            let mut link_style = style;
            link_style.link = true;
            parse_inline_into(label, link_style, out);
            prev_char = label.chars().next_back();
            rest = &rest[consumed..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("~~")
            && !after.starts_with(char::is_whitespace)
            && let Some(end) = find_closing_delim(after, "~~", false)
        {
            let mut next = style;
            next.strike = true;
            parse_inline_into(&after[..end], next, out);
            prev_char = Some('~');
            rest = &after[end + 2..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("**")
            && !after.starts_with(char::is_whitespace)
            && let Some(end) = find_closing_delim(after, "**", false)
        {
            let mut next = style;
            next.bold = true;
            parse_inline_into(&after[..end], next, out);
            prev_char = Some('*');
            rest = &after[end + 2..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("__")
            && !prev_char.is_some_and(is_word_char)
            && !after.starts_with(char::is_whitespace)
            && let Some(end) = find_closing_delim(after, "__", true)
        {
            let mut next = style;
            next.bold = true;
            parse_inline_into(&after[..end], next, out);
            prev_char = Some('_');
            rest = &after[end + 2..];
            continue;
        }
        if let Some(after) = rest.strip_prefix('*')
            && !after.starts_with('*')
            && !after.starts_with(char::is_whitespace)
            && let Some(end) = find_closing_delim(after, "*", false)
        {
            let mut next = style;
            next.italic = true;
            parse_inline_into(&after[..end], next, out);
            prev_char = Some('*');
            rest = &after[end + 1..];
            continue;
        }
        if let Some(after) = rest.strip_prefix('_')
            && !prev_char.is_some_and(is_word_char)
            && !after.starts_with('_')
            && !after.starts_with(char::is_whitespace)
            && let Some(end) = find_closing_delim(after, "_", true)
        {
            let mut next = style;
            next.italic = true;
            parse_inline_into(&after[..end], next, out);
            prev_char = Some('_');
            rest = &after[end + 1..];
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push_char(ch, style);
        prev_char = Some(ch);
        rest = &rest[ch.len_utf8()..];
    }
}

pub(super) fn parse_inline(input: &str) -> InlineDoc {
    let mut out = InlineDoc::new();
    parse_inline_into(input, InlineStyle::default(), &mut out);
    out
}

fn styled_inline(source: &str, c: Colors) -> StyledText {
    let doc = parse_inline(source);
    let mut highlights = Vec::with_capacity(doc.spans.len());
    let mut fonts = Vec::new();
    let mono = SharedString::from(mono_font());
    for span in doc.spans {
        let mut style = HighlightStyle::default();
        if span.style.bold {
            style.font_weight = Some(FontWeight::SEMIBOLD);
            style.color = Some(rgb(c.ink).into());
        }
        if span.style.italic {
            style.font_style = Some(FontStyle::Italic);
        }
        if span.style.strike {
            style.color = Some(rgb(c.muted).into());
            style.strikethrough = Some(StrikethroughStyle {
                thickness: px(1.),
                color: Some(rgb(c.muted).into()),
            });
        }
        if span.style.link && !span.style.code {
            style.color = Some(rgb(c.cyan).into());
        }
        if span.style.code {
            style.color = Some(rgb(c.cyan).into());
            style.background_color =
                Some(theme::rgba_hex(c.cyan, if c.dark { 0x22 } else { 0x16 }).into());
            fonts.push((span.range.clone(), mono.clone()));
        }
        highlights.push((span.range, style));
    }
    let text = StyledText::new(doc.text).with_highlights(highlights);
    if fonts.is_empty() {
        text
    } else {
        text.with_font_family_overrides(fonts)
    }
}

pub(super) fn render(source: &str, c: Colors) -> Div {
    let mut root = col().w_full().gap(px(7.));
    for block in parse_blocks(source) {
        match block {
            Block::Heading { level, text } => {
                let (size, accent, mt) = match level {
                    1 => (15., c.ink, 4.),
                    2 => (14., c.ink, 4.),
                    _ => (13., c.cyan, 2.),
                };
                let doc = parse_inline(&text);
                root = root.child(
                    row()
                        .w_full()
                        .mt(px(mt))
                        .gap(px(7.))
                        .child(
                            div()
                                .flex_none()
                                .w(px(2.5))
                                .h(px(size))
                                .rounded_full()
                                .bg(rgb(if level <= 2 { c.blue } else { accent })),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(size))
                                .line_height(px(size + 6.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(c.ink))
                                .child(doc.text),
                        ),
                );
            }
            Block::Paragraph(body) => {
                root = root.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(12.5))
                        .line_height(px(19.5))
                        .text_color(rgb(c.ink))
                        .child(styled_inline(&body, c)),
                );
            }
            Block::ListItem {
                ordered,
                indent,
                text,
            } => {
                let marker = match ordered {
                    Some(n) => div()
                        .flex_none()
                        .min_w(px(18.))
                        .text_size(px(12.))
                        .line_height(px(19.5))
                        .font_family(mono_font())
                        .text_color(rgb(c.sub))
                        .child(format!("{n}.")),
                    None => div()
                        .flex_none()
                        .w(px(12.))
                        .pt(px(7.))
                        .flex()
                        .justify_center()
                        .child(
                            div()
                                .size(px(if indent == 0 { 4.5 } else { 4. }))
                                .rounded_full()
                                .when(indent == 0, |d| d.bg(rgb(c.cyan)))
                                .when(indent > 0, |d| d.border_1().border_color(rgb(c.sub))),
                        ),
                };
                root = root.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_start()
                        .pl(px(indent as f32 * 16.))
                        .gap(px(6.))
                        .child(marker)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.5))
                                .line_height(px(19.5))
                                .text_color(rgb(c.ink))
                                .child(styled_inline(&text, c)),
                        ),
                );
            }
            Block::Quote { alert, lines } => {
                let accent = alert.map_or(c.border_glow, |kind| kind.color(c));
                let bg = alert.map_or(c.card, |kind| c.soft(kind.color(c)));
                let mut content = col().flex_1().min_w_0().gap(px(4.));
                if let Some(kind) = alert {
                    content = content.child(title(kind.label(), 11.5, accent));
                }
                for line_text in lines.into_iter().filter(|l| !l.trim().is_empty()) {
                    content = content.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_size(px(12.))
                            .line_height(px(18.5))
                            .text_color(rgb(if alert.is_some() { c.ink } else { c.sub }))
                            .child(styled_inline(&line_text, c)),
                    );
                }
                root = root.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_stretch()
                        .rounded(px(8.))
                        .overflow_hidden()
                        .bg(rgb(bg))
                        .border_1()
                        .border_color(rgb(if alert.is_some() {
                            c.edge(accent)
                        } else {
                            c.line
                        }))
                        .child(div().flex_none().w(px(3.)).bg(rgb(accent)))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .px(px(11.))
                                .py(px(8.))
                                .child(content),
                        ),
                );
            }
            Block::CodeBlock { lang, lines } => {
                let code = if lines.is_empty() {
                    String::new()
                } else {
                    lines.join("\n")
                };
                let mut block = col()
                    .w_full()
                    .gap(px(4.))
                    .px(px(11.))
                    .py(px(9.))
                    .rounded(px(8.))
                    .bg(rgb(c.base))
                    .border_1()
                    .border_color(rgb(c.line));
                if !lang.is_empty() {
                    block = block.child(
                        text(lang, 10.5, c.muted)
                            .font_family(mono_font())
                            .font_weight(FontWeight::MEDIUM),
                    );
                }
                root = root.child(
                    block.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .font_family(mono_font())
                            .text_size(px(11.5))
                            .line_height(px(17.5))
                            .text_color(rgb(c.ink))
                            .child(code),
                    ),
                );
            }
            Block::Rule => {
                root = root.child(div().w_full().h(px(1.)).my(px(2.)).bg(rgb(c.line)));
            }
        }
    }
    root
}

#[cfg(test)]
mod tests {
    use super::{AlertKind, Block, parse_blocks, parse_inline};

    #[test]
    fn parses_headings_lists_alerts_rules_and_code_blocks() {
        let src = "## 标题\n\n第一段\n续行\n\n- 一项\n  - 子项\n2. 编号\n\n> [!WARNING]\n> 小心 `config.toml`\n\n---\n\n```sh\necho hi\n```";
        let blocks = parse_blocks(src);
        assert_eq!(
            blocks,
            vec![
                Block::Heading {
                    level: 2,
                    text: "标题".into()
                },
                Block::Paragraph("第一段 续行".into()),
                Block::ListItem {
                    ordered: None,
                    indent: 0,
                    text: "一项".into()
                },
                Block::ListItem {
                    ordered: None,
                    indent: 1,
                    text: "子项".into()
                },
                Block::ListItem {
                    ordered: Some(2),
                    indent: 0,
                    text: "编号".into()
                },
                Block::Quote {
                    alert: Some(AlertKind::Warning),
                    lines: vec!["小心 `config.toml`".into()],
                },
                Block::Rule,
                Block::CodeBlock {
                    lang: "sh".into(),
                    lines: vec!["echo hi".into()],
                },
            ]
        );
    }

    #[test]
    fn parses_inline_styles_and_sanitizes_links_and_images() {
        let doc = parse_inline(
            "更新 **中文加粗**、`snake_case_id`、*斜体*、~~旧内容~~、![封面](https://evil.test/a.png)[发布说明](https://example.test) 与 \\*字面*",
        );
        assert!(!doc.text.contains("https://"));
        assert!(!doc.text.contains("**"));
        assert!(doc.text.contains("snake_case_id"));
        assert!(doc.text.contains("封面"));
        assert!(doc.text.contains("发布说明"));
        assert!(doc.text.contains("*字面*"));
        let mut cursor = 0;
        for span in &doc.spans {
            assert!(doc.text.is_char_boundary(span.range.start));
            assert!(doc.text.is_char_boundary(span.range.end));
            assert!(span.range.start >= cursor && span.range.start < span.range.end);
            cursor = span.range.end;
        }
        assert!(
            doc.spans
                .iter()
                .any(|s| s.style.bold && &doc.text[s.range.clone()] == "中文加粗")
        );
        assert!(
            doc.spans
                .iter()
                .any(|s| s.style.code && &doc.text[s.range.clone()] == "snake_case_id")
        );
        assert!(
            doc.spans
                .iter()
                .any(|s| s.style.italic && &doc.text[s.range.clone()] == "斜体")
        );
        assert!(
            doc.spans
                .iter()
                .any(|s| s.style.strike && &doc.text[s.range.clone()] == "旧内容")
        );
        assert!(
            doc.spans
                .iter()
                .any(|s| s.style.link && &doc.text[s.range.clone()] == "发布说明")
        );
    }

    #[test]
    fn handles_unclosed_delimiters_and_snake_case_without_panicking() {
        let doc = parse_inline("未闭合 **bold 与 `code 和 foo_bar_baz");
        assert_eq!(doc.text, "未闭合 **bold 与 `code 和 foo_bar_baz");
        assert!(doc.spans.is_empty());
    }
}
