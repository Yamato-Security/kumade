// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! Shared terminal presentation; evidence files never contain terminal styling.
use console::{Color, Style, Term};
use indicatif::{HumanCount, ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::{
    fmt::Display,
    io::{self, IsTerminal, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use unicode_width::UnicodeWidthStr;

pub const LOGO: &str = include_str!("../art/logo.txt");
pub const GREEN: Color = Color::TrueColor(0, 255, 0);
pub const ORANGE: Color = Color::TrueColor(255, 165, 0);
pub const RED: Color = Color::TrueColor(255, 0, 0);
pub const WHITE: Color = Color::TrueColor(255, 255, 255);
static BACKGROUND: AtomicBool = AtomicBool::new(false);

/// Set the console mode for this invocation before any acquisition begins.
pub fn set_background(enabled: bool) {
    BACKGROUND.store(enabled, Ordering::Relaxed);
}

pub fn background_enabled() -> bool {
    BACKGROUND.load(Ordering::Relaxed)
}

static PRINTED_HUMAN_OUTPUT: AtomicBool = AtomicBool::new(false);
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);

/// Whether standard output gets terminal colors (off with `NO_COLOR` or when redirected).
pub fn colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && console::colors_enabled()
}

pub fn paint(text: &str, color: Color, enabled: bool) -> String {
    Style::new()
        .for_stdout()
        .fg(color)
        .force_styling(enabled)
        .apply_to(text)
        .to_string()
}

fn safe_text(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn field_line(label: &str, value: &str, color: Color, enabled: bool) -> String {
    format!(
        "{} {}",
        paint(&format!("{}:", safe_text(label)), GREEN, enabled),
        paint(&safe_text(value), color, enabled)
    )
}

fn write_line(line: impl Display) -> io::Result<()> {
    if STDOUT_CLOSED.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    writeln!(io::stdout().lock(), "{line}").inspect_err(|error| {
        if error.kind() == io::ErrorKind::BrokenPipe {
            STDOUT_CLOSED.store(true, Ordering::Relaxed);
        }
    })?;
    PRINTED_HUMAN_OUTPUT.store(true, Ordering::Relaxed);
    Ok(())
}

// Losing a progress reader must never interrupt copying, sealing or cleanup.
fn print_line(line: impl Display) {
    if !background_enabled() {
        let _ = write_line(line);
    }
}

pub fn blank_line() {
    print_line("");
}

static PAUSE_ON_EXIT: AtomicBool = AtomicBool::new(false);

/// Keep the console window open at the end, for a shortcut that opens its own window.
pub fn set_pause_on_exit(enabled: bool) {
    PAUSE_ON_EXIT.store(enabled, Ordering::Relaxed);
}

/// Wait for Enter when `--pause-on-exit` was given and a person is at the console.
pub fn pause_on_exit() {
    if PAUSE_ON_EXIT.load(Ordering::Relaxed) && io::stdin().is_terminal() {
        pause(io::stdin().lock(), io::stdout());
    }
}

fn pause(mut input: impl io::BufRead, mut output: impl Write) {
    let label = paint("Press Enter to close this window.", GREEN, colors_enabled());
    // A closed console needs no answer.
    if writeln!(output)
        .and_then(|()| write!(output, "{label}"))
        .is_ok()
    {
        output.flush().ok();
        input.read_line(&mut String::new()).ok();
    }
}

/// Separate the final human-readable line from the next shell prompt.
pub fn finish() {
    if !background_enabled()
        && PRINTED_HUMAN_OUTPUT.load(Ordering::Relaxed)
        && io::stdout().is_terminal()
    {
        blank_line();
    }
}

fn stderr_colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && console::colors_enabled_stderr()
}

pub fn green_diagnostic_label(text: &str) -> String {
    paint(text, GREEN, stderr_colors_enabled())
}

// Also used in Drop, where a second panic would abort the process.
pub fn diagnostic(message: impl Display) {
    let _ = writeln!(io::stderr().lock(), "{message}");
}

pub fn diagnostic_field(label: &str, value: &str) {
    diagnostic(field_line(label, value, WHITE, stderr_colors_enabled()));
}

pub fn runtime_error(message: impl Display) {
    red_message(format_args!("Error: {message}"));
}

pub fn red_message(message: impl Display) {
    let enabled = stderr_colors_enabled();
    let line = Style::new()
        .for_stderr()
        .fg(RED)
        .force_styling(enabled)
        .apply_to(safe_text(&message.to_string()));
    let _ = writeln!(io::stderr().lock(), "\n{line}\n");
}

/// The SFTP receiver requires successful delivery of credentials on stdout only.
pub(crate) fn try_field(label: &str, value: impl Display) -> io::Result<()> {
    write_line(field_line(
        label,
        &value.to_string(),
        WHITE,
        colors_enabled(),
    ))
}

/// Preserve the verification receipt if a progress reader exits early. Report
/// an error if neither stream can deliver it, even in quiet mode.
pub fn receipt_field(label: &str, value: impl Display) -> io::Result<()> {
    let value = value.to_string();
    if !background_enabled() && try_field(label, &value).is_ok() {
        return Ok(());
    }
    let line = field_line(label, &value, WHITE, stderr_colors_enabled());
    writeln!(io::stderr().lock(), "{line}")
}

pub fn field(label: &str, value: impl Display) {
    if !background_enabled() {
        let _ = try_field(label, value);
    }
}

pub(crate) fn state_label(state: &str) -> &str {
    match state {
        crate::model::COMPLETE_STATE => "Complete",
        other => other,
    }
}

pub(crate) fn error_field(label: &str, value: &str) {
    print_line(field_line(label, value, RED, colors_enabled()));
}

pub fn heading(text: &str) {
    print_line(paint(&safe_text(text), GREEN, colors_enabled()));
}

pub fn status(text: &str) {
    colored_status(text, WHITE);
}

pub fn colored_status(text: &str, color: Color) {
    print_line(paint(&safe_text(text), color, colors_enabled()));
}

pub fn banner() {
    if background_enabled() {
        return;
    }
    print_line(format_args!(
        "\n{}",
        paint(LOGO.trim_end(), GREEN, colors_enabled())
    ));
    blank_line();
    field("Version", env!("CARGO_PKG_VERSION"));
    blank_line();
}

pub fn count(value: u64) -> HumanCount {
    HumanCount(value)
}

// The leading blank row belongs to the bar so it is redrawn after a stage message.
fn progress_template(enabled: bool, length: u64, columns: usize) -> String {
    let total = HumanCount(length);
    let overhead = format!("[00:00:00] {total} / {total} ⠋ [] 100%").width();
    let (prefix, bar) = if columns >= overhead + 40 {
        ("[{elapsed_precise}] {human_pos} / {human_len} ", "{bar:40}")
    } else if columns > overhead {
        (
            "[{elapsed_precise}] {human_pos} / {human_len} ",
            "{wide_bar}",
        )
    } else if columns >= 21 {
        ("[{elapsed_precise}] ", "{wide_bar}")
    } else if columns >= 10 {
        ("", "{wide_bar}")
    } else {
        return format!(
            "\n{}\n\n{}",
            paint("{spinner}", GREEN, enabled),
            paint("{wide_msg}", WHITE, enabled)
        );
    };
    format!(
        "\n{}{} {}{}{}",
        paint(prefix, WHITE, enabled),
        paint("{spinner}", GREEN, enabled),
        paint("[", WHITE, enabled),
        paint(bar, GREEN, enabled),
        paint("] {percent}%\n\n{wide_msg}", WHITE, enabled)
    )
}

pub fn progress_bar(length: u64, quiet: bool) -> ProgressBar {
    if quiet || background_enabled() {
        return ProgressBar::hidden();
    }
    let columns = Term::stdout().size().1 as usize;
    let bar = ProgressBar::with_draw_target(Some(length), ProgressDrawTarget::stdout_with_hz(10))
        .with_tab_width(55);
    bar.set_style(
        ProgressStyle::with_template(&progress_template(colors_enabled(), length, columns))
            .expect("static progress template is valid")
            .progress_chars("=> "),
    );
    bar.enable_steady_tick(Duration::from_millis(300));
    bar
}

/// Drive discovery has no known total until enumeration finishes.
pub fn scan_spinner(quiet: bool) -> ProgressBar {
    if quiet || background_enabled() {
        return ProgressBar::hidden();
    }
    let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stdout_with_hz(10));
    bar.set_style(
        ProgressStyle::with_template(&format!(
            "\n{} {} {}\n\n{}",
            paint("[{elapsed_precise}]", WHITE, colors_enabled()),
            paint("{spinner}", GREEN, colors_enabled()),
            paint("{human_pos} files inspected", WHITE, colors_enabled()),
            paint("{wide_msg}", WHITE, colors_enabled())
        ))
        .expect("static scan template is valid"),
    );
    bar.enable_steady_tick(Duration::from_millis(300));
    bar
}

/// Output whose final size is unknown, such as a compressed RAM dump.
pub fn bytes_spinner(quiet: bool) -> ProgressBar {
    if quiet || background_enabled() {
        return ProgressBar::hidden();
    }
    let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stdout_with_hz(10));
    bar.set_style(
        ProgressStyle::with_template(&format!(
            "\n{} {} {}\n",
            paint("[{elapsed_precise}]", WHITE, colors_enabled()),
            paint("{spinner}", GREEN, colors_enabled()),
            paint("{bytes} written", WHITE, colors_enabled()),
        ))
        .expect("static byte template is valid"),
    );
    bar.enable_steady_tick(Duration::from_millis(300));
    bar
}

pub fn progress_message(path: &str, size: Option<u64>) -> String {
    let width = Term::stdout().size().1 as usize;
    message_with_width(path, size, width)
}

fn message_with_width(path: &str, size: Option<u64>, width: usize) -> String {
    let size = size
        .map(crate::collect::human_bytes)
        .unwrap_or_else(|| "size unknown".into());
    let suffix = format!("\" ({size})");
    let available = width.saturating_sub(1 + suffix.width());
    if available == 0 {
        return crate::collect::clip_label(&format!("\"{path}{suffix}"), width);
    }
    format!(
        "\"{}{suffix}",
        crate::collect::clip_label(&path.replace('\\', "/"), available)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_green_and_values_are_white_without_color_bleed() {
        let line = field_line("Unknown sizes", "28", WHITE, true);
        assert_eq!(
            line,
            "\x1b[38;2;0;255;0mUnknown sizes:\x1b[0m \x1b[38;2;255;255;255m28\x1b[0m"
        );
        assert_eq!(
            field_line("Unknown sizes", "28", WHITE, false),
            "Unknown sizes: 28"
        );
    }

    #[test]
    fn untrusted_field_values_cannot_inject_terminal_commands() {
        let line = field_line("Results saved", "test\x1b[2J\npath", RED, false);
        assert!(!line.contains('\x1b'));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn progress_templates_match_the_shared_layout_and_handle_small_terminals() {
        let normal = progress_template(false, 37_279, 80);
        assert_eq!(
            normal,
            "\n[{elapsed_precise}] {human_pos} / {human_len} {spinner} [{bar:40}] {percent}%\n\n{wide_msg}"
        );
        let colored = progress_template(true, 37_279, 80);
        assert!(colored.contains("\x1b[38;2;0;255;0m{spinner}\x1b[0m"));
        assert!(colored.contains("\x1b[38;2;0;255;0m{bar:40}\x1b[0m"));
        for width in [0, 5, 15, 30, 50, 80, 120] {
            for enabled in [false, true] {
                let template = progress_template(enabled, 1_000_000, width);
                assert_eq!(
                    template.lines().take_while(|line| line.is_empty()).count(),
                    1
                );
                assert!(ProgressStyle::with_template(&template).is_ok());
            }
        }
        assert!(!progress_template(false, 1_000_000, 30).contains("{human_len}"));
        assert!(progress_template(false, 1_000_000, 50).contains("{wide_bar}"));
    }

    #[test]
    fn filenames_fit_the_terminal_and_preserve_sizes_when_space_allows() {
        let path = format!("C/{}\x1b[2J\nfile.pf", "証拠/".repeat(100));
        for width in [0, 1, 5, 12, 20, 40, 80] {
            let message = message_with_width(&path, Some(2048), width);
            assert!(message.width() <= width, "{width}: {message:?}");
            assert!(!message.contains('\x1b'));
            assert!(!message.contains('\n'));
            if width >= 20 {
                assert!(message.ends_with("(2.0 KiB)"));
            }
        }
    }

    #[test]
    fn pause_waits_for_one_line_and_tolerates_a_closed_console() {
        let mut input = io::Cursor::new(b"\nnext\n".to_vec());
        let mut output = Vec::new();
        pause(&mut input, &mut output);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("Press Enter to close this window.")
        );
        assert_eq!(input.position(), 1);
        pause(io::Cursor::new(Vec::new()), io::sink());
    }
}
