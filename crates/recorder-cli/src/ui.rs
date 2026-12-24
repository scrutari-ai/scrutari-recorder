use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::Path;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const ACCENT: &str = "\x1b[38;5;43m";
const GOOD: &str = "\x1b[38;5;78m";
const WARNING: &str = "\x1b[38;5;214m";
const BAD: &str = "\x1b[38;5;203m";
const QUIET: &str = "\x1b[38;5;245m";
const LABEL_WIDTH: usize = 13;
const FIELD_WIDTH: usize = 12;
const PRODUCT: &str = "scrutari recorder";
const TAGLINE: &str = "flight recorder for AI agents";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    Styled,
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    Done,
    Attention,
    Failed,
    Info,
}

impl Mark {
    const fn glyph_and_color(self) -> (&'static str, &'static str) {
        match self {
            Self::Done => ("✓", GOOD),
            Self::Attention => ("!", WARNING),
            Self::Failed => ("✗", BAD),
            Self::Info => ("·", QUIET),
        }
    }
}

impl Look {
    pub(crate) fn detect() -> Self {
        Self::from_parts(
            io::stdout().is_terminal(),
            env::var_os("NO_COLOR"),
            env::var_os("TERM"),
        )
    }

    fn from_parts(is_terminal: bool, no_color: Option<OsString>, term: Option<OsString>) -> Self {
        let color_refused = no_color.is_some_and(|value| !value.is_empty());
        let dumb_terminal = term.is_some_and(|value| value == "dumb");
        if is_terminal && !color_refused && !dumb_terminal {
            Self::Styled
        } else {
            Self::Plain
        }
    }

    pub(crate) fn banner(self) -> String {
        let version = env!("CARGO_PKG_VERSION");
        match self {
            Self::Styled => format!(
                "\n  {ACCENT}◆{RESET} {BOLD}{PRODUCT}{RESET} {QUIET}{version}{RESET}\n  {QUIET}{TAGLINE}{RESET}\n\n"
            ),
            Self::Plain => String::new(),
        }
    }

    pub(crate) fn item(self, mark: Mark, label: &str, detail: &str) -> String {
        match self {
            Self::Styled => {
                let (glyph, color) = mark.glyph_and_color();
                format!("  {color}{glyph}{RESET} {label:<LABEL_WIDTH$} {detail}\n")
            }
            Self::Plain => format!("{label}: {detail}\n"),
        }
    }

    pub(crate) fn state(self, mark: Mark, word: &str, detail: &str) -> String {
        match self {
            Self::Styled => {
                let (_, color) = mark.glyph_and_color();
                format!("  {color}●{RESET} {BOLD}{word}{RESET}\n    {QUIET}{detail}{RESET}\n")
            }
            Self::Plain => format!("state: {word}. {detail}\n"),
        }
    }

    pub(crate) fn heading(self, title: &str) -> String {
        match self {
            Self::Styled => format!("\n  {BOLD}{title}{RESET}\n"),
            Self::Plain => String::new(),
        }
    }

    pub(crate) fn opening(self, mark: Mark, title: &str, detail: &str) -> String {
        match self {
            Self::Styled => {
                let (_, color) = mark.glyph_and_color();
                format!("  {color}●{RESET} {BOLD}{title}{RESET}\n    {QUIET}{detail}{RESET}\n")
            }
            Self::Plain => format!("{title}. {detail}\n"),
        }
    }

    pub(crate) fn section(self, title: &str) -> String {
        match self {
            Self::Styled => format!("\n  {BOLD}{title}{RESET}\n"),
            Self::Plain => format!("\n{title}\n"),
        }
    }

    pub(crate) fn listed(self, text: &str) -> String {
        match self {
            Self::Styled => format!("        {QUIET}{text}{RESET}\n"),
            Self::Plain => format!("  {text}\n"),
        }
    }

    pub(crate) fn field(self, mark: Mark, label: &str, detail: &str) -> String {
        match self {
            Self::Styled => {
                let (glyph, color) = mark.glyph_and_color();
                format!("    {color}{glyph}{RESET} {QUIET}{label:<FIELD_WIDTH$}{RESET} {detail}\n")
            }
            Self::Plain => format!("{label}: {detail}\n"),
        }
    }

    pub(crate) fn note(self, text: &str) -> String {
        match self {
            Self::Styled => format!("    {QUIET}{text}{RESET}\n"),
            Self::Plain => format!("{text}\n"),
        }
    }

    pub(crate) fn closing(self, text: &str) -> String {
        match self {
            Self::Styled => format!("\n  {text}\n\n"),
            Self::Plain => format!("{text}\n"),
        }
    }

    pub(crate) fn command(self, text: &str) -> String {
        match self {
            Self::Styled => format!("{ACCENT}{text}{RESET}"),
            Self::Plain => format!("`{text}`"),
        }
    }

    pub(crate) fn path(self, path: &Path, user_home: Option<&Path>) -> String {
        let inside_home = user_home.and_then(|home| path.strip_prefix(home).ok());
        match (self, inside_home) {
            (Self::Styled, Some(rest)) => format!("~/{}", rest.display()),
            _ => path.display().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{Look, Mark};

    fn look(is_terminal: bool, no_color: Option<&str>, term: Option<&str>) -> Look {
        Look::from_parts(
            is_terminal,
            no_color.map(OsString::from),
            term.map(OsString::from),
        )
    }

    #[test]
    fn styling_is_only_used_on_a_terminal_that_wants_it() {
        assert_eq!(look(true, None, Some("xterm-256color")), Look::Styled);
        assert_eq!(look(true, Some(""), None), Look::Styled);
        assert_eq!(look(false, None, Some("xterm-256color")), Look::Plain);
        assert_eq!(look(true, Some("1"), Some("xterm-256color")), Look::Plain);
        assert_eq!(look(true, None, Some("dumb")), Look::Plain);
    }

    #[test]
    fn plain_output_has_no_escape_codes_or_decoration() {
        let look = Look::Plain;
        let text = [
            look.banner(),
            look.item(Mark::Done, "Signing key", "abc"),
            look.note("kept"),
            look.closing("done"),
        ]
        .concat();
        assert_eq!(text, "Signing key: abc\nkept\ndone\n");
        assert_eq!(look.command("recorder status"), "`recorder status`");
        assert_eq!(
            look.path(Path::new("/Users/dev/x"), Some(Path::new("/Users/dev"))),
            "/Users/dev/x"
        );
    }

    #[test]
    fn a_status_page_has_a_state_line_headings_and_fields() {
        let look = Look::Styled;
        let state = look.state(Mark::Done, "Recording", "last event 2 min ago");
        assert!(state.contains('●') && state.contains("\u{1b}[1mRecording"));
        assert!(state.contains("last event 2 min ago"));
        assert!(look.heading("Log").contains("Log"));
        let field = look.field(Mark::Attention, "Missed", "3 events");
        assert!(field.contains('!') && field.contains("Missed") && field.ends_with("3 events\n"));
        assert_eq!(
            Look::Plain.state(Mark::Done, "Recording", "fine"),
            "state: Recording. fine\n"
        );
        assert_eq!(Look::Plain.field(Mark::Done, "Rows", "4"), "Rows: 4\n");
        assert_eq!(Look::Plain.heading("Log"), "");
    }

    #[test]
    fn styled_output_marks_each_line_and_shortens_home_paths() {
        let look = Look::Styled;
        let line = look.item(Mark::Done, "Signing key", "abc");
        assert!(line.contains("✓"));
        assert!(line.contains("Signing key   abc"));
        assert!(look.item(Mark::Failed, "Key", "broken").contains("✗"));
        assert!(look.banner().contains("scrutari recorder"));
        let home = Path::new("/Users/dev");
        assert_eq!(
            look.path(Path::new("/Users/dev/.claude/settings.json"), Some(home)),
            "~/.claude/settings.json"
        );
        assert_eq!(
            look.path(Path::new("/etc/claude-code"), Some(home)),
            "/etc/claude-code"
        );
    }
}
