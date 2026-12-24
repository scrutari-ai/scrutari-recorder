use std::io::{self, Write};

pub(crate) fn error(message: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "recorder: {message}");
}

pub(crate) fn text(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}
