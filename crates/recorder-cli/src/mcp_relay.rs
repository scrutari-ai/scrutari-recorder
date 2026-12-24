//! Carries lines between the agent and the server, both ways, unchanged.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::mcp::{AGENT_CLOSED, MESSAGE_TOO_LONG, Recording, SERVER_EXITED, Step};

const EXIT_POLL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Agent,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRead {
    Line,
    TooLong,
    End,
}

/// Runs until one side closes, then stops the server and ends the session. Returns the
/// reason the session ended.
pub(crate) fn relay<I, O>(
    recording: &Arc<Recording>,
    agent_input: I,
    agent_output: O,
    mut server: Child,
) -> &'static str
where
    I: Read + Send + 'static,
    O: Write + Send + 'static,
{
    let stop_wait = recording.limits().stop_wait;
    let (Some(server_input), Some(server_output)) = (server.stdin.take(), server.stdout.take())
    else {
        stop(&mut server, Instant::now());
        return SERVER_EXITED;
    };
    let agent_output = Arc::new(Mutex::new(agent_output));
    let (ended, endings) = mpsc::channel();
    {
        let recording = Arc::clone(recording);
        let agent_output = Arc::clone(&agent_output);
        let ended = ended.clone();
        thread::spawn(move || {
            let input = BufReader::new(agent_input);
            let mut server_input = server_input;
            let reason = from_agent(&recording, input, &mut server_input, &agent_output);
            // The reason is sent while the server's input is still open, so the server
            // closing in answer to that cannot be taken for the cause.
            let _ = ended.send((Side::Agent, reason));
            drop(server_input);
        });
    }
    {
        let recording = Arc::clone(recording);
        thread::spawn(move || {
            let output = BufReader::new(server_output);
            let reason = from_server(&recording, output, &agent_output);
            let _ = ended.send((Side::Server, reason));
        });
    }
    let first = endings.recv();
    let deadline = Instant::now()
        .checked_add(stop_wait)
        .unwrap_or_else(Instant::now);
    let reason = match first {
        Ok((Side::Agent, reason)) => {
            let _ = endings.recv_timeout(stop_wait);
            reason
        }
        Ok((Side::Server, reason)) => reason,
        Err(_) => SERVER_EXITED,
    };
    stop(&mut server, deadline);
    recording.close(reason);
    reason
}

fn from_agent<O: Write>(
    recording: &Recording,
    mut input: impl BufRead,
    server_input: &mut ChildStdin,
    agent_output: &Mutex<O>,
) -> &'static str {
    let max_bytes = recording.limits().max_message_bytes;
    let mut line = Vec::new();
    loop {
        match read_line(&mut input, max_bytes, &mut line) {
            Ok(LineRead::Line) => {}
            Ok(LineRead::TooLong) => return MESSAGE_TOO_LONG,
            Ok(LineRead::End) | Err(_) => return AGENT_CLOSED,
        }
        match recording.on_agent_line(&line) {
            Step::Forward => {
                if send(server_input, &line).is_err() {
                    return SERVER_EXITED;
                }
            }
            Step::Answer(answer) => {
                if send_shared(agent_output, answer.as_bytes()).is_err() {
                    return AGENT_CLOSED;
                }
            }
            Step::End(reason) => return reason,
        }
    }
}

fn from_server<O: Write>(
    recording: &Recording,
    mut output: impl BufRead,
    agent_output: &Mutex<O>,
) -> &'static str {
    let max_bytes = recording.limits().max_message_bytes;
    let mut line = Vec::new();
    loop {
        match read_line(&mut output, max_bytes, &mut line) {
            Ok(LineRead::Line) => {}
            Ok(LineRead::TooLong) => return MESSAGE_TOO_LONG,
            Ok(LineRead::End) | Err(_) => return SERVER_EXITED,
        }
        recording.on_server_line(&line);
        if send_shared(agent_output, &line).is_err() {
            return AGENT_CLOSED;
        }
    }
}

/// Reads one line with its newline. A line whose text is longer than `max_bytes` is not
/// read to its end.
fn read_line(
    reader: &mut impl BufRead,
    max_bytes: u64,
    line: &mut Vec<u8>,
) -> io::Result<LineRead> {
    line.clear();
    let limit = max_bytes.saturating_add(1);
    if reader.by_ref().take(limit).read_until(b'\n', line)? == 0 {
        return Ok(LineRead::End);
    }
    let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
    if length > max_bytes && line.last() != Some(&b'\n') {
        return Ok(LineRead::TooLong);
    }
    Ok(LineRead::Line)
}

fn send(target: &mut impl Write, line: &[u8]) -> io::Result<()> {
    target.write_all(line)?;
    target.flush()
}

fn send_shared<O: Write>(target: &Mutex<O>, line: &[u8]) -> io::Result<()> {
    let mut target = target.lock().unwrap_or_else(PoisonError::into_inner);
    send(&mut *target, line)
}

/// Waits for the server to exit until the deadline, then stops it.
fn stop(server: &mut Child, deadline: Instant) {
    loop {
        match server.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(EXIT_POLL);
    }
    let _ = server.kill();
    let _ = server.wait();
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use super::{LineRead, read_line};

    #[test]
    fn lines_are_read_whole_up_to_the_limit() {
        let text = b"abc\n\nabcd\nabcde\nrest";
        let mut reader = BufReader::with_capacity(2, &text[..]);
        let mut line = Vec::new();
        let mut next = |line: &mut Vec<u8>| read_line(&mut reader, 4, line).unwrap();
        assert_eq!(next(&mut line), LineRead::Line);
        assert_eq!(line, b"abc\n");
        assert_eq!(next(&mut line), LineRead::Line);
        assert_eq!(line, b"\n");
        assert_eq!(next(&mut line), LineRead::Line);
        assert_eq!(line, b"abcd\n");
        assert_eq!(next(&mut line), LineRead::TooLong);
    }

    #[test]
    fn a_last_line_without_a_newline_is_still_a_line() {
        let mut reader = BufReader::new(&b"ab\ncd"[..]);
        let mut line = Vec::new();
        assert_eq!(
            read_line(&mut reader, 8, &mut line).unwrap(),
            LineRead::Line
        );
        assert_eq!(
            read_line(&mut reader, 8, &mut line).unwrap(),
            LineRead::Line
        );
        assert_eq!(line, b"cd");
        assert_eq!(read_line(&mut reader, 8, &mut line).unwrap(), LineRead::End);
        let mut exact = BufReader::new(&b"abcd"[..]);
        assert_eq!(read_line(&mut exact, 4, &mut line).unwrap(), LineRead::Line);
        let mut over = BufReader::new(&b"abcde"[..]);
        assert_eq!(
            read_line(&mut over, 4, &mut line).unwrap(),
            LineRead::TooLong
        );
    }
}
