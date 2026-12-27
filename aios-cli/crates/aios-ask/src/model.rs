//! The local model (spec 2026-12-26 §6): it gets the question and the list of topics, and
//! returns names from that list. It never sees what a lookup found, and never answers.

use crate::Topic;
use serde_json::{json, Value};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// Topics shown for one question at most.
const MOST: usize = 3;
/// Longest question, in characters.
const QUESTION_MAX: usize = 500;
/// A reply is a few hundred bytes.
const REPLY_MAX: u64 = 1 << 20;

#[derive(Debug, PartialEq)]
pub enum NoPick {
    /// Nothing listens: the model is not turned on.
    Off,
    /// This user may not use the socket.
    Refused,
    Failed(String),
}

/// The topics that fit `question`, the best one first; none if none fits. Waits up to
/// `patience` for a model that is still being loaded.
pub fn pick(socket: &Path, question: &str, patience: Duration) -> Result<Vec<Topic>, NoPick> {
    let list = Topic::ALL.map(|t| format!("\n{}: {}", t.name(), t.hint()));
    let system = format!(
        "Pick which lookups on the user's computer show what the question is about: the best one \
         first, at most {MOST}, only ones that really help. An empty list if none fits. You only \
         pick; you do not answer.\n{}",
        list.concat()
    );
    let schema = json!({
        "type": "object",
        "properties": { "lookups": {
            "type": "array",
            "maxItems": MOST,
            "items": { "type": "string", "enum": Topic::ALL.map(Topic::name) },
        } },
        "required": ["lookups"],
    });
    let choice = choose(socket, &system, question, &schema, patience)?;
    topics(&choice).map_err(NoPick::Failed)
}

/// What the model makes of `question` after reading `system`: JSON of the form `schema`. The
/// server holds the model to it, but whoever uses the choice must not rely on that.
pub fn choose(
    socket: &Path,
    system: &str,
    question: &str,
    schema: &Value,
    patience: Duration,
) -> Result<Value, NoPick> {
    if question.chars().count() > QUESTION_MAX {
        let why = format!("a question can have {QUESTION_MAX} characters at most");
        return Err(NoPick::Failed(why));
    }
    let body = json!({
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": question },
        ],
        "temperature": 0,
        "max_tokens": 200,
        "chat_template_kwargs": { "enable_thinking": false },
        "response_format": {
            "type": "json_schema",
            "json_schema": { "name": "pick", "schema": schema },
        },
    })
    .to_string();
    let end = Instant::now() + patience;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        // While the server starts, the connection is closed without a word, and while it
        // loads the model, it says 503.
        match post(socket, &body, left.max(Duration::from_millis(1)))? {
            Some((200, reply)) => return content(&reply).ok_or_else(not_understood),
            Some((status, _)) if status != 503 => {
                return Err(NoPick::Failed(format!(
                    "the model server answered {status}"
                )));
            }
            _ if left.is_zero() => {
                let why = "the model did not answer in time; `systemctl status \
                           aios-model-server.service` may tell why";
                return Err(NoPick::Failed(why.into()));
            }
            _ => std::thread::sleep(Duration::from_millis(200).min(left)),
        }
    }
}

const NOT_UNDERSTOOD: &str = "the model's choice is not understood";

pub fn not_understood() -> NoPick {
    NoPick::Failed(NOT_UNDERSTOOD.into())
}

/// The model's own words in the server's reply, which are JSON too.
fn content(reply: &[u8]) -> Option<Value> {
    let reply: Value = serde_json::from_slice(reply).ok()?;
    serde_json::from_str(reply["choices"][0]["message"]["content"].as_str()?).ok()
}

/// One HTTP request: the status and the body. `None` when the server closed the connection
/// or did not finish in time.
fn post(socket: &Path, body: &str, timeout: Duration) -> Result<Option<(u16, Vec<u8>)>, NoPick> {
    let mut stream = match UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(e) => {
            return Err(match e.kind() {
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => NoPick::Off,
                ErrorKind::PermissionDenied => NoPick::Refused,
                _ => NoPick::Failed(format!("{}: {e}", socket.display())),
            })
        }
    };
    let set = stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)));
    set.map_err(|e| NoPick::Failed(e.to_string()))?;
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut reply = Vec::new();
    let sent = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body.as_bytes()))
        .and_then(|()| stream.take(REPLY_MAX).read_to_end(&mut reply));
    if sent.is_err() || reply.is_empty() {
        return Ok(None);
    }
    let bad = || NoPick::Failed("the model server's answer is not understood".into());
    let split = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let status = std::str::from_utf8(&reply[..split])
        .ok()
        .and_then(|head| head.split(' ').nth(1)?.parse().ok())
        .ok_or_else(bad)?;
    Ok(Some((status, reply.split_off(split + 4))))
}

/// The topics a choice names.
fn topics(choice: &Value) -> Result<Vec<Topic>, String> {
    let bad = || NOT_UNDERSTOOD.to_string();
    let mut topics = Vec::new();
    for name in choice["lookups"].as_array().ok_or_else(bad)? {
        let topic = name.as_str().and_then(Topic::from_name).ok_or_else(bad)?;
        if !topics.contains(&topic) {
            topics.push(topic);
        }
    }
    topics.truncate(MOST);
    Ok(topics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use tempfile::TempDir;

    fn reply(content: &str) -> String {
        let body = json!({ "choices": [{ "message": { "content": content } }] }).to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// A server that gives each connection the next answer and hands over what was asked.
    fn server(answers: Vec<String>) -> (TempDir, mpsc::Receiver<String>) {
        let dir = TempDir::new().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for answer in answers {
                let (mut s, _) = listener.accept().unwrap();
                let (mut asked, mut buffer) = (Vec::new(), [0; 4096]);
                loop {
                    let n = s.read(&mut buffer).unwrap();
                    asked.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&asked).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head.rsplit("Content-Length: ").next().unwrap();
                    if body.len() >= length.parse().unwrap() {
                        tx.send(body.to_string()).unwrap();
                        break;
                    }
                }
                s.write_all(answer.as_bytes()).unwrap();
            }
        });
        (dir, rx)
    }

    fn ask(answers: Vec<String>) -> Result<Vec<Topic>, NoPick> {
        let (dir, _asked) = server(answers);
        pick(&dir.path().join("s"), "why?", Duration::from_secs(5))
    }

    #[test]
    fn the_model_gets_the_question_and_the_topics_and_its_choice_is_used() {
        let (dir, asked) = server(vec![reply(r#"{"lookups":["log","log","activity"]}"#)]);
        let got = pick(
            &dir.path().join("s"),
            "למה \"זה\" איטי?",
            Duration::from_secs(5),
        );
        assert_eq!(got, Ok(vec![Topic::Log, Topic::Activity]));
        let asked: Value = serde_json::from_str(&asked.recv().unwrap()).unwrap();
        assert_eq!(asked["messages"][1]["content"], "למה \"זה\" איטי?");
        let system = asked["messages"][0]["content"].as_str().unwrap();
        for topic in Topic::ALL {
            assert!(
                system.contains(&format!("\n{}: ", topic.name())),
                "{system}"
            );
        }
    }

    #[test]
    fn a_server_that_is_still_loading_is_waited_for() {
        let loading = "HTTP/1.1 503 Service Unavailable\r\n\r\n{}".to_string();
        let answers = vec![String::new(), loading, reply(r#"{"lookups":[]}"#)];
        assert_eq!(ask(answers), Ok(vec![]));
    }

    #[test]
    fn a_choice_that_is_no_topic_is_an_error() {
        for content in [
            r#"{"lookups":["reboot"]}"#,
            r#"{"lookups":"log"}"#,
            "log",
            "",
        ] {
            assert!(
                matches!(ask(vec![reply(content)]), Err(NoPick::Failed(_))),
                "{content}"
            );
        }
        let error = "HTTP/1.1 500 Oops\r\n\r\n".to_string();
        assert!(matches!(ask(vec![error]), Err(NoPick::Failed(_))));
        assert!(matches!(
            ask(vec!["garbage".into()]),
            Err(NoPick::Failed(_))
        ));
    }

    #[test]
    fn a_model_that_is_off_or_silent_is_told_apart() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("s");
        assert_eq!(pick(&socket, "x", Duration::ZERO), Err(NoPick::Off));
        let _silent = UnixListener::bind(&socket).unwrap();
        let start = Instant::now();
        let got = pick(&socket, "x", Duration::from_millis(300));
        assert!(matches!(got, Err(NoPick::Failed(_))), "{got:?}");
        assert!(start.elapsed() < Duration::from_secs(3));
        let long = "x".repeat(QUESTION_MAX + 1);
        assert!(matches!(
            pick(&socket, &long, Duration::ZERO),
            Err(NoPick::Failed(_))
        ));
    }
}
