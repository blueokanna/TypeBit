//! Bounded BEP-19 range workers. Credits are returned when the engine
//! consumes results, so a stalled caller cannot grow the completion queue.

use super::{http_error, Client, ClientConfig, Duration, Error, Method};
use crate::consts::BLOCK_LEN;
use crate::Result;
use std::sync::{mpsc, Arc, Mutex};

const CAPACITY: usize = 16;
type Completion = (u64, Result<Vec<u8>>);

struct Request {
    id: u64,
    url: String,
    start: u64,
    end: u64,
    timeout_ms: u64,
}

pub(super) struct Workers {
    requests: mpsc::SyncSender<Request>,
    results: mpsc::Receiver<Completion>,
    outstanding: usize,
}

impl Workers {
    pub(super) fn new(http: &Client) -> Self {
        let (requests, inbox) = mpsc::sync_channel::<Request>(CAPACITY);
        let inbox = Arc::new(Mutex::new(inbox));
        let (tx, results) = mpsc::sync_channel(CAPACITY);
        let client = Client::with_config(ClientConfig {
            max_body: BLOCK_LEN as usize,
            ..http.config().clone()
        });
        for i in 0..4 {
            let inbox = inbox.clone();
            let tx = tx.clone();
            let client = client.clone();
            let worker = std::thread::Builder::new()
                .name(format!("typebit-range-{i}"))
                .spawn(move || loop {
                    let next = inbox.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(req) = next else { break };
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fetch(&client, &req.url, req.start, req.end, req.timeout_ms)
                    }))
                    .unwrap_or(Err(Error::Io));
                    if tx.send((req.id, result)).is_err() {
                        break;
                    }
                });
            if worker.is_err() {
                break;
            }
        }
        Self {
            requests,
            results,
            outstanding: 0,
        }
    }

    pub(super) fn submit(
        &mut self,
        id: u64,
        url: &str,
        start: u64,
        end: u64,
        timeout_ms: u64,
    ) -> Result<()> {
        if self.outstanding >= CAPACITY {
            return Err(Error::WouldBlock);
        }
        if url.len() > 64 * 1024
            || !end
                .checked_sub(start)
                .is_some_and(|d| d < u64::from(BLOCK_LEN))
        {
            return Err(Error::Range);
        }
        self.requests
            .try_send(Request {
                id,
                url: url.into(),
                start,
                end,
                timeout_ms,
            })
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => Error::WouldBlock,
                mpsc::TrySendError::Disconnected(_) => Error::Io,
            })?;
        self.outstanding += 1;
        Ok(())
    }

    pub(super) fn drain(&mut self, done: &mut Vec<Completion>) {
        for result in self.results.try_iter() {
            self.outstanding -= 1;
            done.push(result);
        }
    }
}

pub(super) fn fetch(
    http: &Client,
    url: &str,
    start: u64,
    end: u64,
    timeout_ms: u64,
) -> Result<Vec<u8>> {
    let window = end
        .checked_sub(start)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(Error::Range)?;
    let large;
    let client = if window > http.config().max_body {
        if window > ClientConfig::default().max_body {
            return Err(Error::TooLarge);
        }
        large = Client::with_config(ClientConfig {
            max_body: window,
            ..http.config().clone()
        });
        &large
    } else {
        http
    };
    let resp = client
        .request(url, Method::GET)
        .header("range", format!("bytes={start}-{end}"))
        .header("accept-encoding", "identity")
        .timeout(Duration::from_millis(timeout_ms))
        .send()
        .map_err(http_error)?;
    match resp.status.as_u16() {
        206 => {
            let (span, total) = resp
                .headers
                .get("content-range")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.split_once('/'))
                .ok_or(Error::Protocol)?;
            let (unit, offsets) = span.split_once(' ').ok_or(Error::Protocol)?;
            let (first, last) = offsets.split_once('-').ok_or(Error::Protocol)?;
            if !unit.eq_ignore_ascii_case("bytes")
                || first.parse::<u64>() != Ok(start)
                || last.parse::<u64>() != Ok(end)
                || (total != "*" && !total.parse::<u64>().is_ok_and(|n| n > end))
            {
                return Err(Error::Protocol);
            }
        }
        200 if start == 0 => {}
        200 => return Err(Error::Protocol),
        _ => return Err(Error::Tracker),
    }
    let body = resp.body.collect_limited(window).map_err(|_| Error::Io)?;
    if body.len() != window {
        return Err(Error::Protocol);
    }
    Ok(body.into_vec())
}
