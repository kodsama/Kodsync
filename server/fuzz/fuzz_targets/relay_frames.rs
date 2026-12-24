//! The frames a relay pairing copies between its two sockets. The input is a
//! sequence of frames: a kind byte, then for the data kinds a length byte and that
//! many payload bytes. Kind 4 is a close, kind 5 a transport error that ends the
//! stream; the others are binary, text, ping and pong.
#![no_main]

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::task::{Context, Poll};

use axum::body::Bytes;
use axum::extract::ws::Message;
use futures_util::{FutureExt, Sink, stream};
use kodsync::relay::copy;
use libfuzzer_sys::fuzz_target;

/// Keeps every frame the copy forwards, in order.
struct Collect<'a>(&'a mut Vec<Message>);

impl Sink<Message> for Collect<'_> {
    type Error = Infallible;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Infallible> {
        self.0.push(item);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
}

fn frames(mut rest: &[u8]) -> Vec<Result<Message, axum::Error>> {
    let mut out = Vec::new();
    while let Some((&kind, tail)) = rest.split_first() {
        rest = tail;
        match kind % 6 {
            4 => out.push(Ok(Message::Close(None))),
            5 => {
                out.push(Err(axum::Error::new(std::io::Error::other("fuzz"))));
                break;
            }
            kind => {
                let Some((&len, tail)) = rest.split_first() else {
                    break;
                };
                let len = usize::from(len).min(tail.len());
                let payload = Bytes::copy_from_slice(&tail[..len]);
                rest = &tail[len..];
                out.push(Ok(match kind {
                    0 => Message::Binary(payload),
                    1 => Message::Text(String::from_utf8_lossy(&payload).into_owned().into()),
                    2 => Message::Ping(payload),
                    _ => Message::Pong(payload),
                }));
            }
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let input = frames(data);
    let sent: Vec<Bytes> = input
        .iter()
        .filter_map(|frame| match frame {
            Ok(Message::Binary(bytes)) => Some(bytes.clone()),
            _ => None,
        })
        .collect();
    let mut forwarded = Vec::new();
    // Every stream and sink here is always ready, so the copy finishes in one poll.
    copy(
        stream::iter(input),
        Collect(&mut forwarded),
        Arc::new(AtomicU64::new(0)),
    )
    .now_or_never()
    .expect("copy waits on nothing");
    // Only binary frames cross, in order, and never more than arrived.
    let mut sent = sent.iter();
    for message in forwarded {
        let Message::Binary(bytes) = message else {
            panic!("a control or text frame was forwarded");
        };
        assert_eq!(sent.next(), Some(&bytes));
    }
});
