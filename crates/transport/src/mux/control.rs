//! One FIFO for opens, completions, credits, resets and session commands.
//! A full window can produce WINDOW credits per live flow. Keep enough room
//! for a simultaneous close/revocation without sizing the data queue or
//! allocating message slots up front from a user preference.
use super::*;
use std::collections::VecDeque;

struct Pending {
    queue: VecDeque<Message>,
    watermark: usize,
    drained: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
pub(super) struct Sender {
    pending: Arc<Mutex<Pending>>,
    wake: mpsc::Sender<()>,
}

pub(super) struct Receiver {
    pending: Arc<Mutex<Pending>>,
    wake: mpsc::Receiver<()>,
}

pub(super) fn channel() -> (Sender, Receiver) {
    let pending = Arc::new(Mutex::new(Pending {
        queue: VecDeque::new(),
        watermark: CONTROL_QUEUE,
        drained: Arc::default(),
    }));
    let (wake, rx) = mpsc::channel(1);
    (
        Sender {
            pending: pending.clone(),
            wake,
        },
        Receiver { pending, wake: rx },
    )
}

impl Sender {
    pub fn admit(&self, count: usize) -> Result<()> {
        let mut pending = self.pending.lock().unwrap();
        // Retired flows can still have credits and resets in the pipe. Stop
        // adding new work before they consume the active flows' reserve.
        let watermark = CONTROL_QUEUE.max(count.saturating_mul(WINDOW + 4));
        if pending.queue.len() >= watermark {
            return Err(Fault::Busy);
        }
        pending.watermark = watermark;
        Ok(())
    }

    // The plugin has one ordered request reader. Backpressure refusals too:
    // even invalid or stale opens require a reply, but own no flow slot.
    pub async fn wait_for_reply_space(&self) -> Result<()> {
        loop {
            let ready = {
                let pending = self.pending.lock().unwrap();
                if pending.queue.len() < pending.watermark {
                    return Ok(());
                }
                pending.drained.clone().notified_owned()
            };
            tokio::select! {
                _ = self.wake.closed() => return Err(Fault::ProcessLost),
                _ = ready => {}
            }
        }
    }

    pub fn try_send(&self, msg: Message) -> Result<()> {
        self.enqueue(msg, false)
    }
    pub fn try_notice(&self, notice: Notice) -> Result<()> {
        self.enqueue(Message::Notice(notice), true)
    }
    fn enqueue(&self, msg: Message, optional: bool) -> Result<()> {
        let mut pending = self.pending.lock().unwrap();
        if optional && pending.queue.len() >= pending.watermark / 2 {
            return Err(Fault::Busy);
        }
        // Leave one full window of control traffic per admitted flow above
        // the watermark for completions, revocation and session commands.
        if self.wake.is_closed() || pending.queue.len() >= pending.watermark.saturating_mul(2) {
            return Err(Fault::ProcessLost);
        }
        let notify = pending.queue.is_empty();
        pending.queue.push_back(msg);
        drop(pending);
        // A full wake channel already has a notification for the reader.
        if notify
            && matches!(
                self.wake.try_send(()),
                Err(mpsc::error::TrySendError::Closed(()))
            )
        {
            return Err(Fault::ProcessLost);
        }
        Ok(())
    }
}

impl Receiver {
    pub fn try_recv(&mut self) -> Option<Message> {
        let mut pending = self.pending.lock().unwrap();
        let msg = pending.queue.pop_front()?;
        if pending.queue.len() + 1 == pending.watermark {
            pending.drained.notify_one();
        }
        if pending.queue.is_empty() && pending.queue.capacity() > CONTROL_QUEUE * 2 {
            pending.queue.shrink_to(CONTROL_QUEUE);
        }
        Some(msg)
    }

    pub async fn recv(&mut self) -> Option<Message> {
        loop {
            if let Some(msg) = self.try_recv() {
                return Some(msg);
            }
            self.wake.recv().await?;
        }
    }
}
