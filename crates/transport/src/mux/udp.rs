//! A UDP association owns one validated destination for its whole lifetime.
//! The ordered IPC queue preserves message boundaries and applies one credit
//! per packet. There is deliberately no address in the data plane.
use super::*;
use std::{ops::Deref, pin::Pin};

type Driver = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

pub struct Udp {
    required: Vec<Target>,
    run: Box<dyn FnOnce(Association) -> Driver + Send>,
}

impl Udp {
    /// Construct a session-local driver without spawning a task. Dropping it
    /// on revocation also drops any pending read, write and backing socket.
    pub fn new<F>(
        required: Vec<Target>,
        run: impl FnOnce(Association) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        Self {
            required,
            run: Box::new(move |link| Box::pin(run(link))),
        }
    }
}

impl Flow {
    /// A UDP adapter can discover a denial only on the first packet.
    pub fn on_udp_failure(&mut self, report: impl FnOnce(Fault) + Send + Sync + 'static) {
        self.udp_failure = Some(Box::new(report));
    }

    pub fn request_udp(
        &mut self,
        revision: u64,
        target: Target,
        binding: Option<ClashBinding>,
    ) -> Result<()> {
        if self.transport != Transport::Udp {
            return Err(Fault::Protocol);
        }
        self.relay = true;
        self.mux.out.send(Message::OpenUdp {
            flow: self.id,
            revision,
            target,
            binding,
        })
    }

    pub fn into_udp(self) -> Result<Association> {
        if self.transport != Transport::Udp {
            return Err(Fault::Protocol);
        }
        Ok(Association(self))
    }

    pub async fn attach_udp(mut self, udp: Udp) -> Result<()> {
        let stop = self.cancellation();
        self.accept(udp.required)?;
        // The driver owns the association. Report its actual terminal fault
        // instead of dropping the flow with the generic cancellation code.
        let id = self.id;
        let mux = self.mux.clone();
        self.finished = true;
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => return Err(Fault::Cancelled),
            result = async { (udp.run)(self.into_udp()?).await } => result,
        };
        let _ = mux.reject(id, result.err().unwrap_or(Fault::Cancelled).login_fault());
        result
    }
}

pub struct Association(Flow);
impl Association {
    pub fn split(&mut self) -> (SendPackets<'_>, ReceivePackets<'_>) {
        let f = &mut self.0;
        (
            SendPackets {
                id: f.id,
                mux: &f.mux,
                credits: &f.credits,
                stop: &f.cancel,
            },
            ReceivePackets {
                id: f.id,
                mux: &f.mux,
                rx: &mut f.rx,
                stop: &f.cancel,
            },
        )
    }
}

pub struct SendPackets<'a> {
    id: u64,
    mux: &'a Mux,
    credits: &'a Semaphore,
    stop: &'a CancellationToken,
}
impl SendPackets<'_> {
    pub async fn send(&self, bytes: Vec<u8>) -> Result<()> {
        let n = bytes.len();
        if n > MAX_DATAGRAM {
            return Err(Fault::Protocol);
        }
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => Err(Fault::Cancelled),
            result = async {
                let credit = self.credits.acquire().await.map_err(|_| Fault::Cancelled)?;
                self.mux.out.ordered(self.id, Some(bytes)).await?;
                credit.forget();
                self.mux.stats.sent.fetch_add(n as u64, Ordering::Relaxed);
                Ok(())
            } => result,
        }
    }
}

pub struct ReceivePackets<'a> {
    id: u64,
    mux: &'a Mux,
    rx: &'a mut mpsc::Receiver<Option<Block>>,
    stop: &'a CancellationToken,
}
impl ReceivePackets<'_> {
    pub async fn recv(&mut self) -> Result<Packet<'_>> {
        let block = tokio::select! {
            biased;
            _ = self.stop.cancelled() => return Err(Fault::Cancelled),
            item = self.rx.recv() => item.flatten().ok_or(Fault::ProcessLost)?,
        };
        Ok(Packet {
            block,
            mux: self.mux,
            id: self.id,
        })
    }
}

/// Hold the sender's credit through a (possibly slow) local UDP write.
pub struct Packet<'a> {
    block: Block,
    mux: &'a Mux,
    id: u64,
}
impl Deref for Packet<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.block.bytes
    }
}
impl Drop for Packet<'_> {
    fn drop(&mut self) {
        let mut routes = self.mux.routes.lock().unwrap();
        let Some(route) = routes.entries.get_mut(&self.id) else {
            return;
        };
        route.udp_incoming -= 1;
        if route.cancel.is_cancelled() {
            return;
        }
        // This counter is for IPC receipts. A credit releases queue space,
        // not a guarantee of delivery by the remote UDP service.
        self.mux
            .stats
            .received
            .fetch_add(self.len() as u64, Ordering::Relaxed);
        let _ = self.mux.out.signal(self.id, Signal::Credit);
    }
}
