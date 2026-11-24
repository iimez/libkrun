#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

#[cfg(not(unix))]
use std::convert::Infallible;
use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::thread;
#[cfg(windows)]
use utils::windows::AsRawFd;

use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

use super::super::{FsError, Queue};
use super::augment_fs::AugmentFs;
use super::defs::{HPQ_INDEX, REQ_INDEX};
use super::descriptor_utils::{Reader, Writer};
#[cfg(unix)]
use super::dynamic_root::{DynamicRootFs, DynamicShares};
use super::inode_alloc::InodeAllocator;
use super::null_fs::NullFs;
use super::passthrough::{self, PassthroughFs};
#[cfg(unix)]
use super::policy::{FsPolicy, PolicyFs};
use super::read_only::PassthroughFsRo;
use super::server::Server;
use super::virtual_entry::VirtualDirEntry;
use crate::virtio::{DeviceShm, InterruptTransport, VirtioShmRegion};

enum FsServer {
    ReadWrite(Server<AugmentFs<PassthroughFs>>),
    ReadOnly(Server<AugmentFs<PassthroughFsRo>>),
    Null(Server<AugmentFs<NullFs>>),
    #[cfg(unix)]
    Dynamic(Server<AugmentFs<DynamicRootFs>>),
    #[cfg(unix)]
    CheckedDynamic(Server<AugmentFs<PolicyFs<DynamicRootFs>>>),
    #[cfg(unix)]
    CheckedReadWrite(Server<AugmentFs<PolicyFs<PassthroughFs>>>),
    #[cfg(unix)]
    CheckedReadOnly(Server<AugmentFs<PolicyFs<PassthroughFsRo>>>),
}

impl FsServer {
    fn handle_message(
        &self,
        r: Reader,
        w: Writer,
        allow_idmap: bool,
        shm_region: Option<&VirtioShmRegion>,
        exit_code: &Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> super::Result<usize> {
        macro_rules! dispatch {
            ($($(#[$attr:meta])* $variant:ident),* $(,)?) => {
                match self {
                    $($(#[$attr])* FsServer::$variant(s) => s.handle_message(
                        r,
                        w,
                        allow_idmap,
                        shm_region,
                        exit_code,
                        #[cfg(target_os = "macos")]
                        map_sender,
                    ),)*
                }
            };
        }
        dispatch!(
            ReadWrite,
            ReadOnly,
            Null,
            #[cfg(unix)]
            Dynamic,
            #[cfg(unix)]
            CheckedDynamic,
            #[cfg(unix)]
            CheckedReadWrite,
            #[cfg(unix)]
            CheckedReadOnly,
        )
    }
}

pub struct FsWorker {
    queues: Vec<Queue>,
    queue_evts: Vec<Arc<EventFd>>,
    interrupt: InterruptTransport,
    mem: GuestMemoryMmap,
    allow_idmap: bool,
    shm_region: Option<DeviceShm>,
    server: FsServer,
    stop_fd: EventFd,
    exit_code: Arc<AtomicI32>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
}

impl FsWorker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        queues: Vec<Queue>,
        queue_evts: Vec<Arc<EventFd>>,
        interrupt: InterruptTransport,
        mem: GuestMemoryMmap,
        allow_idmap: bool,
        shm_region: Option<DeviceShm>,
        passthrough_cfg: Option<passthrough::Config>,
        read_only: bool,
        #[cfg(unix)] dynamic_shares: Option<DynamicShares>,
        #[cfg(unix)] policy: Option<Arc<dyn FsPolicy>>,
        virtual_entries: Vec<VirtualDirEntry<'static>>,
        stop_fd: EventFd,
        exit_code: Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: Option<Sender<WorkerMessage>>,
    ) -> Result<Self, io::Error> {
        let inode_alloc = Arc::new(InodeAllocator::new());
        // No other host has dynamic shares or checks a policy; this lets one match serve every
        // host.
        #[cfg(not(unix))]
        let (dynamic_shares, policy) = (None::<Infallible>, None::<Infallible>);
        let server = match (passthrough_cfg, dynamic_shares, policy) {
            #[cfg(unix)]
            (Some(cfg), Some(shares), None) => FsServer::Dynamic(Server::new(AugmentFs::new(
                DynamicRootFs::new(cfg, &shares),
                &inode_alloc,
                virtual_entries,
            ))),
            #[cfg(unix)]
            (Some(cfg), Some(shares), Some(policy)) => {
                FsServer::CheckedDynamic(Server::new(AugmentFs::new(
                    PolicyFs::new(DynamicRootFs::new(cfg, &shares), policy),
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            #[cfg(unix)]
            (Some(cfg), None, Some(policy)) if read_only => {
                let inner = PassthroughFsRo::new(cfg, inode_alloc.clone())?;
                FsServer::CheckedReadOnly(Server::new(AugmentFs::new(
                    PolicyFs::new(inner, policy),
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            #[cfg(unix)]
            (Some(cfg), None, Some(policy)) => {
                let inner = PassthroughFs::new(cfg, inode_alloc.clone())?;
                FsServer::CheckedReadWrite(Server::new(AugmentFs::new(
                    PolicyFs::new(inner, policy),
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            (Some(cfg), None, None) if read_only => {
                let inner = PassthroughFsRo::new(cfg, inode_alloc.clone())?;
                FsServer::ReadOnly(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            (Some(cfg), None, None) => {
                let inner = PassthroughFs::new(cfg, inode_alloc.clone())?;
                FsServer::ReadWrite(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            (None, ..) => FsServer::Null(Server::new(AugmentFs::new(
                NullFs,
                &inode_alloc,
                virtual_entries,
            ))),
        };
        Ok(Self {
            queues,
            queue_evts,
            interrupt,
            mem,
            allow_idmap,
            shm_region,
            server,
            stop_fd,
            exit_code,
            #[cfg(target_os = "macos")]
            map_sender,
        })
    }

    pub fn run(self) -> thread::JoinHandle<()> {
        thread::Builder::new()
            .name("fs worker".into())
            .spawn(|| self.work())
            .unwrap()
    }

    fn work(mut self) {
        let virtq_hpq_ev_fd = self.queue_evts[HPQ_INDEX].as_raw_fd();
        let virtq_req_ev_fd = self.queue_evts[REQ_INDEX].as_raw_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();

        let mut epoll = Epoll::new().unwrap();

        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_hpq_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_hpq_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_req_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_req_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            stop_ev_fd,
            &EpollEvent::new(EventSet::IN, stop_ev_fd as u64),
        );

        let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
        loop {
            match epoll.wait(epoll_events.len(), -1, epoll_events.as_mut_slice()) {
                Ok(ev_cnt) => {
                    for event in &epoll_events[0..ev_cnt] {
                        let source = event.fd();
                        let event_set = event.event_set();
                        match event_set {
                            EventSet::IN if source == virtq_hpq_ev_fd => {
                                self.handle_event(HPQ_INDEX);
                            }
                            EventSet::IN if source == virtq_req_ev_fd => {
                                self.handle_event(REQ_INDEX);
                            }
                            EventSet::IN if source == stop_ev_fd => {
                                debug!("stopping worker thread");
                                let _ = self.stop_fd.read();
                                return;
                            }
                            _ => {
                                log::warn!(
                                    "Received unknown event: {event_set:?} from fd: {source:?}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }

    fn handle_event(&mut self, queue_index: usize) {
        debug!("Fs: queue event: {queue_index}");
        if let Err(e) = self.queue_evts[queue_index].read() {
            error!("Failed to get queue event: {e:?}");
        }

        loop {
            self.queues[queue_index]
                .disable_notification(&self.mem)
                .unwrap();

            self.process_queue(queue_index);

            if !self.queues[queue_index]
                .enable_notification(&self.mem)
                .unwrap()
            {
                break;
            }
        }
    }

    fn process_queue(&mut self, queue_index: usize) {
        let queue = &mut self.queues[queue_index];
        while let Some(head) = queue.pop(&self.mem) {
            let reader = Reader::new(&self.mem, head.clone())
                .map_err(FsError::QueueReader)
                .unwrap();
            let writer = Writer::new(&self.mem, head.clone())
                .map_err(FsError::QueueWriter)
                .unwrap();

            let len = match self.server.handle_message(
                reader,
                writer,
                self.allow_idmap,
                self.shm_region.as_ref().map(|shm| &shm.region),
                &self.exit_code,
                #[cfg(target_os = "macos")]
                &self.map_sender,
            ) {
                Ok(len) => len,
                Err(e) => {
                    error!("error handling message: {e:?}");
                    0
                }
            };

            if let Err(e) = queue.add_used(&self.mem, head.index, len as u32) {
                error!("failed to add used elements to the queue: {e:?}");
            }

            if queue.needs_notification(&self.mem).unwrap() {
                self.interrupt.signal_used_queue();
            }
        }
    }
}
