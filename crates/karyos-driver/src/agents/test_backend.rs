// SPDX-License-Identifier: Apache-2.0

//! Tests: the sockets backend for the agents and the endpoint table, over the
//! operating system's sockets or over scripted ones that a test gives.

use std::cell::Cell;
use std::net::SocketAddr;

use karyos_io::backend::driver::{Backend, EndpointRequest};
use karyos_io::sockets::OsSocket;
use karyos_io::sockets::backend::Sockets;
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsTx};
use karyos_io::sockets::ops::SocketOps;
use karyos_io::sockets::scripted::ScriptedSocket;

use super::endpoints::{EndpointError, Endpoints};
use super::{AgentLinks, EndpointId, Half};

/// The operating system's sockets, as the driver uses them.
pub(crate) type Os = Sockets<OsSocket>;
/// Scripted sockets ([`Endpoints::open_over`]).
pub(crate) type Scripted = Sockets<ScriptedSocket>;

thread_local! {
    /// The socket of the next open on this thread.
    static NEXT: Cell<Option<ScriptedSocket>> = const { Cell::new(None) };
}

/// A backend that gives each endpoint the socket of [`Endpoints::open_over`],
/// and a new one without it.
pub(crate) fn scripted() -> Scripted {
    let any = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    Sockets::new(any, || NEXT.take().unwrap_or_default())
}

/// Runs its function when it is dropped.
pub(crate) struct OnDrop(pub(crate) Box<dyn FnMut() + Send>);

impl std::fmt::Debug for OnDrop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnDrop")
    }
}

impl Drop for OnDrop {
    fn drop(&mut self) {
        (self.0)();
    }
}

impl<B: Backend> Endpoints<B> {
    /// [`Endpoints::open`] over `socket`, for a backend over [`scripted`]. The
    /// socket is dropped when the open does not come to the backend.
    pub(crate) fn open_over(
        &mut self,
        links: &AgentLinks<B>,
        request: EndpointRequest,
        socket: ScriptedSocket,
    ) -> Result<EndpointId, EndpointError> {
        NEXT.set(Some(socket));
        let opened = self.open(links, request);
        drop(NEXT.take());
        opened
    }
}

impl<O: SocketOps + Send + 'static> Half<Sockets<O>> {
    /// The open TX half `tx`.
    pub(crate) fn tx(tx: SocketsTx<O>) -> Self {
        Self::Tx(Box::new(tx))
    }
}
