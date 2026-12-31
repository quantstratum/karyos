// SPDX-License-Identifier: Apache-2.0

//! The states of a declared path and their transitions, in one table (ADR-0158 decisions 5
//! and 8).
//!
//! What the operator reads ([`path_state`](super::path_state)), what the receiver is told
//! ([`path_socket`](super::path_socket)) and what the path holds follow from its row in
//! [`ROWS`]. The state itself is kept nowhere: it is found from the endpoints and from
//! what the receiver tells, so there is no second one that could contradict it.

use super::path_state::{MissingPath, NoPathSocket, PathControls};

/// A state of a declared path, as [`PathControls`] without the reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathStage {
    /// It is not there, and the driver still tries.
    Tried,
    /// It is not there, and the driver does not try again.
    Refused,
    /// It has a control socket, on its interface or with its address alone.
    OnSocket,
    /// Its control socket failed for good, and is being opened again.
    Reopening,
    /// It has no control socket, and uses its receive endpoint.
    OnReceive,
    /// It has a control socket, and an image that sends from the receive endpoint.
    StillBound,
    /// It has no control socket, and waits for an address of its interface.
    Waits,
    /// No interface has its address, and its sockets stay.
    NoAddress,
    /// Its receive endpoint has no socket, and waits for one.
    Away,
    /// Its receive endpoint failed for good.
    Failed,
}

/// Where the controls of a path leave from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sends {
    Nothing,
    /// Its control socket.
    Socket,
    /// Its receive endpoint.
    Receive,
    /// Where they left from before it came into this state.
    AsBefore,
}

/// Who holds the port of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Port {
    /// Nobody holds it for the path: another endpoint can have it.
    Free,
    /// Its receive endpoint, if a try has opened that.
    IfOpened,
    /// Its receive endpoint.
    Held,
}

/// Who moves a path from one state to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mover {
    /// The next try of a path that is not there.
    PathRetry,
    /// The next try of its control socket, or its move to another interface.
    SocketRetry,
    /// The control socket: it failed for good, came back, or did not in time.
    Recovery,
    /// The receive endpoint: its reset, by the look at its interface too, or its failure.
    Reset,
    /// The look at the interfaces: it found the address of the path on none, or back.
    Look,
    /// The receiver: an image was established from another endpoint, or ended.
    Receiver,
}

/// What holds of a path in one state.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the tests hold the driver to the columns it does not read"
    )
)]
pub(super) struct Row {
    pub(super) stage: PathStage,
    pub(super) sends: Sends,
    /// Whether an image can be bound there. Without it a binding ends when the path comes
    /// into the state.
    pub(super) binding: bool,
    pub(super) port: Port,
    /// Whether it holds the registration of its NAK control group.
    pub(super) registration: bool,
    /// The states after it, with who moves the path there. An add begins in any of them but
    /// `StillBound`, `Waits`, `NoAddress` and `Away`, and a removal ends each of them.
    pub(super) next: &'static [(PathStage, Mover)],
}

/// The table, in the order of [`PathStage`].
pub(super) const ROWS: [Row; 10] = {
    use Mover::{Look, PathRetry, Receiver, Recovery, Reset, SocketRetry};
    use PathStage::{
        Away, Failed, NoAddress, OnReceive, OnSocket, Refused, Reopening, StillBound, Tried, Waits,
    };
    [
        Row {
            stage: Tried,
            sends: Sends::Nothing,
            binding: false,
            port: Port::IfOpened,
            registration: true,
            next: &[
                (OnSocket, PathRetry),
                (Reopening, PathRetry),
                (OnReceive, PathRetry),
                (Refused, PathRetry),
            ],
        },
        Row {
            stage: Refused,
            sends: Sends::Nothing,
            binding: false,
            port: Port::Free,
            registration: false,
            next: &[],
        },
        Row {
            stage: OnSocket,
            sends: Sends::Socket,
            binding: true,
            port: Port::Held,
            registration: true,
            next: &[
                (Reopening, Recovery),
                (OnReceive, SocketRetry),
                (Waits, SocketRetry),
                (NoAddress, Look),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: Reopening,
            sends: Sends::Nothing,
            binding: true,
            port: Port::Held,
            registration: true,
            next: &[
                (OnSocket, Recovery),
                (OnReceive, Recovery),
                (Waits, Recovery),
                (NoAddress, Look),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: OnReceive,
            sends: Sends::Receive,
            binding: true,
            port: Port::Held,
            registration: true,
            next: &[
                (OnSocket, SocketRetry),
                (StillBound, SocketRetry),
                (Reopening, SocketRetry),
                (Waits, SocketRetry),
                (NoAddress, Look),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: StillBound,
            sends: Sends::Receive,
            binding: true,
            port: Port::Held,
            registration: true,
            next: &[
                (OnSocket, Receiver),
                (Reopening, Receiver),
                (OnReceive, SocketRetry),
                (Waits, SocketRetry),
                (NoAddress, Look),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: Waits,
            sends: Sends::Nothing,
            binding: false,
            port: Port::Held,
            registration: true,
            next: &[
                (OnSocket, SocketRetry),
                (Reopening, SocketRetry),
                (OnReceive, SocketRetry),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: NoAddress,
            sends: Sends::AsBefore,
            binding: true,
            port: Port::Held,
            registration: true,
            next: &[
                (OnSocket, Look),
                (Reopening, Look),
                (OnReceive, Look),
                (StillBound, Look),
                (Waits, SocketRetry),
                (Away, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: Away,
            sends: Sends::AsBefore,
            binding: true,
            port: Port::Free,
            registration: true,
            next: &[
                (OnSocket, Reset),
                (Reopening, Reset),
                (OnReceive, Reset),
                (StillBound, Reset),
                (Waits, Reset),
                (Failed, Reset),
            ],
        },
        Row {
            stage: Failed,
            sends: Sends::AsBefore,
            binding: true,
            port: Port::Free,
            registration: true,
            next: &[],
        },
    ]
};

impl PathStage {
    /// The state of a path whose controls are as `controls` says.
    pub(super) const fn of(controls: PathControls) -> Self {
        match controls {
            PathControls::Interface(_) | PathControls::Address(_) => Self::OnSocket,
            PathControls::ReceiveEndpoint(NoPathSocket::StillBound) => Self::StillBound,
            PathControls::ReceiveEndpoint(_) => Self::OnReceive,
            PathControls::Reopening => Self::Reopening,
            PathControls::Waits(_) => Self::Waits,
            PathControls::Away(_) => Self::Away,
            PathControls::NoAddress => Self::NoAddress,
            PathControls::Missing(MissingPath::Waits) => Self::Tried,
            PathControls::Missing(MissingPath::Failed) => Self::Failed,
            PathControls::Missing(_) => Self::Refused,
        }
    }

    /// The state of a path that has no control socket, for the reason `why`: one that names
    /// no address, with none to give it, waits instead of using its receive endpoint.
    pub(super) const fn without_socket(why: NoPathSocket) -> Self {
        match why {
            NoPathSocket::NoAddress { .. } | NoPathSocket::UnknownInterface => Self::Waits,
            _ => Self::OnReceive,
        }
    }

    /// Its row in the table.
    pub(super) const fn row(self) -> &'static Row {
        let [
            tried,
            refused,
            socket,
            reopening,
            receive,
            still,
            waits,
            unaddressed,
            away,
            failed,
        ] = &ROWS;
        match self {
            Self::Tried => tried,
            Self::Refused => refused,
            Self::OnSocket => socket,
            Self::Reopening => reopening,
            Self::OnReceive => receive,
            Self::StillBound => still,
            Self::Waits => waits,
            Self::NoAddress => unaddressed,
            Self::Away => away,
            Self::Failed => failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl PathStage {
        /// Whether the table leads from this state to `to` in at most two steps: a duty
        /// cycle can do two.
        pub(in crate::net) fn leads_to(self, to: Self) -> bool {
            let next = |from: Self| from.row().next.iter().map(|(stage, _)| *stage);
            self == to || next(self).any(|one| one == to || next(one).any(|two| two == to))
        }
    }

    /// Each state has its own row, names no state twice and not itself, and what the columns
    /// say fits together: nothing leaves without a binding, only a path that is given up has
    /// no registration, and only one that is given up or failed has no next state.
    #[test]
    fn the_table_of_the_states_fits_together() {
        for row in &ROWS {
            let stage = row.stage;
            assert_eq!(stage.row().stage, stage);
            let next: Vec<_> = row.next.iter().map(|(to, _)| *to).collect();
            assert!(!next.contains(&stage), "{stage:?}");
            assert!(!next.contains(&PathStage::Tried), "{stage:?}");
            for (at, to) in next.iter().enumerate() {
                assert!(!next[..at].contains(to), "{stage:?} to {to:?}");
            }
            assert_eq!(row.registration, stage != PathStage::Refused);
            let ended = [PathStage::Refused, PathStage::Failed].contains(&stage);
            assert_eq!(next.is_empty(), ended, "{stage:?}");
            assert!(row.binding || row.sends == Sends::Nothing, "{stage:?}");
            assert!(row.registration || row.port == Port::Free, "{stage:?}");
        }
    }
}
