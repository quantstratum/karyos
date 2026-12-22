// SPDX-License-Identifier: Apache-2.0

//! The bytes of the `openraft` adapter's messages between real processes
//! (karyos#959 review: the adapter runs unchanged in real processes).
//!
//! OpenRaft serialises its RPCs only with its `serde` feature, which the
//! admission does not include, so the adapter encodes them itself: a tag
//! byte per variant, little-endian `u64`s, `u32` lengths. Only what the
//! adapter sends is encoded: append, vote, pre-vote and handover requests
//! and their answers, and entries whose membership is one voter set
//! (static membership; a joint configuration is refused).

use std::collections::BTreeSet;
use std::sync::Arc;

use openraft::raft::{
    AppendEntriesRequest, TransferLeaderError, TransferLeaderRequest, VoteRequest, VoteResponse,
};
use openraft::{EntryPayload, Membership};

use crate::openraft_core::{AppendAnswer, Command, Message, Request, Response, TypeConfig};

type C = TypeConfig;
type OEntry = <C as openraft::RaftTypeConfig>::Entry;
type OVote = <C as openraft::RaftTypeConfig>::Vote;
type Clid = <<C as openraft::RaftTypeConfig>::LeaderId as openraft::vote::RaftLeaderId>::Committed;
type OLogId = openraft::LogId<Clid>;
type OPayload = <C as openraft::RaftTypeConfig>::Payload;

/// Encodes `message`; `None` for what the adapter never sends (a joint
/// membership).
#[must_use]
pub fn encode(message: &Message) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(message, &mut out).then_some(out)
}

/// [`encode`] into `out`, cleared first: a runner that keeps `out` encodes
/// without allocating once it has grown (C5 v3); `false` for what the
/// adapter never sends.
pub fn encode_into(message: &Message, out: &mut Vec<u8>) -> bool {
    out.clear();
    write(message, out).is_some()
}

fn write(message: &Message, out: &mut Vec<u8>) -> Option<()> {
    match message {
        Message::Request {
            id,
            incarnation,
            request,
        } => {
            out.push(0);
            u64_to(out, *id);
            u64_to(out, *incarnation);
            request_to(out, request)?;
        }
        Message::Response {
            id,
            incarnation,
            request,
            response,
        } => {
            out.push(1);
            u64_to(out, *id);
            u64_to(out, *incarnation);
            request_to(out, request)?;
            match response {
                None => out.push(0),
                Some(response) => {
                    out.push(1);
                    response_to(out, response);
                }
            }
        }
    }
    Some(())
}

/// Decodes a message; `None` for bytes that are not exactly one.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<Message> {
    let mut slot = None;
    decode_into(&mut slot, bytes).then_some(())?;
    slot
}

/// The message in `bytes`, decoded into `slot` (C5 v3): an append whose
/// request the slot alone still holds (OpenRaft and the sent answer have
/// dropped their clones of its `Arc`) is refilled in place, its entries'
/// vector and its normal entries' command buffers kept; any other message
/// is built new, as OpenRaft's types are. `false`, the slot emptied, when
/// they are not one.
pub fn decode_into(slot: &mut Option<Message>, bytes: &[u8]) -> bool {
    let reuse = match slot.take() {
        Some(
            Message::Request {
                request: Request::Append(rpc),
                ..
            }
            | Message::Response {
                request: Request::Append(rpc),
                ..
            },
        ) => Some(rpc),
        _ => None,
    };
    *slot = Reader { bytes }.message(reuse);
    slot.is_some()
}

impl Reader<'_> {
    fn message(&mut self, reuse: Option<Arc<AppendEntriesRequest<C>>>) -> Option<Message> {
        let message = self.message_body(reuse)?;
        self.bytes.is_empty().then_some(message)
    }

    fn message_body(&mut self, reuse: Option<Arc<AppendEntriesRequest<C>>>) -> Option<Message> {
        let input = self;
        Some(match input.u8()? {
            0 => Message::Request {
                id: input.u64()?,
                incarnation: input.u64()?,
                request: input.request(reuse)?,
            },
            1 => Message::Response {
                id: input.u64()?,
                incarnation: input.u64()?,
                request: input.request(reuse)?,
                response: match input.u8()? {
                    0 => None,
                    1 => Some(input.response()?),
                    _ => return None,
                },
            },
            _ => return None,
        })
    }
}

/// The request's bytes: equal bytes are an equal request.
#[must_use]
pub fn request_bytes(request: &Request) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    request_to(&mut out, request)?;
    Some(out)
}

/// The answer's bytes: equal bytes are an equal answer.
#[must_use]
pub fn response_bytes(response: &Response) -> Vec<u8> {
    let mut out = Vec::new();
    response_to(&mut out, response);
    out
}

fn u64_to(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn len_to(out: &mut Vec<u8>, len: usize) -> Option<()> {
    out.extend_from_slice(&u32::try_from(len).ok()?.to_le_bytes());
    Some(())
}

fn log_id_to(out: &mut Vec<u8>, log_id: Option<&OLogId>) {
    match log_id {
        None => out.push(0),
        Some(log_id) => {
            out.push(1);
            u64_to(out, log_id.leader_id.term);
            u64_to(out, log_id.index);
        }
    }
}

fn vote_to(out: &mut Vec<u8>, vote: &OVote) {
    u64_to(out, vote.leader_id.term);
    u64_to(out, vote.leader_id.voted_for);
    out.push(u8::from(vote.committed));
}

fn entry_to(out: &mut Vec<u8>, entry: &OEntry) -> Option<()> {
    log_id_to(out, Some(&entry.log_id));
    match &entry.payload {
        EntryPayload::Blank => out.push(0),
        EntryPayload::Normal(command) => {
            out.push(1);
            len_to(out, command.0.len())?;
            out.extend_from_slice(&command.0);
        }
        EntryPayload::Membership(membership) => {
            let [voters] = membership.get_joint_config().as_slice() else {
                return None;
            };
            out.push(2);
            len_to(out, voters.len())?;
            for voter in voters {
                u64_to(out, *voter);
            }
        }
    }
    Some(())
}

fn request_to(out: &mut Vec<u8>, request: &Request) -> Option<()> {
    match request {
        Request::Append(rpc) => {
            out.push(0);
            vote_to(out, &rpc.vote);
            log_id_to(out, rpc.prev_log_id.as_ref());
            len_to(out, rpc.entries.len())?;
            for entry in &rpc.entries {
                entry_to(out, entry)?;
            }
            log_id_to(out, rpc.leader_commit.as_ref());
        }
        Request::Vote(rpc) | Request::PreVote(rpc) => {
            out.push(if matches!(request, Request::Vote(_)) {
                1
            } else {
                2
            });
            vote_to(out, &rpc.vote);
            log_id_to(out, rpc.last_log_id.as_ref());
            match &rpc.leadership_transfer_from {
                None => out.push(0),
                Some(from) => {
                    out.push(1);
                    vote_to(out, from);
                }
            }
        }
        Request::TransferLeader(rpc) => {
            out.push(3);
            vote_to(out, rpc.from_leader());
            u64_to(out, *rpc.to_node_id());
            log_id_to(out, rpc.last_log_id());
        }
    }
    Some(())
}

fn response_to(out: &mut Vec<u8>, response: &Response) {
    match response {
        Response::Append(answer) => {
            out.push(0);
            match answer.as_ref() {
                AppendAnswer::Success => out.push(0),
                AppendAnswer::Partial(matching) => {
                    out.push(1);
                    log_id_to(out, matching.as_ref());
                }
                AppendAnswer::Conflict => out.push(2),
                AppendAnswer::HigherVote(vote) => {
                    out.push(3);
                    vote_to(out, vote);
                }
            }
        }
        Response::Vote(answer) => {
            out.push(1);
            vote_to(out, &answer.vote);
            out.push(u8::from(answer.vote_granted));
            log_id_to(out, answer.last_log_id.as_ref());
        }
        Response::TransferLeader(answer) => {
            out.push(2);
            // Each refusal keeps its own code and fields, so it crosses the
            // wire as the value OpenRaft returned (karyos#959 review).
            match answer.as_ref() {
                Ok(()) => out.push(0),
                Err(TransferLeaderError::VoteChanged { expected, actual }) => {
                    out.push(1);
                    vote_to(out, expected);
                    vote_to(out, actual);
                }
                Err(TransferLeaderError::LogNotFlushed { expected, actual }) => {
                    out.push(2);
                    log_id_to(out, expected.as_ref());
                    log_id_to(out, actual.as_ref());
                }
            }
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Option<&[u8]> {
        let (head, tail) = self.bytes.split_at_checked(count)?;
        self.bytes = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u64(&mut self) -> Option<u64> {
        <[u8; 8]>::try_from(self.take(8)?)
            .ok()
            .map(u64::from_le_bytes)
    }

    fn len(&mut self) -> Option<usize> {
        let raw = <[u8; 4]>::try_from(self.take(4)?).ok()?;
        usize::try_from(u32::from_le_bytes(raw)).ok()
    }

    fn log_id(&mut self) -> Option<Option<OLogId>> {
        match self.u8()? {
            0 => Some(None),
            1 => {
                let term = self.u64()?;
                let index = self.u64()?;
                Some(Some(openraft::LogId::new(Clid::new(term), index)))
            }
            _ => None,
        }
    }

    fn vote(&mut self) -> Option<OVote> {
        let term = self.u64()?;
        let voted_for = self.u64()?;
        let committed = self.bool()?;
        Some(OVote {
            leader_id: openraft::impls::leader_id_std::LeaderId { term, voted_for },
            committed,
        })
    }

    fn entry(&mut self) -> Option<OEntry> {
        let log_id = self.log_id()??;
        let tag = self.u8()?;
        let payload = self.payload(tag)?;
        Some(OEntry { log_id, payload })
    }

    /// The next entry decoded into `entry`: a normal entry's command into
    /// the command buffer `entry` already holds, if it holds one.
    fn entry_into(&mut self, entry: &mut OEntry) -> Option<()> {
        let log_id = self.log_id()??;
        let tag = self.u8()?;
        if tag == 1
            && let EntryPayload::Normal(command) = &mut entry.payload
        {
            let len = self.len()?;
            let bytes = self.take(len)?;
            command.0.clear();
            command.0.extend_from_slice(bytes);
        } else {
            entry.payload = self.payload(tag)?;
        }
        entry.log_id = log_id;
        Some(())
    }

    fn payload(&mut self, tag: u8) -> Option<OPayload> {
        Some(match tag {
            0 => EntryPayload::Blank,
            1 => {
                let len = self.len()?;
                EntryPayload::Normal(Command(self.take(len)?.to_vec()))
            }
            2 => {
                let count = self.len()?;
                // Each voter is 8 bytes: a count the input cannot hold is
                // refused before anything is allocated for it.
                if count > self.bytes.len() / 8 {
                    return None;
                }
                let mut voters = BTreeSet::new();
                for _ in 0..count {
                    let _ = voters.insert(self.u64()?);
                }
                EntryPayload::Membership(Membership::new_with_defaults(vec![voters], []))
            }
            _ => return None,
        })
    }

    fn request(&mut self, reuse: Option<Arc<AppendEntriesRequest<C>>>) -> Option<Request> {
        Some(match self.u8()? {
            0 => {
                let vote = self.vote()?;
                let prev_log_id = self.log_id()?;
                let count = self.len()?;
                // An entry is at least 18 bytes.
                if count > self.bytes.len() / 18 {
                    return None;
                }
                // The slot's own request, no clone of it left: refilled.
                if let Some(mut rpc) = reuse
                    && let Some(kept) = Arc::get_mut(&mut rpc)
                {
                    kept.vote = vote;
                    kept.prev_log_id = prev_log_id;
                    kept.entries.truncate(count);
                    let refilled = kept.entries.len();
                    for entry in &mut kept.entries {
                        self.entry_into(entry)?;
                    }
                    for _ in refilled..count {
                        kept.entries.push(self.entry()?);
                    }
                    kept.leader_commit = self.log_id()?;
                    return Some(Request::Append(rpc));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(self.entry()?);
                }
                let leader_commit = self.log_id()?;
                Request::Append(Arc::new(AppendEntriesRequest {
                    vote,
                    prev_log_id,
                    entries,
                    leader_commit,
                }))
            }
            tag @ (1 | 2) => {
                let vote = self.vote()?;
                let last_log_id = self.log_id()?;
                let mut rpc = VoteRequest::new(vote, last_log_id);
                rpc.leadership_transfer_from = match self.u8()? {
                    0 => None,
                    1 => Some(self.vote()?),
                    _ => return None,
                };
                let rpc = Arc::new(rpc);
                if tag == 1 {
                    Request::Vote(rpc)
                } else {
                    Request::PreVote(rpc)
                }
            }
            3 => {
                let vote = self.vote()?;
                let to = self.u64()?;
                let last_log_id = self.log_id()?;
                Request::TransferLeader(Arc::new(TransferLeaderRequest::new(vote, to, last_log_id)))
            }
            _ => return None,
        })
    }

    fn response(&mut self) -> Option<Response> {
        Some(match self.u8()? {
            0 => Response::Append(Arc::new(match self.u8()? {
                0 => AppendAnswer::Success,
                1 => AppendAnswer::Partial(self.log_id()?),
                2 => AppendAnswer::Conflict,
                3 => AppendAnswer::HigherVote(self.vote()?),
                _ => return None,
            })),
            1 => {
                let vote = self.vote()?;
                let granted = self.bool()?;
                let last_log_id = self.log_id()?;
                Response::Vote(Arc::new(VoteResponse::new(vote, last_log_id, granted)))
            }
            2 => Response::TransferLeader(Arc::new(match self.u8()? {
                0 => Ok(()),
                1 => Err(TransferLeaderError::VoteChanged {
                    expected: self.vote()?,
                    actual: self.vote()?,
                }),
                2 => Err(TransferLeaderError::LogNotFlushed {
                    expected: self.log_id()?,
                    actual: self.log_id()?,
                }),
                _ => return None,
            })),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote(term: u64) -> OVote {
        OVote {
            leader_id: openraft::impls::leader_id_std::LeaderId { term, voted_for: 1 },
            committed: true,
        }
    }

    fn append() -> Request {
        let log_id = |index| Some(openraft::LogId::new(Clid::new(3), index));
        Request::Append(Arc::new(AppendEntriesRequest {
            vote: vote(3),
            prev_log_id: log_id(4),
            entries: vec![
                OEntry {
                    log_id: openraft::LogId::new(Clid::new(3), 5),
                    payload: EntryPayload::Blank,
                },
                OEntry {
                    log_id: openraft::LogId::new(Clid::new(3), 6),
                    payload: EntryPayload::Normal(Command(vec![1, 2, 3])),
                },
                OEntry {
                    log_id: openraft::LogId::new(Clid::new(3), 7),
                    payload: EntryPayload::Membership(Membership::new_with_defaults(
                        vec![[0, 1, 2].into_iter().collect()],
                        [],
                    )),
                },
            ],
            leader_commit: log_id(5),
        }))
    }

    /// An append's command buffer in `message`, by entry.
    fn command_ptr(message: &Message, at: usize) -> *const u8 {
        let Message::Request {
            request: Request::Append(rpc),
            ..
        } = message
        else {
            panic!("not an append");
        };
        match &rpc.entries[at].payload {
            EntryPayload::Normal(command) => command.0.as_ptr(),
            _ => panic!("not a normal entry"),
        }
    }

    /// C5 v3: an append decoded into a slot whose request no clone holds
    /// any more is refilled in place (the same `Arc`, the same command
    /// buffer); while a clone is held it is decoded new; either way the
    /// message is the one encoded.
    #[test]
    fn an_append_decodes_into_the_slots_own_request() {
        let message = |id| Message::Request {
            id,
            incarnation: 1,
            request: append(),
        };
        let first = encode(&message(1)).unwrap();
        let second = encode(&message(2)).unwrap();
        let mut slot = None;
        assert!(decode_into(&mut slot, &first));
        let held = slot.as_ref().map(|kept| command_ptr(kept, 1)).unwrap();
        let rpc = |slot: &Option<Message>| match slot {
            Some(Message::Request {
                request: Request::Append(rpc),
                ..
            }) => Arc::clone(rpc),
            _ => panic!("not an append"),
        };
        let before = Arc::as_ptr(&rpc(&slot));
        assert!(decode_into(&mut slot, &second));
        assert_eq!(Arc::as_ptr(&rpc(&slot)), before);
        assert_eq!(slot.as_ref().map(|kept| command_ptr(kept, 1)), Some(held));
        assert_eq!(encode(slot.as_ref().unwrap()).unwrap(), second);
        // A clone still held (OpenRaft's, or the answer's echo): new.
        let clone = rpc(&slot);
        assert!(decode_into(&mut slot, &first));
        assert_ne!(Arc::as_ptr(&rpc(&slot)), Arc::as_ptr(&clone));
        assert_eq!(encode(slot.as_ref().unwrap()).unwrap(), first);
        // Not a message: the slot is emptied.
        assert!(!decode_into(&mut slot, &[9]));
        assert!(slot.is_none());
    }

    fn round_trip(message: &Message) {
        let bytes = encode(message).unwrap();
        // Into a reused buffer, longer before: the same bytes (C5 v3).
        let mut reused = vec![0xAA; bytes.len() + 64];
        assert!(encode_into(message, &mut reused));
        assert_eq!(reused, bytes);
        let decoded = decode(&bytes).unwrap();
        assert_eq!(encode(&decoded).unwrap(), bytes);
        // The values too, not only their bytes (karyos#959 review).
        assert_eq!(&decoded, message);
        // Every proper prefix is refused, never read past its end.
        for cut in 0..bytes.len() {
            assert!(decode(&bytes[..cut]).is_none(), "prefix {cut}");
        }
        // As are trailing bytes.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
    }

    #[test]
    fn every_message_the_adapter_sends_round_trips() {
        let vote_request = Arc::new(VoteRequest::new(vote(4), None));
        for request in [
            append(),
            Request::Vote(Arc::clone(&vote_request)),
            Request::PreVote(vote_request),
            Request::TransferLeader(Arc::new(TransferLeaderRequest::new(vote(4), 2, None))),
        ] {
            round_trip(&Message::Request {
                id: 9,
                incarnation: 0x0102_0304_0506_0708,
                request: request.clone(),
            });
            round_trip(&Message::Response {
                id: 9,
                incarnation: 0x0102_0304_0506_0708,
                request,
                response: None,
            });
        }
        for response in [
            Response::Append(Arc::new(AppendAnswer::Success)),
            Response::Append(Arc::new(AppendAnswer::Partial(None))),
            Response::Append(Arc::new(AppendAnswer::Conflict)),
            Response::Append(Arc::new(AppendAnswer::HigherVote(vote(8)))),
            Response::Vote(Arc::new(VoteResponse::new(vote(4), None, true))),
            Response::TransferLeader(Arc::new(Ok(()))),
            Response::TransferLeader(Arc::new(Err(TransferLeaderError::VoteChanged {
                expected: vote(4),
                actual: vote(5),
            }))),
            Response::TransferLeader(Arc::new(Err(TransferLeaderError::LogNotFlushed {
                expected: Some(openraft::LogId::new(Clid::new(4), 9)),
                actual: None,
            }))),
        ] {
            round_trip(&Message::Response {
                id: 1,
                incarnation: 0x0102_0304_0506_0708,
                request: append(),
                response: Some(response),
            });
        }
    }

    #[test]
    fn a_count_the_input_cannot_hold_is_refused_before_allocating() {
        let mut bytes = encode(&Message::Request {
            id: 1,
            incarnation: 0x0102_0304_0506_0708,
            request: append(),
        })
        .unwrap();
        // The entry count follows tag, id, incarnation, request tag, vote and prev log id.
        let at = 1 + 8 + 8 + 1 + 17 + 17;
        bytes[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&bytes).is_none());
    }

    #[test]
    fn append_answers_and_ordinary_votes_keep_alpha37_golden_bytes() {
        // Response::Append tags 0..=3 keep exact alpha.37 wire bytes.
        assert_eq!(
            response_bytes(&Response::Append(Arc::new(AppendAnswer::Success))),
            vec![0, 0]
        );
        assert_eq!(
            response_bytes(&Response::Append(Arc::new(AppendAnswer::Partial(None)))),
            vec![0, 1, 0]
        );
        let mut expected_partial = vec![0, 1, 1];
        expected_partial.extend_from_slice(&3u64.to_le_bytes());
        expected_partial.extend_from_slice(&5u64.to_le_bytes());
        assert_eq!(
            response_bytes(&Response::Append(Arc::new(AppendAnswer::Partial(Some(
                openraft::LogId::new(Clid::new(3), 5)
            ))))),
            expected_partial
        );
        assert_eq!(
            response_bytes(&Response::Append(Arc::new(AppendAnswer::Conflict))),
            vec![0, 2]
        );
        let mut expected_higher = vec![0, 3];
        expected_higher.extend_from_slice(&8u64.to_le_bytes());
        expected_higher.extend_from_slice(&1u64.to_le_bytes());
        expected_higher.push(1);
        assert_eq!(
            response_bytes(&Response::Append(Arc::new(AppendAnswer::HigherVote(vote(
                8
            ))))),
            expected_higher
        );

        // An ordinary VoteRequest (leadership_transfer_from: None) ends with 0.
        let ordinary = Request::Vote(Arc::new(VoteRequest::new(vote(4), None)));
        let mut expected_vote = vec![1];
        expected_vote.extend_from_slice(&4u64.to_le_bytes());
        expected_vote.extend_from_slice(&1u64.to_le_bytes());
        expected_vote.push(1); // committed
        expected_vote.push(0); // last_log_id: None
        expected_vote.push(0); // leadership_transfer_from: None
        assert_eq!(request_bytes(&ordinary).unwrap(), expected_vote);
    }

    #[test]
    fn a_transfer_vote_round_trips_and_grows_by_one_vote() {
        let ordinary = VoteRequest::new(vote(5), Some(openraft::LogId::new(Clid::new(4), 9)));
        let mut transfer = ordinary.clone();
        transfer.leadership_transfer_from = Some(vote(4));
        let ordinary_bytes = request_bytes(&Request::Vote(Arc::new(ordinary))).unwrap();
        let transfer_req = Request::Vote(Arc::new(transfer.clone()));
        let transfer_bytes = request_bytes(&transfer_req).unwrap();
        // Transfer vote adds the 17-byte authorizing vote (term + voted_for + committed).
        assert_eq!(transfer_bytes.len(), ordinary_bytes.len() + 17);
        assert_eq!(ordinary_bytes[ordinary_bytes.len() - 1], 0);
        assert_eq!(transfer_bytes[ordinary_bytes.len() - 1], 1);

        round_trip(&Message::Request {
            id: 7,
            incarnation: 42,
            request: transfer_req,
        });
        round_trip(&Message::Request {
            id: 8,
            incarnation: 42,
            request: Request::PreVote(Arc::new(transfer)),
        });

        // A transfer tag other than 0 or 1 is refused for both Vote and PreVote.
        for req in [
            Request::Vote(Arc::new(VoteRequest::new(vote(5), None))),
            Request::PreVote(Arc::new(VoteRequest::new(vote(5), None))),
        ] {
            let mut bad = encode(&Message::Request {
                id: 7,
                incarnation: 42,
                request: req,
            })
            .unwrap();
            let last = bad.len() - 1;
            bad[last] = 2;
            assert!(decode(&bad).is_none());
        }
    }

    #[test]
    fn invalid_wire_tags_for_requests_and_append_answers_are_refused() {
        // Request tags are 0..=3; tag 4 is refused.
        let mut bad_req = encode(&Message::Request {
            id: 1,
            incarnation: 2,
            request: Request::Vote(Arc::new(VoteRequest::new(vote(5), None))),
        })
        .unwrap();
        // Byte 0: message tag (0), bytes 1..9: id, bytes 9..17: incarnation, byte 17: request tag.
        bad_req[17] = 4;
        assert!(decode(&bad_req).is_none());

        // Response::Append tags are 0..=3; tag 4 is refused.
        let mut bad_append_answer = encode(&Message::Response {
            id: 1,
            incarnation: 2,
            request: append(),
            response: Some(Response::Append(Arc::new(AppendAnswer::Success))),
        })
        .unwrap();
        let last = bad_append_answer.len() - 1;
        bad_append_answer[last] = 4;
        assert!(decode(&bad_append_answer).is_none());

        // AppendAnswer::Partial carries an Option<LogId> tag (0 or 1); tag 2 is refused.
        let mut bad_partial_opt = encode(&Message::Response {
            id: 1,
            incarnation: 2,
            request: append(),
            response: Some(Response::Append(Arc::new(AppendAnswer::Partial(None)))),
        })
        .unwrap();
        let last = bad_partial_opt.len() - 1;
        bad_partial_opt[last] = 2;
        assert!(decode(&bad_partial_opt).is_none());
    }
}
