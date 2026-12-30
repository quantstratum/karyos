### Fixed

- A Cluster node answers a request that the container refuses as its log
  entry applies (ADR-0122: a command the active version cannot run, or an
  entry past a coordinated stop) with that refusal,
  `node::Answer::Refused`, and a registration past a stop with
  `Delivery::RegisterRefused`. Before, the client got no answer, or
  `Unknown` once the server stopped leading. Each waiting client is now
  tied to the log entry proposed for it, by its index and term, so an earlier
  leader's entry of the same request does not answer it. A request sent twice
  to a leader is answered for each entry that applies while it still leads. A
  leader whose container stopped answers every request still pending with
  `Unknown`, once, and proposes nothing more. That includes changes of membership, guard
  entries and lease renewals, so its guard lease lapses and the guards close.
  A registration it had proposed gets no answer, as when a leader stops
  leading.
  `karyos::cluster` gains `Answer::Refused`, `Event::Refused`, `CoreRefusal` and `ActiveVersion`; an exhaustive
  match on `Event` needs the new variant. The request stays open after a
  refusal, may be retried, and accepts a later outcome. The C ABI has no
  code for it yet and reports `KARYOS_CLUSTER_EVENT_UNKNOWN` with
  `KARYOS_E_OUTCOME_UNKNOWN`; an outcome it does not know is no longer
  reported as an applied reply (karyos#1722).
