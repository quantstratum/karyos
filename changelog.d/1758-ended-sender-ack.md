### Fixed

- The acknowledgement of a guard's close no longer loses a sender that ended with work
  in flight. A publication that was removed, or whose agent failed, left the
  acknowledgement at once, and so did a sender that the host deregistered: the close
  could be effective, or be about no sender at all, while the backend could still send
  what that sender had exposed. Such a sender now stays in the answer, and the close is
  not effective until its work is settled. For a network publication that is when its
  queues have closed or its endpoint has ended the epoch, for each path, and its DATA
  and controls apart; if its agent failed or stopped first, when all its endpoints are
  gone. An answer that was effective can go back to not effective after such a failure:
  it was right for that incarnation of the sender, and a caller that acted on it has
  nothing more to do. For a sender of the host it is when its own cell says that the
  close is applied with nothing in flight. Once settled it stays in the answer, with its
  positions, until the next close of the same guard. The gauges and `DriverClose`
  say the same. A managed close is resolved by the same rule, also when a sender that was
  deregistered is settled; its record is history, and stays resolved when the agent
  fails later and the acknowledgement goes back (karyos#1758).
- A guarded publication without room for its guard sender is refused before its frontier
  is installed, so its next incarnation can be tried again (karyos#1758).
