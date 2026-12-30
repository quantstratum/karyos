### Fixed

- A guard closed after the socket had no room for a datagram and every receiver of
  the publication had expired: its close waited with work in flight until the
  endpoint was reset for another reason. The close now takes the datagram back in
  the cycle that applies it, with one path, with redundant paths and with a list of
  destinations. The datagram does not leave later (karyos#1755).
