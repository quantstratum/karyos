### Fixed

- The sender asks every transmit half that it holds for its completions, once
  in each duty cycle and also when it has nothing to send. So a backend that
  gets its buffers back only through a completion no longer runs out of them,
  and work of its own on that half waits for no datagram. The call counts as
  work only for what came back. The new driver counter `network late send
  failures` counts the datagrams that a device took and did not send. Sockets
  report neither (ADR-0145; karyos#1588).
