### Fixed

- `karyos-client`: the image changes of a network subscription keep their order whatever number of them waits behind a retirement whose clean end is not positioned yet. When as many changes waited as the queue holds (three times `max_images`), a later change was queued ahead of them, so an application could read an arrival before the retirement that preceded it. Now the change that brings those that wait to that number releases the first retirement, reported without its position, with the changes behind it up to the next retirement that still waits (karyos#1419).
