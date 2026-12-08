### Fixed

- `karyos-client`: an image whose attach completes while its network subscription is being dropped on another thread is released by the client. Before, the client could reach the subscription's inbox just before the drop took what had arrived, and leave the image there after it: nobody took it or released it, and its handle went without the release that removes it from the driver (karyos#1431).
