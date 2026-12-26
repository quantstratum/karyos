### Fixed

- A publication with destinations required by endpoint sent nothing to any
  destination, for 20 s or for good, when a required receiver joined after
  another receiver with the same receiver id. Without a configured identity this
  was the usual case, since the first image of every driver has the same id. A
  required destination now compares a receiver only with the one that joined at
  that endpoint before. A required receiver that restarts is still refused, and
  the new driver counter `status messages refused boot changed` counts its status
  messages. The documentation of `ReceiverIdentity` says that the default id is
  not unique between drivers. (#1605)
