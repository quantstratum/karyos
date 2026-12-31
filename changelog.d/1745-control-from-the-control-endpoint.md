### Fixed

- Drivers on one Linux host that receive multicast groups on one port each get the
  publisher's replies to their NAKs and round trip requests. Until now only one of
  them did: an image of another one never closed after a loss that could not be
  repaired, and had no round trip sample. A multicast image now sends its SMs, its
  NAKs to the publisher and its RTTM REQUESTs from the driver's unicast control
  endpoint, where its CHALLENGE or SOLICIT left from, and the replies come there. No
  frame changes, and earlier publishers work as they are.
  - **Before an upgrade:** the source port of these frames changes from the port of
    the group to an ephemeral one. Firewalls have to let them and their replies
    through; one that keeps state does, as answers, while its state lives. Behind one
    that lets in only the port of the group an image lives, but has no round trip
    samples and no answers to its NAKs. On a host that has a route to the publisher only for the port of the group there
    is no image. `NetworkConfig::control_endpoint = false` puts everything back on
    the port of the group, with the fault above.
  - Not changed: channels with two or more entries in `paths`, unicast channels, and
    NAKs to a NAK control group. A channel that names its interface does change.
  - A control endpoint that fails for good is opened again at the address it had, for
    half of `image_liveness_timeout`. The images on it wait and then go on; new ones
    wait too. If it does not come back, the images with no other path end, and new ones
    use another port. The error log has the result as `ControlEndpointRecovery` (20),
    and `EmbeddedDriver::network_control_recoveries` counts them.
  - The round trip requests from a control endpoint to one publisher take turns, at
    most `rttm_request_rate` per second, 12 by default. Keep it below the
    `rttm_reply_rate` of the publishers, 16 by default. Before, more than 16 images of
    one publisher left some without a sample (karyos#1745).
