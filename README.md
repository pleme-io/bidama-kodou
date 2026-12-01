# bidama-kodou

kodou (鼓動): heartbeat, pulsation — the dual-pulse wire: a Flash channel (framing byte 0x02, at most 1280 bytes) paced by ibuki's token bucket and a Tide channel (0x01) paced by ibuki's LEDBAT controller from the one-way delay each acknowledgement measures, over one UDP socket and the comm_flash and comm_scavenger capabilities; and the gossip of crash proofs on it: an alert on Flash, the artifact on Tide when a peer asks, verified by its content hash and kept in kensa's `kensa-immunity.v1` file

kodou (鼓動): a blue bidama: heartbeat, pulsation — the dual-pulse wire

## Use

In a project's Bluefile:

```
source("bidama-kodou", "github:pleme-io/bidama-kodou", "bidamas")
```

Then run `blue lock .` and load it from a `.b` file:

```
use("kodou", ...)
```

## Develop

```
nix flake check
BLUE_PATH=bidamas blue test bidamas/kodou/kodou.b
```

`nix flake update blue` takes a new blue.

## History

Split from pleme-io/blue's `bidamas/kodou` with its history.
