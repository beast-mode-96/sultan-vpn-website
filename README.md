# VPN 96 — public website

Public frontend only. Core/server code and secrets stay in the private repo.
Own-use prototype, not a public VPN service yet.

## Offline planner
The website provides local public-key syntax checking and a candidate IP using the user-provided known IP list. No key or request is sent or stored; the form does not reserve an address or provision a peer. The private core refuses live peer changes until exact MSR peer-control policy and verified approval are available. No real server, tunnel, IPv6/DNS leak protection, or device testing has been verified.
