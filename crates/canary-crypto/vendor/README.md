# Vendored Falcon

Falcon-512 and Falcon-1024 are the PQClean “clean” implementations, copied
verbatim from commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`
(https://github.com/PQClean/PQClean). The C sources are the Falcon reference
implementation (Thomas Pornin, MIT license, headers in each file) packaged by
PQClean.

Canary does not modify the Falcon arithmetic. The only addition is the entropy
hook: PQClean calls `PQCLEAN_randombytes`, and this crate defines that symbol
in Rust. It draws from a SHAKE256 tape built from the wallet sub-seed. If the
tape is missing or too short, the hook writes zeros, returns an error, and
key generation fails. It never falls back to the operating-system RNG.

`randombytes.h`, `fips202.h`, and `fips202.c` are the PQClean common SHAKE-256
code, copied so the Falcon sources compile without the rest of the PQClean
tree. `fips202.c` is compiled once and linked by both Falcon variants.
