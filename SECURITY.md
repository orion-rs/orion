### Reporting security issues
All security issues should be reported using either GitHub [private vulnerability reporting](https://github.com/orion-rs/orion/security/advisories/new) or email the author at [brycx@protonmail.com](mailto:brycx@protonmail.com).

We try to follow the [RFPolicy](https://en.wikipedia.org/wiki/RFPolicy), but with an initial response time of 2 weeks maximum. In practice, however, the initial response will most often be faster.

Please clearly indicate in the subject line, that it is about a security issue. Providing many details about the issue makes it easier and faster to fix.

Once a security issue has been confirmed and a fixed version has been released, an advisory will be submitted to the [RustSec Advisory Database](https://rustsec.org/).

Thank you for taking the time to report and improve this project!

### Threat model
The following are threats, which are considered out-of-scope for Orion.

- Any side-channel other than timing-based
- Hardware-related issues
- Leaking sensitive memory[1]
- Timing-based side-channels when not building in release mode (including `debug_assertions = true`)
- Timing-based side-channels when building for a target that is not [tested to be constant-time](#constant-time-targets)
- Timing-based side-channels when building with [`overflow_checks = true`](#overflow-checks)

[1] Wiping sensitive memory is performed on a best-effort approach. However, sensitive memory being wiped or not leaked, cannot be guaranteed. See more in the [wiki](https://github.com/orion-rs/orion/wiki/Security#memory).

### Constant-time targets
CI checks the `release` machine code of Orion with [cargo-checkct](https://github.com/Ledger-Donjon/cargo-checkct) (uses BINSEC) to ensure no variable-time code is introduced in secret-dependent code. The following targets fail CI when a leak is found.

**Tested targets**:
| Target | Notes |
|---|---|
| `x86_64-unknown-linux-gnu` | |
| `aarch64-unknown-none` | Built without `strict-align` and with non-leaf frame pointers, so the code is the same as for `aarch64-unknown-linux-gnu` |
| `thumbv7em-none-eabihf` | Cortex-M4/M7 |

The checks use each target's default `target-cpu` and target features. The targets that `cargo-checkct` supports is what currently sets our fundamental constant-time testing scope. The other tests in `orion-dudect` are statistical, which are too noisy on shared GitHub Actions runners and have/still do require(d) testing on bare metal hardware as well (which then further puts requirements on bare-metal hardware available for testing).

CI also runs the following targets for information only. These target ISAs lack conditional-move/jump instructions or have variable-time multipliers, meaning leaks can often be observed. 

They do not fail CI but are used for development purposes and further local testing:
- `thumbv7m-none-eabi` (Cortex-M3)
- `thumbv6m-none-eabi` (Cortex-M0/M0+)
- `riscv32imac-unknown-none-elf`

Timing side-channels falling outside the scope of the explicitly targeted platforms will not constitute a vulnerability, but reports of them to maintainer email or as issues/patches are very welcome. 

#### `overflow-checks`
Rust's default-`release` profile sets `overflow-checks = false`, which Orion assumes is done as well. 

Some platforms and architectures produce variable-time code, introduced by either limitations of or the platform itself, that was designed to run in constant-time. We have recently received multiple reports of this.

### Supported versions
Currently, only the latest version, released on [crates.io](https://crates.io/crates/orion), receives testing and is supported with security fixes.

There is no guarantee that a version, containing a security fix, will be SemVer-compatible to the previous one.

Backporting security fixes to older versions will be considered on an ad hoc basis.

### Yanking policy
Any version which is affected by a security issue, will be yanked. Even though we try to provide it, there is no guarantee that a SemVer-compatible version, containing a fix, will be available at the time of yanking.

### Recommended best practices
These are recommendations on how to use Orion correctly:

- Use `cargo audit` to ensure the current version has no published security vulnerabilities
- Never use `opt-level=0`, always build in release mode
- Always use the latest version of Orion
