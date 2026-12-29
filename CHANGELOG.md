# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.3](https://github.com/negineri/mapeced/compare/v0.4.2...v0.4.3) - 2026-12-29

### Other

- *(deps)* update rust crate zbus to v6.9.0 ([#98](https://github.com/negineri/mapeced/pull/98))
- *(deps)* update rust crate thiserror to v2.0.24 ([#95](https://github.com/negineri/mapeced/pull/95))
- 重複コードと巨大関数を整理し、nftables モジュールを分割する ([#93](https://github.com/negineri/mapeced/pull/93))

## [0.4.2](https://github.com/negineri/mapeced/compare/v0.4.1...v0.4.2) - 2026-12-18

### Other

- update Cargo.lock dependencies

## [0.4.1](https://github.com/negineri/mapeced/compare/v0.4.0...v0.4.1) - 2026-12-11

### Fixed

- *(deps)* update tokio, zbus, serde, and rustix and migrate to AsyncFd::register ([#72](https://github.com/negineri/mapeced/pull/72))
- *(deps)* update rust crate toml to v1 ([#68](https://github.com/negineri/mapeced/pull/68))
- *(deps)* update rust crate nix to 0.32 ([#64](https://github.com/negineri/mapeced/pull/64))

## [0.4.0](https://github.com/negineri/mapeced/compare/v0.3.0...v0.4.0) - 2026-12-05

### Added

- *(examples)* add v6plus MAP-E example for WAN with RA /64 only
- *(dslite)* add DS-Lite support (RFC 6333 / RFC 6334)
- *(fixed_ip)* allow omitting ipv4_addr for /29-/26 unnumbered routed subnets
- [**breaking**] support multiple tunnels ([mape] + [[fixed_ip]]) (Closes #33)

### Fixed

- *(dslite)* avoid reusing mapeced-managed CE addresses and request OPTION_AFTR_NAME
- *(daemon)* re-sync nftables after failed apply and fix MSS clamp example

### Other

- *(deps)* update rust crate serde to v1.0.229 ([#59](https://github.com/negineri/mapeced/pull/59))
- *(deps)* update rust crate futures to v0.3.34 ([#58](https://github.com/negineri/mapeced/pull/58))
- *(deps)* update rust crate clap to v4.6.10 ([#57](https://github.com/negineri/mapeced/pull/57))
- *(deps)* update rust crate anyhow to v1.0.105 ([#56](https://github.com/negineri/mapeced/pull/56))
- *(deps)* yank された pin-project-lite 0.2.17 を 0.2.19 に更新
- add Debian 13 2-NIC HGW configuration examples and lab verification
- document DS-Lite support and configuration
- *(nftables)* delegate MSS clamping and unrestricted SNAT to user nftables

## [0.3.0](https://github.com/negineri/mapeced/compare/v0.2.0...v0.3.0) - 2026-12-01

### Added

- [**breaking**] delegate routing management to systemd-networkd (Refs #33)

### Fixed

- *(networkd)* [**breaking**] set ActivationPolicy=manual and drop ConfigureWithoutCarrier

### Other

- *(release)* address PR #45 review feedback (concurrency scope, persist-credentials, changelog filter, package exclude)
- *(release)* let release-plz manage CHANGELOG.md and draft GitHub Releases
- *(release)* consolidate release PR and tagging onto release-plz
