# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0](https://github.com/negineri/mapeced/compare/v0.2.0...v0.3.0) - 2026-12-01

### Added

- [**breaking**] delegate routing management to systemd-networkd (Refs #33)

### Fixed

- *(networkd)* [**breaking**] set ActivationPolicy=manual and drop ConfigureWithoutCarrier

### Other

- *(release)* address PR #45 review feedback (concurrency scope, persist-credentials, changelog filter, package exclude)
- *(release)* let release-plz manage CHANGELOG.md and draft GitHub Releases
- *(release)* consolidate release PR and tagging onto release-plz
