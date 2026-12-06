# Changelog

## [0.2.1] - 2026-12-06

### Changed
- `StaticSalt::new` and `ArcSwapSalt::new` deprecated in favour of `try_new`

## [0.2.0] - 2026-10-30

### Changed
- `client_ip` takes an explicit `ClientIpSource`; no header fallback list
- `ArcSwapSalt::set` replaced by checked `try_set`
- Same-site referrers classify as `direct`
- `okhttp` no longer flagged as a bot
- UA regex extractor built at construction, not on first parse
- maxminddb 0.28 → 0.32

### Added
- Length caps on `screen_width` and `orientation`
- Control characters rejected in all string fields
- `Debug` for `Processor`

## [0.1.2] - 2026-06-10

### Added
- `GeoIpDb::empty()` constructor for deferred loading

## [0.1.1] - 2026-06-10

### Added
- `device_type` bucket on `DeviceInfo` (bot/mobile/tablet/desktop)
- `is_bot` now catches self-identifying agents (AI crawlers, http clients)
- Paid-click detection via `gclid`/`msclkid` → cpc
- Derived `traffic_source.medium` from referrer category
- Checked salt constructors `try_new` rejecting short salts

## [0.1.0] - 2026-06-09

### Added
- Initial release
