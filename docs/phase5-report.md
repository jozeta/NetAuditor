# Phase 5 report: location data and map

Date: 2026-12-22. Under the standing instruction to finish all phases without stopping, this report closes Phase 5.
The development computer was not changed: no firewall, audit or WFP setting was touched.

## What works

| Area | Notes |
|---|---|
| **Location lookup** (Platform `Geo/MmdbLocationLookup`) | Reads a city (or country) MMDB file and an ASN file together: country, city, approximate coordinates, AS number and organisation. Only public addresses are looked up. Loopback, private, link-local, CGNAT and multicast addresses are described by their scope instead (Core `LocationInfo.ScopeOf`). Values from the file are length-capped for display. A damaged record is reported under Problems, not thrown. |
| **Import** (`GeoDatabaseImporter`) | Started by the user (Settings › Location data › Import). Accepts `.mmdb` and `.mmdb.gz`, the form DB-IP publishes. The file is decompressed with a 1 GiB limit into a staging file, opened, and test-read; its kind (City, Country or ASN) is taken from the metadata. Only then does it replace the previous file of that kind. A rejected file leaves nothing behind. |
| **Where parsing happens** | The file is parsed only in the unelevated app, never in the elevated collector. A malformed file can therefore at worst affect the user's own process. |
| **No downloads** | The app downloads nothing. "Open the DB-IP download page" opens `https://db-ip.com/db/lite.php` in the user's browser; the tooltip says so. |
| **Licence and attribution** | DB-IP Lite is CC BY 4.0 (checked on db-ip.com on 2026-12-22). Wherever DB-IP results are shown, the app adds "IP Geolocation by DB-IP" with a link to `https://db-ip.com`: Settings, the Map page, and the location sections of the details panel. |
| **Disclaimers** | Every location is labelled "Estimated … not observed", says it is approximate, and warns that CDN, cloud and anycast addresses may appear in the wrong country. Settings warns when a file is more than two months old. |
| **Search and grouping** | `country:`, `org:` and `asn:` in the search language now have data. "By country" grouping shows the country name and filters by its code. |
| **Details panel** | Connections get a "Location (estimate)" section: place, network, and basis. Without a database, or for an address not in it, the section says "not known" and why. |
| **Map** (new page, Ctrl+3) | Natural Earth country outlines drawn natively as XAML paths: 1:110m for the world view, switching to 1:50m from 2.5× zoom. No tiles and no internet. Countries with connections are tinted by count on a log scale. Markers per place (city coordinates, or the country's label point) are clustered in screen space and keep their size at every zoom (Core `MapClusterer`, independent of input order). Arcs run from your country to each cluster. |
| **Your country** | Where the arcs start: chosen in Settings, otherwise taken from the Windows region setting. The map says which, and that it is not a measurement. |
| **Clicking on the map** | Clicking a country or a marker shows its programs, destinations, places and networks in the details panel. "Show these connections in the list" opens Connections filtered to that country. |
| **Filtering together** | The Map and the Connections list share one loaded data set and one search text and time range (`ConnectionCache`). A search typed on either page applies to both. |
| **Accessibility** | The map canvas has a summary name, for example "World map: 7 countries with connections; most connections: …". The keyboard-usable country list beside it carries the same facts, and colour is never the only signal. |
| **Synthetic mode** | `--synthetic N` uses made-up locations, labelled as made up. |

Also added during this phase, at the user's request: a **"Used by" panel on Firewall rules**. It shows the programs and connections credited to the selected rule, using the new read-only pipe verb `rule-apps`.

## Validation

**Tests:** 379 pass. New since Phase 4:
- Core: map parsing and malformed input, projection round-trip, clustering (merging, order independence, minimum spacing), location descriptions, address scope.
- Platform: import of `.mmdb` and `.mmdb.gz`; rejection of non-databases, damaged gzip files and other database kinds; lookups through IPv4, IPv4-mapped and IPv6 addresses; private addresses never looked up; rule-apps totals beyond 500 rows.
- Tests write their own small MMDB files with `TestMmdbWriter`, so no download is needed.

**Real DB-IP Lite files, December 2026** (opt-in test `Real_DB_IP_Lite_files_import_and_answer`, with `NETAUDITOR_DBIP_DIR` set):
- City Lite (59 MB gzipped) and ASN Lite (5 MB) imported together in 317 ms.
- 100,000 random IPv4 lookups took 682 ms (86% found).
- 8.8.8.8 → Mountain View, United States (US), AS15169 Google LLC.

**App, 50,000 synthetic rows** (UI Automation):
- The Map shows within about 0.4 s of switching to it, beyond the script's own key-handling delay.
- The country list, details on selection, and the search are shared with Connections (`app:chrome` typed on the Map appeared in the Connections search box).
- Zoom buttons work.
- No errors were logged.
- Settings has 20 focusable controls, none without a name.
- Screenshots were checked visually.

## What could not be verified

- **Import through the app's file picker.** The picker cannot be driven by automation, so the import button was not clicked. The same `ImportAsync` → `GeoDatabaseImporter.Import` path is tested in Platform.
- **The map with real collector data.** This needs the collector running elevated (UAC). Under the instruction not to interrupt the user, it was not run in this phase. Location of real connections was checked through the lookup test above.
- **High contrast, Narrator and ARM64.** As in Phase 4.
- **1:50m drawing time when zooming in.** Not measured separately. No delay was visible in the automation runs, which stayed below 2.5× zoom.

## Deviations

- **D21: Projection.** The map uses an equirectangular projection, not Robinson or Natural Earth. It is simple, exact to invert, and keeps the click-to-country mapping trivial.
- **D22: Location lookup runs in the app, not the collector.** Location is never stored in the history. It is computed when the data is shown, so importing a newer file updates past connections too.
- **D23: Your country.** The starting point comes from the user or the Windows region setting, not from geolocating the computer's public address. That would need a network request, or an address the app doesn't have.
