# Map data

`src/NetAuditor.App/Assets/map/countries-110m.json` and `countries-50m.json` are made from Natural Earth
admin-0 countries (public domain) with `convert.py`:

```
curl -L -o ne_110m.geojson https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
curl -L -o ne_50m.geojson  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson
python -I convert.py ne_110m.geojson ../../src/NetAuditor.App/Assets/map/countries-110m.json 1:110m 5.2.0-pre
python -I convert.py ne_50m.geojson  ../../src/NetAuditor.App/Assets/map/countries-50m.json  1:50m  5.2.0-pre
```

Converted on 2026-12-22 from Natural Earth version `5.2.0-pre` (the repository's VERSION file).
The app draws these outlines natively; no map tiles are downloaded.
