# Site Analytics

Open a site and choose the **Analytics** tab to see its visitors, page views and
requests, with the pages, referrers, countries, browsers, operating systems,
devices and status codes behind them. Choose 24 hours, 7, 30 or 90 days. Click a
row to filter the page by it, and click the filter to remove it.

It covers sites, not Docker apps or Git Deploys.

## Two sources

**Server logs** work for every site without any setup. The panel reads each
site's nginx access log every 5 minutes. A page view is a successful `GET` for a
page: images, scripts, API calls, feeds, WordPress admin pages and known bots are
left out. The first collection reaches back into the previous rotated log, so a
site starts with up to about two days of history.

**The tracking script** is optional. It counts what the logs cannot see: page
changes inside a single-page app, and pages a CDN or the browser served from its
cache. Press **Turn on** under *Tracking script*, then add this line to the
`<head>` of every page:

```html
<script defer src="/_dockpanel/insights.js"></script>
```

The script and its requests stay on your own domain. The two sources describe the
same visits, so they are shown separately and never added together. The tab opens
on the script once it has data for the period. While you roll the script out
across a site, switch to **Server logs** for the whole picture.

**Requests**, traffic sent and status codes always come from the server log, include
bots, and are not affected by filters.

## Privacy

- No cookies and no browser storage.
- Visitor addresses are not stored. A visitor is a hash of the site, address and
  browser under a random key that is replaced every day and deleted within two
  days. The same person on two days counts as two visitors, and a longer period
  shows the sum of its days.
- Query strings are dropped from pages, and only the host of a referrer is kept.
- Countries are looked up on the site's own server, so no address is sent to
  anyone. The server downloads the database monthly from `download.db-ip.com`. If it
  cannot, countries show as *Unknown* and the rest works.

Page views are kept for 90 days and request totals for 13 months. Deleting a site
deletes its analytics; renaming or transferring it keeps them.

nginx's own log files still hold visitor addresses, as they did before.

## What to know about the numbers

- Days are UTC days.
- The comparison with the previous period appears once the site has been collected
  for that long. It is not available for 90 days.
- **Behind a proxying CDN such as Cloudflare**, nginx sees the CDN's addresses, so
  visitors and countries are unreliable with either source. Page views are not
  affected by this.
- WordPress, Drupal, Joomla and Magento sites do not log some static files, so
  their request totals are lower than the real number.
- A custom Content-Security-Policy has to allow scripts and connections from
  `'self'` for the tracking script to work.
- A script that imitates a real browser is counted as a visitor.

## Remote servers

A server's agent has to be updated before its sites have analytics. Until then
the tab says so, and collection starts by itself afterwards.

## API

- `GET /api/sites/{id}/analytics?range=7d` takes `range` (`24h`, `7d`, `30d`,
  `90d`), `source` (`log`, `script`) and the filters `path`, `referrer`, `country`,
  `browser`, `os` and `device`. An empty `referrer` means a direct visit, an empty
  `country` an unknown one.
- `PUT /api/sites/{id}/analytics/script` with `{"enabled": true}` turns the script
  on or off.

[IP Geolocation by DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
