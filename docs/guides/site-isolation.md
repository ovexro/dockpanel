# Site Isolation

An isolated site runs as a system account of its own. Its files belong to that
account, its PHP-FPM pool, Node.js or Python app and cron jobs run as it, and
its folder is closed to every other account except the web server
(`owner:web-group`, mode `0750`).

## Which sites are isolated

Every site you create, clone, stage or import is isolated from the start, and so
is a static site you switch to PHP.

Sites that existed before this was introduced are **not** changed by an update.
They keep running as the shared web user until you isolate them.

## Isolating an existing site

- **One site:** open the site and press **Isolate site** on the Isolation card.
  The site's owner or an administrator can do this.
- **Every site of a server:** administrators get an **Isolate all** button on the
  Sites page. It works through the sites one at a time and lists any it could not
  isolate, with the reason. If the panel restarts in the middle, press it again:
  it takes only what is left.

Through the API: `POST /api/sites/{id}/isolate`, and `POST` or `GET`
`/api/admin/sites/isolate` for the whole server.

On a server you manage remotely, update its agent first: an older agent cannot
isolate a site.

## Before you isolate

- Anything you set up outside the panel that writes into the site folder as the
  web server's user loses access.
- A Git Deploy site's repository moves to
  `/var/lib/dockpanel/site-repos/<domain>`. A deploy script that runs as `root`
  and calls git has to name it:
  `git --git-dir="$DOCKPANEL_GIT_DIR" --work-tree=. rev-parse HEAD`.

## What isolation does not cover

- **On Debian and Ubuntu**, the web server runs as `www-data`, which is also the
  user of every site that is not isolated yet. Their code can still read an
  isolated site. Sites are fully separated from each other only once none of them
  is left on the shared user.
- Cron jobs and deploy scripts that an administrator has marked to run as `root`
  can read every site.
- Docker apps are containers, not sites, and are not affected.

## When a site says "Not isolated"

The card shows why. The usual reason is that the site's own PHP-FPM pool could
not be set up, so its PHP still runs in the shared pool. Fix what the panel
reports for that PHP version and press **Isolate site** again.

## SFTP

SFTP is a password login on top of the site's account. Turning it off removes the
login and keeps the account, so the site stays isolated. See
[Getting files onto a site](file-uploads.md).
