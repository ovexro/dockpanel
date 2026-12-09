# PHP Versions

DockPanel supports PHP **8.1 through 8.5** side by side so each site on a server can run the version its application requires.

## Installing PHP versions

Choose a version from the **PHP Version** picker when creating a site or on an existing site's detail page (or from the CLI via `dockpanel php install <version>`). Only an administrator can install a PHP version.

- **Native version first:** When the distribution's own repositories already provide the version you asked for and no conflicting system PHP is installed yet (for example, PHP 8.1–8.4 streams on AlmaLinux 9 / Rocky 9, or PHP 8.3 AppStream on AlmaLinux 10 / Rocky 10), DockPanel installs it from the distribution's own repositories without adding any third-party repository.
- **Additional versions (third-party repositories):** When an administrator explicitly installs a PHP version the distribution does not ship — or a second version in parallel on an RPM host — DockPanel configures the standard third-party PHP repository for that family first:

| Distribution family | Repository added on explicit admin install | Packages / sockets |
|---|---|---|
| **Debian** | `deb.sury.org` (`packages.sury.org/php`) | `php{ver}-fpm` → `/run/php/php{ver}-fpm.sock` |
| **Ubuntu** | `ppa:ondrej/php` | `php{ver}-fpm` → `/run/php/php{ver}-fpm.sock` |
| **AlmaLinux / Rocky / CentOS Stream** | **Remi** (`remi-release`) plus **EPEL** (`epel-release`) and **CRB** | Remi SCL `php{XY}-php-fpm` → `/var/opt/remi/php{XY}/run/php-fpm/www.sock` |
| **Fedora** | **Remi** (`remi-release`) | Remi SCL `php{XY}-php-fpm` → `/var/opt/remi/php{XY}/run/php-fpm/www.sock` |

> **Ubuntu 26.04 (resolute):** `ppa:ondrej/php` publishes no packages for 26.04 yet (checked 2026-12-09), and Ubuntu 26.04 itself ships only PHP 8.5. On that release only PHP 8.5 can be installed; asking for 8.1–8.4 fails with "php8.x-fpm is still unavailable after adding ppa:ondrej/php" and DockPanel removes the PPA again. Run those projects on Ubuntu 24.04, Debian or AlmaLinux/Rocky until the PPA catches up.

DockPanel never configures Remi (or EPEL/CRB) automatically as a side effect of setup, status checks, or installing the distribution's native PHP version. Before you click **Install PHP X.Y**, the PHP version picker tells you when installing that version will add the third-party Remi repository (and EPEL/CRB).

If configuring the Remi repository or installing the initial Remi PHP-FPM packages fails on a freshly configured host, DockPanel rolls back by removing the `remi-release` package and cleaning any leftover Remi `.repo` files (`/etc/yum.repos.d/remi-safe.repo`, `/etc/yum.repos.d/remi.repo`, `/etc/yum.repos.d/remi-modular.repo`).

> **Note for Remi-only RPM hosts (`php` on `PATH`):** Remi SCL packages install versioned CLI binaries (`/usr/bin/php84`, `/usr/bin/php85`, …) rather than `/usr/bin/php`. If no distro `php-cli` package is installed, tools that invoke bare `php` on `PATH` (such as WP-CLI, Composer, or Laravel deploy hooks) will not find `php` unless you install the distro's `php-cli` or symlink one Remi binary into `/usr/local/bin/php` (for example `sudo ln -s /usr/bin/php84 /usr/local/bin/php`).

## How to undo / remove a third-party PHP repository

Before removing any PHP version, switch sites using it to another installed version (or remove them). You can also remove a single PHP version via the authenticated admin API endpoint `POST /api/php/uninstall` with JSON body `{"version": "8.4"}`.

### RPM family (Remi + EPEL/CRB)

1. Remove the parallel PHP version (this removes only that version's `php{XY}-php-*` SCL packages and leaves system PHP and other versions intact):

```bash
sudo systemctl disable --now php84-php-fpm
sudo dnf remove -y 'php84-php-*'
```

2. If you no longer need any Remi PHP versions, remove the Remi repository package and clear cached metadata:

```bash
sudo dnf remove -y remi-release
sudo rm -f /etc/yum.repos.d/remi*.repo
sudo dnf clean all
```

3. *(Optional, EL9/EL10 only)* If nothing else on the server uses EPEL or CRB (note that Fail2Ban and other optional services also use EPEL), you can disable CRB and remove `epel-release`:

```bash
sudo dnf config-manager --set-disabled crb
sudo dnf remove -y epel-release
```

### Debian (`deb.sury.org`)

```bash
sudo systemctl disable --now php8.4-fpm
sudo apt-get purge -y 'php8.4-*' && sudo apt-get autoremove -y
sudo rm -f /etc/apt/sources.list.d/sury-php.list /usr/share/keyrings/deb.sury.org-php.gpg
sudo apt-get update
```

### Ubuntu (`ppa:ondrej/php`)

```bash
sudo systemctl disable --now php8.4-fpm
sudo apt-get purge -y 'php8.4-*' && sudo apt-get autoremove -y
sudo add-apt-repository --remove -y ppa:ondrej/php
sudo apt-get update
```
