import { useEffect, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Check, X } from 'lucide-react';
import { Logo } from '../components/Logo';
import { measurements as m } from '../measurements';

const REPO = 'https://github.com/ovexro/dockpanel';
const DOCS = 'https://docs.dockpanel.dev';
const COMMAND = 'curl -sL https://dockpanel.dev/install.sh | sudo bash';

const wrap = 'mx-auto max-w-7xl px-4.5 sm:px-8';
const link = 'underline decoration-line underline-offset-4 hover:decoration-ink';
const h2 = 'text-[1.75rem] font-bold leading-[1.15] tracking-[-0.015em] sm:text-[2.5rem]';
const small = 'text-sm leading-relaxed text-dim';

const figures: [value: string, label: string, note: string][] = [
  [`${m.binary.api} MB`, 'panel binary, static', `+${m.binary.agent} MB agent, +${m.binary.cli} MB CLI, +${m.binary.mcp} MB MCP server`],
  [`${m.ram.services} MB`, 'memory, both services', 'API and agent, cgroup accounting'],
  [`${m.installSeconds} s`, 'install to login', 'Ubuntu 24.04, 1 vCPU'],
  ['0', 'runtime dependencies', 'no Node, no Python, no PHP'],
];

const things = [
  {
    title: `${m.templates} apps, one click`,
    text: 'WordPress, Postgres, Grafana, n8n, Immich. SSL, reverse proxy and networking are set up for you.',
    shot: '/screenshots/dp-apps.png',
    caption: 'The template catalogue: pick one and deploy it.',
  },
  {
    title: 'Monitoring that wakes you up',
    text: 'HTTP, TCP and DNS probes, incident timelines, public status pages, alerts to Slack, Discord or PagerDuty.',
    shot: '/screenshots/dp-monitoring.png',
    caption: 'Uptime monitors and their latest response times.',
  },
  {
    title: 'Security that is on by default',
    text: 'ModSecurity WAF, Fail2Ban, CVE scanning for every image with a deploy gate, and one-click hardening.',
    shot: '/screenshots/dp-security.png',
    caption: 'The security overview: score, firewall, Fail2Ban and SSH.',
  },
  {
    title: 'Git push to production',
    text: 'Atomic deploys with a symlink swap, a preview for every branch, rollback in one click.',
    shot: '/screenshots/dp-git-deploy.png',
    caption: 'Git deploys and their status.',
  },
];

const groups: [string, string][] = [
  ['Web', "PHP, Node, Python, static and proxy sites · free and wildcard SSL via Let's Encrypt · WordPress toolkit · Nixpacks builds · Traefik · BunnyCDN and Cloudflare"],
  ['Data', 'MySQL and PostgreSQL with point-in-time recovery · scheduled, encrypted, verified backups, with S3 · migration from cPanel, Hestia or WordPress'],
  ['Mail', 'Postfix, Dovecot and DKIM · virtual domains and aliases'],
  ['Security', 'passkeys and 2FA · GitHub and Google sign-in · audit log with session recording · signed releases and SBOMs, for the panel and per image'],
  ['Operate', 'web terminal · auto-healing · diagnostics with one-click fixes · GPU passthrough · webhook gateway · YAML export and import · Terraform and Pulumi'],
  ['Teams', 'many servers from one dashboard · reseller accounts and white-label branding · six themes, three layouts'],
];

const ram: [string, number][] = [
  ['DockPanel', m.idleInstall.dockpanel],
  ['CloudPanel', m.idleInstall.cloudPanel],
  ['HestiaCP', m.idleInstall.hestiaCp],
];

const compare = [
  { name: 'DockPanel', time: '<60 sec', price: 'Free', docker: true, own: true },
  { name: 'cPanel', time: '~45 min', price: 'from $29.99/mo', docker: false, own: true },
  { name: 'Plesk', time: '~20 min', price: 'from ~$13/mo', docker: false, own: true },
  { name: 'RunCloud', time: '~5 min', price: 'from $9/mo', docker: false, own: false },
  { name: 'CloudPanel', time: '~10 min', price: 'Free', docker: false, own: true },
  { name: 'HestiaCP', time: '~2 min', price: 'Free', docker: false, own: true },
];

const faqs: [string, string][] = [
  ['Is it really free?', 'Every feature, every server, no limits. Licensed under the AGPL v3: free software, on as many servers as you like, commercially included. There is no premium tier.'],
  ['System requirements?', '512 MB RAM, 1 CPU, 10 GB disk. Runs on Ubuntu, Debian, CentOS, Rocky, AlmaLinux and Fedora. ARM64 works too.'],
  ['How is this different from cPanel?', `cPanel documents a ${m.vendorMinimumGb.cPanel} GB RAM minimum, costs from $29.99/month, and doesn't support Docker. DockPanel's two services take about ${m.ram.services} MB between them, or roughly ${m.ram.fullStack} MB counting the bundled PostgreSQL (about ${m.idleInstall.dockpanel} MB for the whole default install including Docker, nginx and PHP-FPM), cost nothing, and ship with ${m.templates} Docker templates, a WAF, passkey authentication, Git deploys, a CLI, and multi-server management.`],
  ['What happens if DockPanel goes down?', 'Your sites keep running. Nginx and Docker are independent processes; the panel is just the management layer. systemd restarts it if it ever stops.'],
  ['Can I manage multiple servers?', 'As many as you want. Install a lightweight agent on each server and manage them all from one dashboard.'],
  ['Why Rust?', `${m.binary.total} MB of binaries on disk and about ${m.ram.services} MB of RAM for the two panel services at idle, with no JVM, no Node and no Python runtime to keep patched. The panel is a process you can forget about rather than a stack you maintain.`],
];

function Mark({ yes }: { yes: boolean }) {
  const Icon = yes ? Check : X;
  return (
    <>
      <Icon aria-hidden="true" className={`mx-auto h-4 w-4 ${yes ? 'text-green' : 'text-dim'}`} />
      <span className="sr-only">{yes ? 'yes' : 'no'}</span>
    </>
  );
}

/** A full-width strip of the page. White and paper strips alternate. */
function Band({ white, children }: { white?: boolean; children: ReactNode }) {
  return (
    <div className={white ? 'bg-card' : undefined}>
      <div className={wrap}>{children}</div>
    </div>
  );
}

/** A screenshot as a numbered figure. Click to see it at full size. */
function Figure({ n, caption, onZoom, children }: { n: number; caption: string; onZoom: () => void; children: ReactNode }) {
  return (
    <figure>
      <button type="button" onClick={onZoom} aria-label={`Enlarge figure ${n}`} className="block w-full cursor-zoom-in border border-ink bg-ink">
        {children}
      </button>
      <figcaption className={`mt-2.5 ${small}`}>
        <b className="text-ink">Fig. {n}.</b> {caption}
      </figcaption>
    </figure>
  );
}

export default function Landing() {
  const [copied, setCopied] = useState(false);
  const [stars, setStars] = useState<number | null>(null);
  const [zoom, setZoom] = useState<string | null>(null);

  useEffect(() => {
    fetch('https://api.github.com/repos/ovexro/dockpanel')
      .then((r) => r.json())
      .then((d) => { if (d.stargazers_count) setStars(d.stargazers_count); })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!zoom) return;
    const close = (e: KeyboardEvent) => { if (e.key === 'Escape') setZoom(null); };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [zoom]);

  const copy = () => {
    navigator.clipboard.writeText(COMMAND);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="min-h-screen">
      {zoom && (
        <button type="button" onClick={() => setZoom(null)} aria-label="Close" className="fixed inset-0 z-50 flex cursor-zoom-out items-center justify-center bg-ink/95 p-4 sm:p-10">
          <img src={zoom} alt="" className="max-h-full max-w-full" />
        </button>
      )}

      <Band white>
        <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 py-4">
          <Link to="/" className="flex items-center gap-2.5">
            <Logo className="h-6 w-6" />
            <span className="font-display text-xl font-black text-ink">DockPanel</span>
          </Link>
          <nav className="order-3 flex w-full gap-6 text-[15px] sm:order-2 sm:ml-auto sm:w-auto">
            <a href="#compare" className="hover:text-green">Compare</a>
            <Link to="/security" className="hover:text-green">Security</Link>
            <a href={DOCS} className="hover:text-green">Docs</a>
            <a href={REPO} className="hover:text-green">
              GitHub{stars !== null && <span className="tnum text-dim"> ★ {stars >= 1000 ? `${(stars / 1000).toFixed(1)}k` : stars}</span>}
            </a>
          </nav>
          <a href="#install" className="order-2 rounded-[3px] bg-green px-5 py-2 font-bold text-white hover:bg-green-deep sm:order-3">Install</a>
        </header>
      </Band>

      <Band>
        <div className="pt-9 text-center lg:pt-16">
          <div className="mx-auto max-w-3xl">
            <h1 className="text-[2.25rem] font-black leading-[1.03] tracking-[-0.015em] sm:text-[3.5rem] lg:text-[4rem]">
              Run your server.<br />Not a stack of panels.
            </h1>
            <p className="mx-auto mt-5 max-w-xl text-lg leading-relaxed sm:text-xl">
              Sites, Docker apps, databases, mail, monitoring, backups and Git deploys, in one static binary. Free and open source.
            </p>
            <div id="install" className="mt-8 scroll-mt-4">
              <div className="flex flex-col border-2 border-ink bg-card text-left sm:flex-row">
                <code className="min-w-0 flex-1 px-4 py-4 text-sm text-ink sm:text-[15px]">{COMMAND}</code>
                <button type="button" onClick={copy} className="shrink-0 cursor-pointer bg-green px-5 py-3 font-bold text-white hover:bg-green-deep">
                  {copied ? 'Copied' : 'Copy command'}
                </button>
              </div>
              <p className={`mt-2.5 ${small}`}>Ubuntu · Debian · Rocky · Alma · CentOS · Fedora · arm64</p>
            </div>
          </div>
          <dl className="mt-12 grid grid-cols-2 gap-x-6 gap-y-6 lg:grid-cols-4">
            {figures.map(([value, label, note]) => (
              <div key={label} className="flex min-w-0 flex-col border-t border-ink pt-3">
                <dt>
                  {label}
                  <span className="block text-[13px] leading-snug text-dim">{note}</span>
                </dt>
                <dd className="order-first font-display text-[2rem] font-bold leading-tight text-ink">{value}</dd>
              </div>
            ))}
          </dl>
        </div>

        <div className="mt-12 pb-20 lg:mt-14">
          <Figure n={1} caption="The dashboard: load, memory and disk, now and over 24 hours." onZoom={() => setZoom('/screenshots/dp-dashboard.png')}>
            <picture>
              <source media="(max-width: 639px)" srcSet="/screenshots/dp-dashboard-phone.png" width={780} height={1016} />
              <img src="/screenshots/dp-dashboard.png" alt="DockPanel dashboard with CPU, memory and disk usage" width={2208} height={1528} className="block h-auto w-full" />
            </picture>
          </Figure>
        </div>

      </Band>

      <Band white>
        <section id="features" className="py-20">
          <h2 className={h2}>What you do with it</h2>
          <div className="mt-10 space-y-16 lg:space-y-24">
            {things.map((t, i) => {
              const flip = i % 2 === 1;
              return (
                <div key={t.title} className={`grid items-center gap-5 lg:gap-16 ${flip ? 'lg:grid-cols-[1.7fr_1fr]' : 'lg:grid-cols-[1fr_1.7fr]'}`}>
                  <div className={`min-w-0 ${flip ? 'lg:order-2' : ''}`}>
                    <h3 className="text-[1.375rem] font-bold leading-tight sm:text-[2rem]">{t.title}</h3>
                    <p className="mt-3 max-w-xl leading-relaxed sm:text-lg">{t.text}</p>
                  </div>
                  <div className="min-w-0">
                    <Figure n={i + 2} caption={t.caption} onZoom={() => setZoom(t.shot)}>
                      <img src={t.shot} alt={t.caption} loading="lazy" className="block w-full" />
                    </Figure>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

      </Band>

      <Band>
        <section className="py-20">
          <h2 className={h2}>Also in the box</h2>
          <p className="mt-2">Nothing here is an add-on, a paid tier, or a plugin you have to find.</p>
          <dl className="mt-6">
            {groups.map(([name, list]) => (
              <div key={name} className="grid gap-x-4 border-t border-line py-3 sm:grid-cols-[9rem_1fr]">
                <dt className="font-display text-lg font-bold text-ink">{name}</dt>
                <dd className="max-w-4xl leading-relaxed">{list}</dd>
              </div>
            ))}
          </dl>
        </section>

      </Band>

      <Band white>
        <section id="compare" className="scroll-mt-4 py-20">
          <h2 className={h2}>What it costs your server</h2>
          <div className="mt-6 space-y-2.5">
            {ram.map(([name, mb]) => {
              const us = name === 'DockPanel';
              return (
                <div key={name} className={`grid grid-cols-[5.75rem_1fr_4.5rem] items-center gap-2 sm:grid-cols-[7rem_1fr_5rem] sm:gap-3.5 ${us ? 'font-bold text-ink' : ''}`}>
                  <span>{name}</span>
                  <span className="block h-7 bg-track">
                    <span className={`block h-full ${us ? 'bg-green' : 'bg-line'}`} style={{ width: `${(mb / m.idleInstall.hestiaCp) * 100}%` }} />
                  </span>
                  <span className="tnum text-right">{mb} MB</span>
                </div>
              );
            })}
          </div>
          <p className={`mt-3 max-w-3xl ${small}`}>
            Memory in use above a bare Debian 12 server after a default install, idle, web server and database included,
            measured the same way for all three (25 November 2026). cPanel and Plesk need a licence, so they are not
            measured here; their documented minimums are {m.vendorMinimumGb.cPanel} GB and {m.vendorMinimumGb.plesk} GB of RAM.
            HestiaCP installs ClamAV by default, which alone holds about 980 MB.
          </p>

          {/* `relative` keeps the sr-only labels inside this scroll box; without
              it they widen the whole page on phones. */}
          <div className="relative mt-9 overflow-x-auto">
            <table className="w-full min-w-[34rem] border-collapse text-left">
              <thead>
                <tr className="border-b-2 border-ink font-display text-ink">
                  <th className="py-2.5 pr-4"><span className="sr-only">Panel</span></th>
                  <th className="pr-4">Install</th>
                  <th className="pr-4">Price</th>
                  <th className="text-center">Docker apps</th>
                  <th className="text-center">Self-hosted</th>
                </tr>
              </thead>
              <tbody>
                {compare.map((c) => (
                  <tr key={c.name} className={`border-b border-line ${c.name === 'DockPanel' ? 'bg-paper font-bold text-ink' : ''}`}>
                    <th scope="row" className="py-3 pl-2 pr-4 font-bold text-ink">{c.name}</th>
                    <td className="pr-4">{c.time}</td>
                    <td className="pr-4">{c.price}</td>
                    <td><Mark yes={c.docker} /></td>
                    <td><Mark yes={c.own} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

      </Band>

      <Band>
        <section id="pricing" className="grid gap-8 py-20 md:grid-cols-2 md:gap-12">
          <div>
            <h2 className={h2}>Free, and specific about it</h2>
            <p className="mt-4 text-lg leading-relaxed">
              $0 per month, per server and per site. No feature tiers, no usage limits. AGPL v3.
            </p>
            <p className="mt-4 leading-relaxed">
              <a href={REPO} className={link}>View on GitHub</a> · <a href={DOCS} className={link}>Read the docs</a> ·{' '}
              <a href="mailto:hello@dockpanel.dev" className={link}>hello@dockpanel.dev</a>
            </p>
          </div>
          <div className="border-t border-ink pt-4 leading-relaxed">
            <p>
              I wasn't happy with the server panels out there, so I built my own: practical, simple, and pleasant to
              look at. I kept going with a lot of enthusiasm, hoping it gives you a small moment of &ldquo;oh, that
              was easy&rdquo;. No company, no investors, no telemetry.
            </p>
            <p className="mt-3">
              It is free and will stay free. If it earns a place on your servers, support is welcome and genuinely
              appreciated:{' '}
              <a href="https://github.com/sponsors/ovexro" target="_blank" rel="noopener noreferrer" className={link}>GitHub Sponsors</a> ·{' '}
              <a href="https://www.paypal.com/paypalme/ovexro" target="_blank" rel="noopener noreferrer" className={link}>PayPal</a>
            </p>
          </div>
        </section>

      </Band>

      <Band white>
        <section id="faq" className="py-20">
          <h2 className={h2}>Questions</h2>
          <div className="mt-6 border-t border-ink">
            {faqs.map(([q, a]) => (
              <details key={q} className="border-b border-line">
                <summary className="cursor-pointer py-3.5 font-bold text-ink hover:text-green">{q}</summary>
                <p className="max-w-3xl pb-4 leading-relaxed">{a}</p>
              </details>
            ))}
          </div>
        </section>

      </Band>

      <Band>
        <footer className={`flex flex-wrap justify-between gap-3 pb-12 pt-8 ${small}`}>
          <span>© 2026 DockPanel · Solo-developed · AGPL v3</span>
          <span className="flex gap-5">
            <Link to="/security" className={link}>Security</Link>
            <Link to="/privacy" className={link}>Privacy</Link>
            <Link to="/terms" className={link}>Terms</Link>
          </span>
        </footer>
      </Band>
    </div>
  );
}
