# Git Deploy Guide

## Overview

Git Deploy lets you push code to a Git repository and have DockPanel automatically build and deploy it. The pipeline supports:

- **Webhook-triggered deploys** from GitHub, GitLab, or any Git provider
- **GitHub Actions deploys** with a short-lived OIDC token, no stored secret
- **Nixpacks auto-detection** for 30+ languages (no Dockerfile needed)
- **Blue-green zero-downtime deployments** with automatic traffic switching
- **Preview environments** with TTL-based auto-cleanup
- **Rollback** to any previous deployment

## Create a Git Deployment

### From the Panel

1. Go to **Git Deploys** in the sidebar
2. Click **New Deploy**
3. Fill in the form:
   - **Repository URL**: `https://github.com/you/your-app.git` (or SSH URL for private repos)
   - **Branch**: `main`
   - **Port**: The port your app listens on (e.g., `3000`)
   - **Domain** (optional): `app.example.com` for auto reverse proxy + SSL
   - **HTTPS**: plain HTTP, a Let's Encrypt certificate DockPanel orders for
     you, or a certificate you already registered under Monitoring →
     Certificates — see below
4. Click **Create**

DockPanel will clone the repository, detect the build method, build a Docker image, and start the container.

### Serving a registered certificate instead of Let's Encrypt

If you already hold a certificate — a wildcard from your CA, a corporate PKI
leaf — register it once under **Monitoring → Certificates**, then choose
**Registered certificate** for HTTPS instead of ordering a new Let's Encrypt
one. The certificate must actually cover the domain you're deploying to; a
mismatch is refused rather than served, and every deploy re-checks it, not
just the first.

If the certificate can't be applied at deploy time (removed since, or no
longer covers the domain), the deploy still succeeds — the container comes
up — but the domain is served over plain HTTP and the panel raises a
warning naming why. It never silently downgrades a certificate that was
already live: on a redeploy of a *running* container the existing HTTPS vhost
is left untouched unless the domain itself changes.

An agent older than v2.160.0 does not understand a registered certificate at
all; provided mode is refused up front on a server running one, rather than
silently falling back to plain HTTP or Let's Encrypt.

> **Before you build: a Git Deploy container has no persistent storage unless you
> declare one.** Every deploy replaces the container, so anything the app
> writes to its own filesystem is lost on the next deploy — unless you add a
> **Persistent Volume** for that path. Read [Persistent Volumes](#persistent-volumes)
> before you design where your data lives.

### Changing the domain later

Editing the **Domain** field moves the deploy to the new hostname and takes the
old one down for you: the previous nginx vhost is removed and its certificate
directory deleted, so the old name stops answering and becomes available for
another site or deploy to claim.

Both removals are conditional, and deliberately so. The old vhost is removed
only while it still proxies to *this* deploy's container; if something else has
since taken that hostname over, the config is left exactly where it is and the
panel logs why. The certificate directory is kept if another vhost still points
at it — a wildcard shared across the zone, for example.

> **Clearing the Domain field entirely is still refused.** Moving a deploy from
> one hostname to another is supported; removing its hostname without supplying
> a replacement is not yet, and the panel says so rather than accepting the edit
> and silently keeping the old value.

### Stopping a deploy

**Stop** stops the container and it stays stopped; **Start** brings it back.

Be aware of what this does *not* give you, because the difference matters if you
are used to Docker Apps: **a Git Deploy is not covered by container monitoring.**
If its container exits on its own, no "container down" alert is raised and
nothing restarts it automatically. Docker Apps get both; Git Deploys get
neither. Use an uptime monitor against the deploy's URL if you need to be told
when it stops serving.

## Webhook Setup

Webhooks trigger automatic deploys when you push to your repository.

### GitHub

1. In DockPanel, open your Git Deploy and copy the **Webhook URL** (shown after creation)
2. In GitHub, go to your repository > **Settings** > **Webhooks** > **Add webhook**
3. Configure:
   - **Payload URL**: Paste the webhook URL from DockPanel
   - **Content type**: `application/json`
   - **Secret**: Leave empty (DockPanel validates by repository URL)
   - **Events**: Select "Just the push event"
4. Click **Add webhook**

### GitLab

1. Copy the webhook URL from DockPanel
2. In GitLab, go to your project > **Settings** > **Webhooks**
3. Configure:
   - **URL**: Paste the webhook URL
   - **Trigger**: Push events
   - **Branch filter**: `main` (or your deploy branch)
4. Click **Add webhook**

Now every push to the configured branch triggers a build and deploy.

## Deploy from GitHub Actions (OIDC)

A GitHub Actions workflow can deploy a Git Deploy itself, after its own tests pass,
without any secret stored in GitHub. The job asks GitHub for a short-lived OIDC token
naming the repository, ref and environment it runs in; DockPanel checks the token's
signature against GitHub's published keys and its claims against a **trust policy** you
set on the deployment, then deploys.

### 1. Trust the repository

Open the deployment under **Git Deploys** and find the **GitHub Actions (OIDC)** panel.
Only an administrator who owns the deployment can see or change it.

- **Repository** — `owner/repo` (compared case-insensitively). Required.
- **Ref** — blank means this deployment's own branch (`refs/heads/<branch>`). Otherwise a
  full ref such as `refs/heads/main`, or a prefix ending in one `*` such as `refs/tags/v*`.
  `refs/*` is refused.
- **Environment** (optional) — when set, only jobs running in that GitHub environment may
  deploy. Pair it with required reviewers on the environment if a person should sign off.
- **Audience** — the `aud` the token must carry. Left blank in the panel, it is saved
  as the address you opened the panel at, which is what the action sends by default.
  (Through the API, an omitted audience means `BASE_URL` without a trailing slash, or
  `dockpanel` when `BASE_URL` is empty.)
- **Enabled** — untick to suspend the trust without deleting it.

Save, and the panel shows a ready-made workflow to copy. The same policy can be set
through `PUT /api/git-deploys/{id}/oidc` (see the API reference).

### 2. Add the workflow

```yaml
name: Deploy
on:
  push:
    branches: [main]

permissions:
  id-token: write   # lets the job request an OIDC token
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    # environment: production   # if the trust policy names an environment
    steps:
      - uses: ovexro/dockpanel/integrations/github-action@<release tag>
        with:
          panel-url: https://panel.example.com
          deploy-id: 00000000-0000-0000-0000-000000000000   # the Git Deploy's ID
```

`<release tag>` is the DockPanel version your panel runs, such as `v2.265.3`; the workflow
the panel shows has it filled in.

| Input | Default | Meaning |
|-------|---------|---------|
| `panel-url` | — (required) | Base URL of the panel; GitHub's runners must be able to reach it |
| `deploy-id` | — (required) | ID (UUID) of the Git Deploy |
| `audience` | origin of `panel-url` | Must equal the trust policy's audience |
| `wait` | `true` | Wait for the deploy to finish and fail the step if it fails |
| `timeout` | `900` | Seconds to wait |
| `poll-interval` | `5` | Seconds between status checks |

The action's outputs are `deploy-id`, `state` (`succeeded`, `failed`, `running` or
`unknown`) and `commit`. If you set a custom audience on the trust, or the
`panel-url` you give the action differs from the address the trust was saved from, pass
the trust's audience as `audience`.

### What to know

- **It deploys the head of the configured branch**, as the Deploy button does, not the
  exact commit the workflow ran on. If another push lands in between, the newer commit is
  deployed. The commit actually built is reported back in the action's `commit` output.
- **Each token starts one deploy.** A token that has already started a deploy is refused
  if replayed (its `jti` is stored until it expires, so a panel restart does not
  change that). A request that is refused does not use the token up. Tokens may be up to 60 seconds
  out on clock skew.
- **The repository's numeric ID is pinned on the first deploy.** A repository deleted
  and re-created under the same name has a new ID and is refused. Changing the trusted
  repository clears the pin.
- **Deployments that require another admin's approval are refused** (`409`). A CI job
  cannot approve its own deploy; use a GitHub environment with required reviewers
  instead and name it in the policy.
- Deploys are also refused while a monitor on this deployment's domain has an open critical or major incident, or when a build
  is already running.
- **Step output is not sent to GitHub.** Git, build and hook output can contain credentials
  and workflow logs can be public, so the job shows which step failed and the output stays
  in the deployment's history. A post-deploy hook's output is not kept in the history.
- **A failed post-deploy hook fails the job.** The new container is already running by then;
  the job is red so that a migration that did not run is not missed. History still records
  the deploy itself as successful.
- History records these deploys as triggered by `github-oidc`, and the activity log
  records `git_deploy.oidc_deploy` with the repository, ref, commit, actor, event,
  run ID, workflow and environment from the token. Setting the policy is also written
  to the security audit log.

## Deploy Keys (Private Repositories)

Private repositories are cloned over **SSH**, with a deploy key the panel
generates for you. Generate it from the panel — a key you place on the server by
hand is not used, because the only thing that records where a deploy's key lives
is the **Generate Deploy Key** button.

1. Create the Git Deploy with the **SSH** repository URL:
   ```
   git@github.com:you/your-private-app.git
   ```
   The first deploy will fail to clone until step 3 — that is expected.

2. Open the deploy and click **Generate Deploy Key**. The panel creates the
   keypair on the server that hosts the deploy, stores the private key where the
   agent can read it, and shows you the public half.

3. Add that public key to your repository:
   - **GitHub**: Repository → Settings → Deploy keys → Add deploy key
   - **GitLab**: Repository → Settings → Repository → Deploy keys

4. Click **Deploy** (or push, if the webhook is set up). The clone now succeeds.

Clicking **Generate Deploy Key** again replaces the key, so the old public key
stops working and has to be removed from the provider and re-added.

### Cloning a private repository over HTTPS is not supported

An `https://` URL to a private repository fails with

```
fatal: could not read Username for 'https://github.com': terminal prompts disabled
```

The agent runs git non-interactively and has no credential store, so there is no
password prompt to answer. Use the SSH URL and a deploy key as above.

> **Do not put a token in the repository URL.**
> `https://TOKEN@github.com/you/app.git` clones, which is exactly what makes it
> tempting — but the URL is stored as you typed it, so the token ends up in the
> panel's database, in `.git/config` on the server, in git's own error output,
> and in every pre-update snapshot archive. It also keeps working after you
> rotate the token in the panel, because the checkout on disk still has the old
> one. The panel masks credentials wherever it prints a repository URL, which
> limits who can read it but does not un-store it. A deploy key is scoped to one
> repository, does not expire, and is what this path is built for.

### What the GitHub Token field is for

The **GitHub Token** on the deploy form is **not** a clone credential. It is used
only to post commit statuses back to GitHub after a deploy, so a commit shows a
green tick. Leaving it empty changes nothing about cloning.

This includes preview deployments (below), not just regular and scheduled
deploys: a pending status is posted when a pushed branch starts building, and
success or failure when it finishes, with a link back to the live preview URL
so the status check on GitHub's own commit/PR view is clickable.

## Persistent Volumes

**By default a Git Deploy container has no volumes and no bind mounts, and
every deploy replaces the container.** Anything the application writes to its
own filesystem — uploaded files, generated documents, a SQLite database, a
cache — is gone on the next deploy unless the path is declared as a
**Persistent Volume** in the deploy's settings.

Nothing used to warn you at the time: the first deploy worked, the app wrote
files, and the loss happened on the *second* deploy, which usually looked
unrelated. If your app writes to its own filesystem, add the path (e.g.
`/data` or `/app/uploads`) under **Persistent Volumes** on the deploy form
before you rely on it surviving a redeploy.

### How it works

- **Container paths only.** You declare where the app writes *inside the
  container* — `/data`, not a host path. DockPanel manages the host location
  for you, under its own data directory, one subdirectory per deploy per
  declared path. There is no field for the host side, and there does not need
  to be one.
- **Takes effect on the next deploy.** Adding or editing the list saves
  immediately, but nothing about the running container changes until you
  deploy again.
- **Adding a path to an already-running deploy carries its existing data
  forward.** If the app already wrote real files at that path — in the
  container's own writable layer, because it was never mounted — the next
  deploy copies them out onto the new persistent location before the old
  container is removed. You do not lose what was already there.
- **Blue-green is not used for a deploy with any persistent volume.**
  Zero-downtime swaps briefly run the old and new container side by side, and
  two containers writing the same files at once is exactly the kind of
  silent corruption a single-writer database (SQLite, for example) cannot
  survive. A deploy with a volume gets the ordinary stop-then-start path
  instead — a brief gap in traffic, never two writers.
- **Removing a path from the list stops mounting it on the next deploy, but
  does not delete the data.** It stays on disk, orphaned, in case you added it
  back or need to recover it by hand.
- **Deleting the deploy entirely removes its volume data too**, the same way
  deleting a Docker App removes its data directory.

### What still does not get one

- **Preview environments never get persistent volumes**, even if the parent
  deploy has them. A preview is throwaway by design — its TTL cleanup would
  otherwise be destroying real data instead of a re-clonable checkout.
- **A Compose-based deploy** (see the warning below) does not go through this
  field at all; volumes there come from the compose file itself.

### Alternatives worth knowing about

A declared volume is local disk on one server. For anything that needs to
survive moving the app to another machine, or that several instances need to
share, these remain the better fit:

- **A database** — create one under **Databases** and connect to it with an
  environment variable.
- **Object storage** — S3, MinIO or similar for user uploads and generated
  files.

Two things that look like solutions and are not:

- **`VOLUME` in the Dockerfile alone**, with nothing declared in the deploy's
  settings, still gives each new container a fresh anonymous volume — nothing
  carries over.
- **Mounting something by hand with `docker run`** is undone by the next
  deploy, which recreates the container through the panel.

> **Do not add a `docker-compose.yml` to an existing Git Deploy to get volumes.**
> The presence of a compose file switches the deploy onto a different code path
> that does not read the Domain field, does not write an nginx vhost, does not
> issue a certificate, and does not remove the container already running. Your
> domain goes on serving the previous build while the new stack runs beside it
> on its own port. Blue-green deploys and preview environments are unavailable
> while a compose file is present, and a rollback entry recorded under Compose
> has no image to roll back to. Use the Persistent Volumes field above instead —
> it is built for exactly this and keeps the domain, certificate, zero-downtime
> swaps, previews and rollback all working.

Two parts of that warning were closed in v2.148.0, and the rest of it stands:

- A compose file with a service that **builds from source instead of naming an
  image** is now **refused**, and the refusal names the services. Previously the
  compose engine skipped them silently, so a repository with a Dockerfile — the
  usual case — deployed without its own application. If you see that refusal,
  either give each of those services an already-built `image:`, or remove the
  compose file: without it the deployment builds your Dockerfile and also gets
  the domain, the certificate, zero-downtime swaps, previews and rollback.
- A compose deploy in which **no service stayed running** is now recorded as
  **failed**, with the agent's reason. Previously the panel wrote `running` for
  it, because the per-service outcomes arrive inside a successful HTTP response
  and nothing read them. This mattered more than it sounds: the compose engine
  removes nothing, so a *second* compose deploy of the same deployment collides
  with its own container names and every service fails — and that was reported
  as a successful deploy of the new commit.

## Nixpacks Auto-Detection

DockPanel uses [Nixpacks](https://nixpacks.com) to automatically detect your app's language and build it into an optimized Docker image -- no Dockerfile required.

Supported languages include: Node.js, Python, Go, Rust, Ruby, PHP, Java, .NET, Elixir, Haskell, Crystal, Dart, Swift, Zig, and more (30+ total).

The build pipeline picks a method in this order:

1. **Your Dockerfile** -- If the repository contains the file named in the **Dockerfile** field (default `Dockerfile`, relative to the build context) and git tracks it
2. **Nixpacks** -- Auto-detect language from project files (`package.json`, `requirements.txt`, `go.mod`, etc.)
3. **Built-in detection** -- A generated Dockerfile for common project types, when Nixpacks cannot build the project

A configured pre-build command skips Nixpacks, because it is added to the generated Dockerfile.

A Dockerfile build receives the **build args**. The environment variables are set on the running container, not during the build.

The build method used is tracked per deployment in the deploy history.

### Customizing the Build

If Nixpacks does not detect your app correctly, commit a `Dockerfile` to your repository and DockPanel will use it instead.

For Nixpacks-specific customization, add a `nixpacks.toml` to your repository:

```toml
[phases.setup]
nixPkgs = ["...", "ffmpeg"]

[phases.build]
cmds = ["npm run build"]

[start]
cmd = "npm start"
```

## Preview Environments

Preview environments let you deploy branches for testing before merging.

### How It Works

1. Create a Git Deploy for your main branch
2. Configure **preview_ttl_hours** (e.g., `72` for 3-day TTL)
3. Push to a feature branch and trigger the webhook
4. DockPanel creates a preview deployment on an auto-assigned port
5. Access it at `preview-branch-name.example.com` or via the assigned port
6. After the TTL expires, the preview is automatically cleaned up

### Branch Deletion Cleanup

When a branch is deleted in GitHub/GitLab, the webhook notification automatically removes the corresponding preview environment. No manual cleanup needed.

### TTL Reset

If you push new commits to a preview branch, the TTL timer resets. The preview stays alive as long as the branch is active.

## Deploy Protection (two-person rule)

Tick **Require another admin's approval before deploy** on a deployment and pressing
Deploy no longer builds anything. It files a request, and a *different* administrator has
to approve it.

1. The owner presses **Deploy**. The panel confirms that a request will be filed rather
   than a deploy started, and the other administrators are notified once.
2. The request appears under **Pending Approvals** at the top of the Git Deploy page,
   naming the deployment, the repository and branch, and who asked.
3. A second administrator presses **Approve** — which starts the build — or **Reject**,
   which is final; the requester has to ask again.

Notes worth knowing before you rely on it:

- **You cannot approve your own request.** On an install with only one administrator
  nobody can ever approve, so the owner gets a **Withdraw** button instead. That is the
  only way out — a deployment may have just one request waiting at a time.
- **It covers the Deploy button only.** Webhook deploys, scheduled (cron and one-time)
  deploys, and rollbacks all still deploy without approval. If you need those covered,
  turn them off on the deployment as well. Deploys from GitHub Actions (OIDC) are refused
  outright on a protected deployment.
- **The deployment's owner can switch the setting off** — the administrator it constrains,
  and no other: editing a deployment is scoped to the account that owns it, so a second
  administrator cannot clear the flag on someone else's. Doing so cancels whatever was
  waiting, and is written to the security audit log, which cannot be edited or deleted.
  Treat it as a guard against acting alone by accident, not as a control over an
  administrator who does not want it.
- Approvals and rejections are kept as a record of who decided what, and survive the
  deletion of the account that made them.

## Rollback

Every deployment is tracked in the deploy history with a build hash and timestamp.

### From the Panel

1. Go to **Git Deploys** and open your deployment
2. Click the **History** tab
3. Find the version you want to roll back to
4. Click **Rollback**

DockPanel performs a blue-green rollback: it starts the old version in a new container, verifies the health check, and switches traffic -- the same zero-downtime process as a forward deploy.

## Deploy History

Each deploy records:

- **Commit hash** and message
- **Build method** (Nixpacks, Dockerfile, or auto-detect)
- **Build duration**
- **Deploy status** (success, failed, rolled back)
- **Timestamp**

View history from the panel or filter deploys in the activity log.
