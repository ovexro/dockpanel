# DockPanel deploy action

Deploy a [DockPanel](https://github.com/ovexro/dockpanel) git deployment from GitHub Actions, authenticated with GitHub's OIDC token. No secrets are stored in GitHub or in the panel.

```yaml
- uses: ovexro/dockpanel/integrations/github-action@<release tag>
  with:
    panel-url: https://panel.example.com
    deploy-id: 3f2c9a7e-1b4d-4e8f-9c21-7a5d0e6b8f13
```

Replace `<release tag>` with a [DockPanel release](https://github.com/ovexro/dockpanel/releases) such as the one your panel runs. The panel prints the finished line for you.

The action asks GitHub for a short-lived OIDC token, sends it to your panel to start the deployment, then follows the deployment step by step. The step fails if the deployment fails.

## How this differs from the webhook

DockPanel git deployments can also be triggered by a push webhook. That needs a shared secret, and anyone who has the secret can start a deploy. With OIDC:

- **No stored secret.** GitHub signs a token for each job run, and the panel checks the signature against GitHub's published keys.
- **Bound to a repository, ref and environment.** The panel accepts a token only if it was issued to the repository you configured, and optionally only for a given ref (such as `refs/heads/main` or `refs/tags/v*`) and a given GitHub environment.
- **Deploys when your workflow decides to.** You can deploy after tests pass, after an environment approval, or on a release tag, rather than on every push.

## Setup

### 1. Trust the repository in DockPanel

1. In DockPanel, open the git deployment you want to deploy.
2. Find the **GitHub Actions (OIDC)** card.
3. Enter the repository as `owner/repo`.
4. Optional: restrict the **ref** (for example `refs/heads/main`, or `refs/tags/v*` for release tags) and the **environment** (for example `production`).
5. Optional: set an **audience**. Left empty, the panel saves the address you opened it at, and this action sends the origin of `panel-url` by default, so the two match when `panel-url` is that same address. If you set a custom audience, or reach the panel at a different address from CI, pass the trust's audience as `audience`.
6. Save. Copy the deployment's ID, which you'll need for `deploy-id`.

### 2. Add the workflow

The job needs `permissions: id-token: write`. Without it, GitHub doesn't give the job an OIDC token.

```yaml
name: Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: ovexro/dockpanel/integrations/github-action@<release tag>
        with:
          panel-url: https://panel.example.com
          deploy-id: 3f2c9a7e-1b4d-4e8f-9c21-7a5d0e6b8f13
```

`panel-url` and `deploy-id` aren't secret, so you can put them in the workflow or in repository variables (`${{ vars.DOCKPANEL_URL }}`).

## Examples

### Test, then deploy to a protected environment

Set up an environment called `production` under **Settings, Environments** in GitHub, and add required reviewers. Then set the trust's environment to `production` in DockPanel. Only jobs that ran in that environment, after a reviewer approved them, can deploy.

```yaml
name: Release

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test

  deploy:
    needs: test
    runs-on: ubuntu-latest
    environment: production
    permissions:
      id-token: write
    steps:
      - id: deploy
        uses: ovexro/dockpanel/integrations/github-action@<release tag>
        with:
          panel-url: ${{ vars.DOCKPANEL_URL }}
          deploy-id: ${{ vars.DOCKPANEL_DEPLOY_ID }}
          timeout: 1200
      - run: echo "Deployed ${{ steps.deploy.outputs.commit }} (${{ steps.deploy.outputs.state }})"
```

In a job with `environment:`, GitHub sets the token's subject to `repo:owner/repo:environment:production`, and the panel checks it against the trust's environment.

### Deploy on release tags

Set the trust's ref to `refs/tags/v*` in DockPanel.

```yaml
name: Deploy tag

on:
  push:
    tags: ['v*']

permissions:
  contents: read
  id-token: write

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: ovexro/dockpanel/integrations/github-action@<release tag>
        with:
          panel-url: https://panel.example.com
          deploy-id: 3f2c9a7e-1b4d-4e8f-9c21-7a5d0e6b8f13
```

The trust decides who may trigger a deploy. What gets deployed is always the head of the branch configured on the git deployment in DockPanel, not the tag. See [Which commit is deployed](#which-commit-is-deployed).

### Start a deploy without waiting

```yaml
      - uses: ovexro/dockpanel/integrations/github-action@<release tag>
        with:
          panel-url: https://panel.example.com
          deploy-id: 3f2c9a7e-1b4d-4e8f-9c21-7a5d0e6b8f13
          wait: false
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `panel-url` | yes | | Base URL of your panel, for example `https://panel.example.com`. A trailing slash is removed. |
| `deploy-id` | yes | | ID (UUID) of the git deployment. |
| `audience` | no | origin of `panel-url` | Audience to request in the OIDC token. Must match the trust's audience. |
| `wait` | no | `true` | Wait for the deployment to finish, and fail the step if it fails. |
| `timeout` | no | `900` | How many seconds to wait. |
| `poll-interval` | no | `5` | Seconds between status checks. |

## Outputs

| Output | Description |
|---|---|
| `deploy-id` | ID of the deployment run the panel started. |
| `state` | `succeeded`, `failed`, `running` (with `wait: false`, or after a timeout) or `unknown`. |
| `commit` | The commit the panel deployed, when the panel reports it. |

The action also writes a job summary with the deployment name, branch, run ID, commit, state and duration.

## Which commit is deployed

DockPanel deploys the head of the branch configured on the git deployment. It doesn't deploy `GITHUB_SHA`. If the branch has moved on since the workflow started, or the workflow ran for another branch or a tag, the deployed commit is different, and the action shows a warning. To deploy the exact commit that was tested, run the workflow on the deployment's branch and keep that branch's history linear.

## Troubleshooting

| Error | Cause and fix |
|---|---|
| `GitHub did not provide an OIDC token` | Add `permissions: id-token: write` to the workflow or job. Pull requests from forks never get a token. |
| HTTP 401 | The token was rejected. Usually the audience doesn't match: set `audience` to the value configured on the trust, or clear it on both sides. It can also mean the token was already used, or the panel's clock is wrong. |
| HTTP 403 | The token is valid but doesn't match the trust policy. Check that the repository, ref and environment in DockPanel match the workflow. The error message names the mismatch. A repository that was deleted and created again under the same name is also rejected, because the trust is pinned to the repository ID. |
| HTTP 404 | No GitHub OIDC trust is configured for this deployment, or `deploy-id` is wrong. |
| HTTP 409 `Deploy already in progress` | Another deploy of this deployment is running. Use a `concurrency:` group in the workflow so runs wait for each other. |
| HTTP 409 `active critical/major incident` | A monitor on this deployment's domain has an open critical or major incident, and DockPanel blocks the deploy until it is resolved. |
| HTTP 409 `requires approval from another admin` | The deployment has approval turned on, and CI can't approve itself. Turn approval off in DockPanel and add required reviewers to a GitHub environment instead. |
| HTTP 502 | The panel couldn't reach GitHub's signing keys or the deploy target server. The action retries once. |
| State `unknown` | The panel lost track of the deploy, usually because it restarted during the deploy, or can no longer say how the post-deploy command ended. Check the deployment's history in DockPanel. |
| Timed out | The deploy took longer than `timeout`. It may still finish, so check the panel, then raise `timeout`. |

For one deploy at a time per deployment:

```yaml
concurrency:
  group: dockpanel-deploy
  cancel-in-progress: false
```

## Security notes

- **Step output stays in the panel.** Git, build and hook output can contain credentials, and workflow logs are public for public repositories, so the panel only tells the action which step ran and how it ended. Read the output in the deployment's history in DockPanel. The exception is a post-deploy hook, whose output DockPanel doesn't keep.
- **Repository ID pinning.** On the first accepted token, DockPanel records the repository's numeric ID, and later tokens must carry that same ID. If someone deletes the repository and creates another one with the same name, its tokens are refused. If you change the trust to a different repository, the pin is cleared and set again on the next deploy.
- **Single-use tokens.** A token can start one deploy only, also across a panel restart. A request that is refused, for example because a deploy is already running, doesn't use the token up. The action requests a new token for every request, and tokens expire after a few minutes.
- **Approval-protected deployments are refused.** A deployment that needs a second admin's approval can't be started from CI, since a workflow can't approve itself. Use required reviewers on a GitHub environment, and restrict the trust to that environment.
- **Use HTTPS.** The token is a bearer credential until it expires. The action warns if `panel-url` uses plain `http` to anything other than localhost.
- The token is masked in the logs.

## Development

The action has no dependencies. It uses Node 24 built-ins and the global `fetch`.

```sh
npm test
```

The tests start a local server that stands in for GitHub's token endpoint and the DockPanel API, and run `index.js` as a child process the same way the Actions runner does.

## Versioning

The action lives in the DockPanel repository and is released with it, so `@v…` is a DockPanel release tag. Use the tag of the version your panel runs; the **GitHub Actions (OIDC)** card prints it. For security-sensitive workflows, pin to the full commit SHA of that release instead.

## License

AGPL-3.0-only, like DockPanel itself; see [LICENSE](LICENSE). Referencing the action with `uses:` runs it unmodified on GitHub's runner and places no licence obligation on your repository or your workflows.
