# AGENTS.md

Instructions for coding agents working on `vocdoni/oauth`: the central sign-in service for Vocdoni internal tools (Dex at `https://oauth.vocdoni.org`), its Go kit (`vocauth`) and its Node kit (`@vocdoni/oauth`). [README.md](README.md) is the full guide for humans; this file holds what an agent must not get wrong. Where they disagree, the code wins and both need fixing.

Adding sign-in to a tool (not changing this repository) is documented in the `vocdoni-internal-oauth` skill at `skills/vocdoni-internal-oauth/` (`SKILL.md`, `references/`).

## Setup and checks

Go 1.26 or newer, Node.js 24 (`node/.nvmrc`) with npm, and Docker for the image. Do not switch the Node kit to another package manager: CI installs from `node/package-lock.json`.

Before you say a change is done, run what CI runs (`.github/workflows/ci.yml`) for the parts you touched:

```bash
make test                                    # Go kit and example tests; Node kit install, typecheck, tests
(cd go && go vet ./... && golangci-lint run)             # also in examples/go; CI uses golangci-lint v2.15.0
(cd node && npm run build && npm pack --dry-run)         # the kit builds and packs
(cd node && npm audit --audit-level=high --omit=dev)     # after a dependency change
shellcheck scripts/*.sh                      # after editing a script
make smoke                                   # after editing config.yaml, the Dockerfile or scripts/ (needs Docker, curl, jq, network)
docker build --target dev -t oauth:dev-config .          # after editing dev/config.yaml or the Dockerfile
```

CI also runs gitleaks over the whole history and `govulncheck` on both Go modules.

## Layout

```
config.yaml          Dex configuration of oauth.vocdoni.org (gomplate template); staticClients is its last section
dev/config.yaml      local provider: password database instead of Google, one user, client "dev"
Dockerfile           upstream Dex plus config and logo; targets: default (production) and dev
docker-compose.yaml  the local provider that make dev starts, on http://localhost:5556
scripts/             add-client.sh (make add-client), smoke.sh (make smoke)
go/                  Go kit, module github.com/vocdoni/oauth/go, package vocauth
node/                Node kit @vocdoni/oauth (src/, test/)
examples/            go/ and express/: minimal tools using the kits
docs/proxy.md        oauth2-proxy recipe (untested)
skills/              vocdoni-internal-oauth/: integration guide and Claude Code skill (SKILL.md, references/)
.claude-plugin/      the vocdoni-internal-oauth plugin manifest
```

## Rules

- Never commit a secret: client secrets, Google credentials and cookie keys live in Railway variables or the tool's secret store. `config.yaml` names the variable (`secretEnv`), never the value. `.gitignore` covers `.env*`, `*-secret*.txt`, `*-token.txt` and `*-api-key.txt`; do not work around it.
- Register a client with `make add-client ID=<id> URL=<callback> [NAME=...]`, not by hand: it writes the gomplate presence check that stops Dex when the secret variable is missing, and quotes the id. Only an extra redirect URI is added by hand, as a line under the client's `redirectURIs`. Production clients take `https` URLs only, never `localhost`.
- A change to `config.yaml` reaches production once it is merged and the Railway service is redeployed, and a client whose `CLIENT_<ID>_SECRET` is unset stops Dex. Merging and deploying are the maintainer's call.
- The two kits behave the same and share the cookie format byte for byte. Change both in the same pull request, and regenerate the fixtures that each kit checks against the other: `go test -run TestCookieFixturesGo -update` in `go/` and `npm run fixtures` in `node/`.
- Every source file starts with `SPDX-License-Identifier: AGPL-3.0-only`.
- Commits are conventional with a lowercase summary: `feat(clients): …`, `fix(kits): …`, `build(deps): …`, `docs(readme): …`.
- Releases are tags: `go/vX.Y.Z` for the Go kit, `node/vX.Y.Z` (matching `node/package.json`) for the Node kit, which `.github/workflows/release-node.yml` turns into a GitHub release with the tarball. The image is published from `main`. Do not push tags or create releases unless asked.
- A change to what the skill describes updates `skills/vocdoni-internal-oauth/` in the same pull request (see Skills maintenance).

## Skills maintenance

`skills/vocdoni-internal-oauth/` (`SKILL.md`, `references/`) is the integration guide for tool authors and a Claude Code skill. `.claude-plugin/plugin.json` makes this repository the plugin `vocdoni-internal-oauth`. Users install it from the [vocdoni/skills](https://github.com/vocdoni/skills) marketplace with `claude plugin install vocdoni-internal-oauth@vocdoni`, and they get what is on `main`. For that, the marketplace entry in vocdoni/skills must point at this repository as a remote plugin (`"source": { "source": "github", "repo": "vocdoni/oauth" }`, no `version`); that entry is changed there, not here.

**Rule: a pull request that changes any of the following updates `skills/vocdoni-internal-oauth/` in the same pull request.**

| Change | Update |
| --- | --- |
| Public API or behaviour of a kit: exports, options, defaults, routes, cookies, status and error codes, admission, `return_to` rules, minimum Go or Node version, how to install it | `references/go.md`, `references/node.md`, and the facts and rules in `SKILL.md` |
| Client registration: `scripts/add-client.sh`, the `add-client` target, the Railway steps | `SKILL.md` step 2, `references/operations.md` |
| Provider policy in `config.yaml`: flows, PKCE, expiry, claims, scopes, connector, admitted domain | "Facts to rely on" in `SKILL.md`, `references/generic-oidc.md` |
| Local development: `dev/config.yaml`, `docker-compose.yaml`, `make dev`, the examples | `references/operations.md`, the local-development rule in `SKILL.md` |
| Deploy and release: image tags, workflows, kit release tags | `references/operations.md`, the install commands in `references/go.md` and `references/node.md` |
| `docs/proxy.md` | `references/generic-oidc.md` |

Registering one more client with `make add-client` changes none of these and needs no skill update.

- Every claim, command and code sample in the skill must match the code on the same commit. State what the code does, not how it came to be.
- `plugin.json` has no `version`, on purpose, and neither should the marketplace entry, so Claude Code tracks this repository's commits and each merge to `main` reaches users. Do not add one: installs would then update only when someone bumps it.
- Keep the plugin `name`, the skill directory and the frontmatter `name` as `vocdoni-internal-oauth`. The marketplace entry and existing `vocdoni-internal-oauth@vocdoni` installs depend on them; renaming needs a matching change in vocdoni/skills.
- The frontmatter `description` (third person, at most 1024 characters) is all the model sees when deciding to load the skill. Update the names it lists when they change.
- Do not add `commands/`, `agents/`, `hooks/`, `bin/`, `output-styles/`, `workflows/`, `themes/`, `monitors/`, `.mcp.json` or `.lsp.json` at the repository root; Claude Code would load them as part of the plugin (files in `bin/` even land on the Bash PATH).
- A skill-only change needs no kit release or image deploy: it ships through the marketplace.
