# config-schemas

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/config-schemas)

JSON Schemas (draft 2020-12) for every Vulnesis config-as-code kind: the documents `vulnesis config apply` reads from `.vulnetix/config/`, the Terraform provider manages, and the console's "Download as code" writes. This repository is the source of truth; the config engine, the CLI and the provider import it pinned to a release.

Reference documentation for every kind is at https://docs.vulnes.is (the Platform IaC segment).

## Kinds

| Kind | Since | What it declares |
|---|---|---|
| `QualityGate` | v1.0.0 | The checks every `vulnesis scan` in CI must pass. One per tenant. |
| `JailPolicy` | v1.1.0 | The ordered jail rules for the tenant default or one repository. |
| `JailExemption` | v1.1.0 | A time-boxed waiver of a jail rule for one repository. |
| `LicensePolicy` | v1.1.0 | Licence categories, severities, scopes and per-project overrides. Also valid as the flat `.vulnetix/license-policy.yaml`. |
| `PackageFirewallPolicy` | v1.1.0 | Package firewall thresholds, blocks, mode, per-ecosystem modes and mirrors. One per tenant. |
| `PackageList` | v1.1.0 | Allow or deny list entries, as purls, including namespace entries such as `pkg:npm/@acme/*`. Since v1.27.0 also for Helm, Chef, Terraform, Homebrew, the AUR and Arch Linux, and for one `PermissionSet` (`permissionSet`). |
| `AiFirewallPolicy` | v1.1.0 | Providers, models, guardrails, capability lists and hold for review. The `.vulnetix/ai-firewall.yaml` document. One per tenant. Since v1.22.0 a `blocked_pattern` or `pii_redact` rule may read the model's answer (`direction`). |
| `AiProvider` | v1.1.0 | A custom AI Firewall provider. |
| `AiGovernanceList` | v1.1.0 | A tool, MCP server, skill or client allow or deny list. |
| `RiskStrategy` | v1.1.0 | An ordered risk prioritisation strategy. |
| `RemediationPolicy` | v1.1.0 | Remediation windows per severity band, or a published standard. One per tenant. |
| `Suppression` | v1.1.0 | A suppression rule with its scope, OpenVEX justification and expiry. |
| `VexSource` | v1.1.0 | VEX documents read back as suppression rules, from TEA, S3, git, a path or URLs. |
| `MalwareIoc` | v1.1.0 | An indicator of compromise the tenant manages. |
| `ApiSpecSource` | v1.2.0 | Where Vulnesis finds an organisation's OpenAPI and Swagger descriptions. |
| `LicenseExceptions` | v1.3.0 | Attributed, expiring exceptions to the licence policy, blanket or per package. Also valid as the flat `.vulnetix/license-exceptions.yaml`. Validate only: the server does not store it yet. |
| `SavedSearch` | v1.3.0 | A Guardian saved search, in the Guardian search language or Sigma. |
| `DetectionRule` | v1.3.0 | A Guardian alert rule: your own Sigma, a saved search, a countermeasure, a SigmaHQ rule or a built-in indicator rule, with its tuning. |
| `AlertTrigger` | v1.3.0 | Run a saved search or rule on a schedule and start a workflow, post a message or send an email when it returns rows. |
| `ScheduledReport` | v1.3.0 | Send a saved search's rows on a calendar, to messaging connections or email. |
| `LogSource` | v1.3.0 | A way logs reach Guardian: the AWS stack's token, Cloudflare Logpush jobs, or the events API. |
| `GuardianSubscription` | v1.21.0 | The organisation's Guardian pack, billed to its own Stripe customer, with an optional promotion code and a monthly spend cap the apply never exceeds. Delete releases it from IaC and never cancels billing. One per tenant. |
| `AwsConnection` | v1.3.0 | How Vulnesis reaches the AWS estate: IAM Identity Center or an access key. One per tenant. |
| `AwsAccount` | v1.3.0 | One connected AWS account, whether it is swept, and its stack deploy. |
| `CloudSensors` | v1.3.0 | Which AWS-native sources and Vulnesis passes are read, for every account or one. |
| `DetectionRuleFeed` | v1.3.0 | A published feed of virtual patches, countermeasures and catalogue rules in one format. |
| `RuntimeSensorPolicy` | v1.3.0 | The configuration runtime sensors enroll with: mode, hold, feeds, forwarding and tamper protection. Since v1.12.0 it also says whether sensors update themselves (`autoUpdate`), since v1.14.0 whether they may take a new major version (`allowMajorUpdate`), since v1.19.0 an https release mirror (`updateBaseUrl`), and since v1.25.0 what the software and hardware lists hold (`sbom`, `hbom`, `readHomes`, `serialNumbers`). |
| `Organization` | v1.5.0 | The organisation's display name and company email domains. One per tenant. Since v1.15.0 it also says whether Drift protection is on (`driftProtection`): the console and legacy APIs then refuse changes to settings managed by Platform IaC. |
| `Member` | v1.5.0 | A person in the organisation by email, with their role. A new member is invited and reports `Pending` until they accept. Since v1.18.0 a person can hold the `developer` role: they apply Platform IaC (every kind except `Organization`, `Member`, `ServiceAccount` and `VaultEntry`) and manage nothing else. |
| `ServiceAccount` | v1.5.0 | A CI credential that is not a person. Its API key is returned once, by the apply that creates it. Since v1.17.0 it can hold the `developer` or `owner` role (`role`); `developer` is the credential for Terraform and CI that apply Platform IaC (every kind except `Organization`, `Member`, `ServiceAccount` and `VaultEntry`). v1.16.0 offered `admin` instead; that role is retired, so the schema still reads the word and the server refuses it. |
| `NotificationDefaults` | v1.5.0 | Which events are pushed to people who have not chosen for themselves. One per tenant. |
| `VaultEntry` | v1.5.0 | A secret in the tenant's vault (provider key, environment variable or management key) with its grants per surface. The value is sent once and never exported. Since v1.26.0 agents can use one through Secret Shield without getting it (`shield`). |
| `GitHubInstallation` | v1.5.0 | Adopts an installation of the Vulnesis GitHub App by its installation id. The App is installed on GitHub; deleting the document does not uninstall it. |
| `ForgeConnection` | v1.5.0 | How the Software Factory reaches GitLab, Gitea, Forgejo or GitHub Enterprise Server: a bot token or a GHES App, and an optional OAuth application for members' own sign-in. |
| `WizConnection` | v1.5.0 | The Wiz service account, verified from inside the connected AWS account. One per tenant; a change replaces it. |
| `MessagingConnection` | v1.5.0 | A messaging destination: Slack (authorized in a browser), Teams, Discord, Google Chat, Jira or a signed webhook. Its credential is kept in the secrets vault. |
| `MessagingRoute` | v1.5.0 | Which events go to which messaging connections, with filters, mentions, template, digest and rate limit. |
| `MessagingTemplate` | v1.5.0 | An organisation's own message template, compiled at plan and versioned on every change. |
| `FactorySettings` | v1.6.0 | The Software Factory settings document: autonomy, System One, crews, forge, Pix, budgets, schedules, defaults and delivery settings. One per tenant. Since v1.20.0 `defaults` also has a switch for the repo scout and for each of the 34 Vulnesis CLI workflows (`cli-*`). Since v1.22.0 `systemone` also has the decision model chosen on OpenRouter (`provider_model`, `fallback_provider_model`). |
| `ScannerProfile` | v1.6.0 | The factory's scanners, minimum SLSA level and build evidence. One per tenant. |
| `FactoryManagedOrg` | v1.6.0 | An organisation or account the Software Factory manages. Which repositories the GitHub App reaches stays on GitHub. |
| `RepositorySettings` | v1.6.0 | The factory's autonomy, kanban mode, token cap, branch protection, TEA publishing and default workflow opt-outs for one repository. Since v1.7.0 it also carries the repository's asset labels, owner and criticality, which are CEL `finding` variables. Since v1.20.0 `defaultsOff` also names the repo scout and the 34 Vulnesis CLI workflows (`cli-*`). |
| `FactoryWorkflow` | v1.6.0 | A Software Factory workflow graph, saved as a new version on every change and published with `publish: true`. Since v1.13.0 a draft (`publish: false`) and a `config-apply` step may have an empty `config`; a published step of any other type still needs one setting. |
| `FactoryTrigger` | v1.6.0 | A trigger node of a workflow: a webhook event with typed conditions, a finding, a label, a kanban move, a firewall sighting or a manual run. |
| `FactorySchedule` | v1.6.0 | A cron schedule that starts a workflow, with its time zone and timer. |
| `FactoryBudget` | v1.6.0 | A token or call budget for the factory, an organisation, a repository, a workflow or one step, with alerts and the action at the limit. |
| `AgentProfile` | v1.6.0 | A Belai agent definition and the files beside it, by the id in its front matter. Versioned on every change. |
| `Crew` | v1.6.0 | A named set of Belai worker agents a host runs together. |
| `LibraryItem` | v1.6.0 | A skill, prompt, command, process, MCP server, repo, budget, provider, rewrite table, hook bundle or launch configuration of the Belai library, checked by the library's own validator. |
| `SandboxLaunchProfile` | v1.6.0 | What the next launch of a Pix sandbox installs and how Belai runs on it. |
| `SandboxEgressPolicy` | v1.6.0 | A Pix sandbox's egress mode and the hostnames it may or may not reach. |
| `TeaProduct` | v1.6.0 | A product published through the Transparency Exchange API. Its releases and artifacts are published by CI, not declared. |
| `TeaComponent` | v1.6.0 | A component published through the Transparency Exchange API. |
| `TeaCollection` | v1.6.0 | The collection of a release CI has published, so an access policy can name it. |
| `TeaAccessPolicy` | v1.6.0 | Who may read a TEA product, component or collection: internal, shared with named organisations, private (any signed-in account), or public. |
| `TeaPublicationTarget` | v1.6.0 | A remote TEA server registered for mirroring, with its credential. |
| `Campaign` | v1.6.0 | A remediation campaign: its scope, done criteria, timing, deadline and contributors. Removing it archives the campaign. |
| `SsvcPolicy` | v1.8.0 | How the tenant makes its CISA SSVC decision (Track, Track*, Attend, Act): how signals become the decision points, table cells read differently, rules that decide by finding or repository, and what each outcome asks. One per tenant. |
| `RegistryConnection` | v1.10.0 | A private npm, PyPI, Maven or OCI registry that scans may read, with its scope. The credential is kept in the secrets vault. |
| `ComplianceTarget` | v1.11.0 | A compliance obligation and how often it is measured: a report framework run on a cadence, or a SLSA level, NIST SSDF or cryptography (CEL over the CBOM) target that is evaluated. |
| `PermissionSet` | v1.27.0 | A named group of people and service accounts with package firewall settings of its own, and the support person who answers its requests. What it does not set comes from `PackageFirewallPolicy`. |
| `AccessApp` | v1.23.0 | An app or API behind the Access Broker: the names clients use, where it runs, the providers its requests can be for and the ways to sign in. |
| `AccessProvider` | v1.23.0 | How the Access Broker recognises which service a request is for, and the vault secret it attaches. Since v1.26.0 also what agents and services may do there (`nonHuman`) and which requests only read (`reads`). |
| `AccessAuthMethod` | v1.23.0 | A way for callers of the Access Broker to prove who they are: Vulnesis, OpenID Connect, SAML, Tailscale, WireGuard, SSH, Nostr, Bluesky, a DID, SQRL, a network, a key in a header, a signature, or none. Since v1.26.0 also Web Bot Auth. |
| `AccessIdentity` | v1.23.0 | Ties a member or service account to the keys and accounts they sign in to the Access Broker with. Since v1.26.0 also an agent or service with no role here (`nonHuman`), and the members who answer for it. |
| `AccessRule` | v1.23.0 | Who may do what through the Access Broker, by identity, claims, path, method, source and a CEL condition. Since v1.26.0 also by the kind of caller (`who.kinds`), and about keys in Secret Shield (`secrets`). |
| `AccessList` | v1.23.0 | Addresses or domain names for the Access Broker to refuse, require or test in rules, written here or read from a feed. |
| `AccessProgram` | v1.25.0 | A program on enrolled hosts: how a host recognises it, and what it may touch wherever it runs (its ringfence). |
| `AccessHost` | v1.25.0 | One enrolled host: the name and groups that rules use, whose it is, and its settings. |
| `AccessHostProfile` | v1.25.0 | Settings that enrolled hosts share: watch or pause, which proofs they need, and what happens offline or without an answer. Since v1.26.0 also what agents may do there (`nonHuman`, `agentKeys`). |
| `AccessHostMethod` | v1.25.0 | A way for an enrolled host to prove which one it is: a TPM, a certificate, a cloud or workload token, AWS, a security key, a confidential VM, Kerberos, device management, SSH or a DID. |
| `AccessConnection` | v1.26.0 | A read of the service accounts, apps and tokens at Entra, Google Workspace, Okta, GitHub, AWS or Slack, and what to do with those that go around the Access Broker. |

A field or kind whose description says "Not stored yet" (`CloudSensors` for one account), and the whole of `VexSource`, is ahead of the server: it validates today, and applying it needs the backend change the description names.

## Schema URLs

Each release publishes every schema as a release asset. The asset URL is the schema's `$id`.

| Use | URL |
|---|---|
| A pinned version | `https://github.com/Vulnesis/config-schemas/releases/download/v1.0.0/QualityGate.schema.json` |
| The newest release | `https://github.com/Vulnesis/config-schemas/releases/latest/download/QualityGate.schema.json` |
| Any kind, by its `kind` field | `.../vulnetix-config.schema.json` |
| The kinds in a release | `.../index.json` |

Every asset has a Sigstore bundle beside it (`<file>.sigstore.json`, keyless, signed by this repository's release workflow), and `SHA256SUMS` lists them all:

```sh
cosign verify-blob QualityGate.schema.json \
  --bundle QualityGate.schema.json.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Vulnesis/config-schemas/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To validate as you type in an editor with the YAML language server, start a file with:

```yaml
# yaml-language-server: $schema=https://github.com/Vulnesis/config-schemas/releases/latest/download/vulnetix-config.schema.json
```

## A document

```yaml
apiVersion: vulnetix.com/v1
kind: QualityGate
metadata:
  name: default
spec:
  severity: high
  blockMalware: true
```

`apiVersion` is the document format and stays `vulnetix.com/v1`. The release version moves on its own: additive changes are a minor release, and anything that could reject a document an earlier release accepted needs a major release.

## Kind metadata (`x-vulnetix`)

Every schema carries an `x-vulnetix` object at its root. Validators ignore it; generators and clients read it instead of keeping their own tables. Each release's `index.json` repeats it per kind as `meta`, and Go code reads it with `configschemas.KindMeta(kind)`.

| Field | Meaning |
|---|---|
| `validateOnly` | The CLI validates the kind and never sends it: nothing on the server stores it yet. Plan notes it; apply skips it. |
| `singleton` | One per tenant, named `default`. |
| `dependsOn` | Kinds this kind refers to by `metadata.name`, which apply creates first. A kind listed may be newer than the release. |
| `secrets` | Field paths that take a `valueFrom`. The value is read on the client, sent once, and never exported or shown. |
| `celFields` | Field paths that take a CEL expression, each with the `env` (the [cel](cel/README.md) context) it is compiled and evaluated in. |

Paths are dotted from the document root, and `[]` means every item of an array: `spec.rules[].when`. A test derives `singleton`, `secrets` and `celFields` from the schema itself and fails when the annotation disagrees.

## Use from Go

```go
v, err := configschemas.NewValidator()
docs, err := configschemas.Decode(file) // multi-document YAML or JSON
for _, d := range docs {
	if err := v.Validate(d); err != nil { ... }
}
```

Validation never fetches anything: `$ref`s resolve against the embedded copy.

## Layout

| Path | What |
|---|---|
| `schemas/<Kind>.schema.json` | One schema per kind. `$id` uses `v0.0.0-dev`; the release rewrites it to the tag. |
| `schemas/common.schema.json` | Shared definitions: metadata, `valueFrom` secrets, CEL expressions, purl, severities, VEX justifications. |
| `examples/<Kind>/minimal.yaml` | One document with only the required fields. |
| `examples/<Kind>/advanced.yaml` | Every field, a CEL rule where the kind takes one, and secrets as `valueFrom.env`. Several documents when the kind has mutually exclusive forms. The Terraform provider and the docs render both files; a test holds them to this shape. |
| `examples/<Kind>/unsupported-features.yaml` | Fields the schema accepts that a server cannot honour yet, so they are kept out of `advanced.yaml`, which is applied. Validated, and counted with `advanced.yaml` toward setting every field. Only VexSource has one. |
| `examples/<Kind>/*.yaml` | Other valid documents. |
| `testdata/invalid/<Kind>/*.yaml` | Documents that must be rejected; the first line says why. |
| `cmd/schemacheck` | `release` builds the release files; `compat` fails a release that breaks the previous one without a major bump. |
| `cel/` | The CEL environments for rule expressions, with golden vectors. See [cel/README.md](cel/README.md). |
| `cmd/celdoc` | Prints the CEL variable reference as Markdown for the docs site. |
| `ssvc/` | The CISA SSVC decision (Coordinator table 2.0.3) and the SsvcPolicy that configures it, shared by every runtime that decides. |

## Develop

```sh
go test ./...
go run ./cmd/schemacheck release --version v0.0.0 --out /tmp/dist
```

## Release

```sh
git tag v1.1.0 && git push origin v1.1.0
```

`.github/workflows/release.yml` tests, checks compatibility against the previous tag, builds, signs and publishes. If the job fails after the tag exists, run the workflow by hand with that tag; every step is safe to repeat.

## License

Apache-2.0.
