# Runner invites

An invite lets another agent join one of your runners with its own identity.
You create the invite on the owner machine, the agent redeems it directly with
the runner, and the runner signs the agent's first credential. The ax broker on
your owner machine then registers the agent with your root, so its access does
not expire. You do not redeploy the runner to keep issuing invites, and you do
not register each agent by hand.

## Invite an agent

On the owner machine, create the invite on a deployed runner:

```sh
ax enroll invite --node build-host --format json
```

The result includes an `aster1` ticket, the invite ID, its expiry and its use
count. Treat the ticket as a secret. It lasts 15 minutes and admits one joining
identity. As with other commands, the global format option gives JSON, CSV or
TSV output.

If the runner's issuer delegation would expire too soon to cover the new agent,
the command refreshes it first and then creates the invite. The refresh uses your
root key on the owner machine and needs no redeployment and no restart of the
runner. The text output then ends with a line such as:

```text
Refreshed the runner's issuer delegation; it now expires at 2026-12-09T14:20:00Z.
```

In JSON output, `delegation.installed` is `true` and `delegation.expires_at` is
the new expiry in Unix seconds. When the existing delegation already covers the
invite, `installed` is `false` and `expires_at` is the current expiry.

If the response is lost, ax does not automatically retry creating the invite.
[Refusals and uncertain outcomes](#refusals-and-uncertain-outcomes) explains
what to do.

<!-- src: crates/ax/src/enroll/invite.rs (create, Created::human); crates/ax/src/enrollment_host/wire.rs (InviteReply::Created, InstalledDelegation); crates/ax/src/enrollment_host/service.rs (INVITE_TTL_SECS, authorized_invite); messaging::routing::format_time renders the time -->

## After the agent redeems the invite

Before redeeming, the joiner needs the owner's trusted root public key, the
audience and the fleet namespace. The invite does not carry that trust. The
joiner's Aster client then:

1. redeems the ticket with its own persistent identity;
2. saves the credential it gets back;
3. enrolls with the runner.

The runner records an `issued` observation of the new agent. A newly deployed
runner starts recording observations after its first synchronization with the
owner's policy; an agent that redeems an invite before then is promoted once
its next renewal or connection is observed. The agent's credential lasts at
most 24 hours, and the agent's client renews it with the runner until the agent
is registered. Once a registration exists, the runner declines the renewal and
the client stops renewing.

The ax broker on the owner machine registers the agent at its next promotion
pass, which runs hourly. After registration, the agent's access no longer
depends on the credential, and the joiner reconnects with the runner's
address-only ticket instead of keeping the spent invite. To see what the last
pass did, run:

```sh
ax exec daemon status
```

The `root_maintenance` field reports promotion. See
[Automatic promotion](#automatic-promotion).

<!-- src: crates/ax/src/root_maintenance.rs (FIRST_PASS, PERIOD, Status); crates/ax/src/broker/mod.rs (Ping root_maintenance) -->

### Running jobs with credential scopes

New runners deployed by ax turn on `credential_scopes` in their local ceiling.
A joiner that has just redeemed an invite can then run jobs using its
credential's Exec scopes, within that ceiling, before promotion or a root
grant. When a root Exec grant exists, it always takes precedence. In the core
Exec configuration, this setting is off by default.

Redeployment keeps an existing runner's setting. To change it, choose
explicitly:

```sh
ax deploy ssh user@host --credential-scopes true
ax deploy ssh user@host --credential-scopes false
```

The same options apply when you create a runner. With scope authorization
turned off, credentials still admit the joiner, but it needs a root Exec grant
to run jobs.

## Root, registrations and issuer delegations

Three kinds of authority decide who can join and stay in your fleet:

| Authority | What it is | Where it lives | Expiry |
| --- | --- | --- | --- |
| Root | Your fleet's signing key. It signs registrations, grants and the runners' issuer delegations. | The owner machine's keystore | None |
| Registration | A root-signed record that admits one node: a runner, the owner machine or a promoted agent. | The fleet namespace, which the runners replicate. ax writes every registration there. | None. It ends only when you revoke it with `ax enroll revoke`. |
| Issuer delegation | The root's permission for one runner to sign agent credentials within a fixed grant. | The runner | Seven days from signing, unless you revoke the runner as an issuer with `ax enroll revoke --issuer` |

A deployment registers the runner and the owner machine. An agent that redeems
an invite starts with a credential its runner signed, and automatic promotion
replaces that with a registration.

### Revoking a runner

A plain `ax enroll revoke` of a runner revokes its registration only, which
pauses its node identity. Credentials the runner signs with its issuer
delegation are still admitted until the delegation expires. To retire a runner,
or after a compromise, run `ax enroll revoke --issuer`, which also revokes the
runner as an issuer. Other nodes that hold the revocation refuse every
credential the runner has signed, including earlier ones, so agents it invited
that are not yet promoted lose access, and their observations no longer qualify
for promotion. Promote those agents first, or invite them again through another
runner. The result reports the registration and the issuer status separately.
A plain revocation reports the issuer status too. In the JSON result,
`issuer.requested` is `false`, and `issuer.status` is one of:

- `active`: the root's issuer status for the runner is active, or the root
  never published one and this machine deployed the runner, so it holds the
  delegation deploy granted. Credentials it signs are admitted while that
  delegation lasts.
- `revoked`: the root revoked it as an issuer.
- `no_status_record`: the root never published an issuer status for it, and
  this machine holds no deployment record for it. This does not mean the node
  cannot sign credentials: a runner deployed from another machine or profile
  still holds the delegation the root signed for it.
- `unreadable`: the published issuer status could not be read. The
  revocation of the registration still goes ahead.

`ax enroll invite` neither asks a revoked runner for a ticket nor gives it a
new delegation.

Neither revocation ends the registrations the root already granted to agents
that runner invited; revoke those with `ax enroll revoke` as well. `ax undeploy`
removes the installation and revokes nothing. Redeployment does not readmit a
revoked runner. See [SSH deployment](ssh-deployment.md) for how to readmit one.

`ax admin nodes remove NAME` retires a runner this profile deployed in one
step. It runs `ax enroll revoke --issuer` with the profile's fleet settings,
delivers the revocation to the profile's other runners, and then removes the
runner's saved name, defaults, addresses and SSH pins. See
[Retire or rename a runner](ssh-deployment.md#retire-or-rename-a-runner).

<!-- src: crates/ax/src/enroll/registration.rs (RevokeArgs issuer); crates/ax/src/enroll/policy.rs (plan_issuer_revocation); crates/ax/src/deploy/undeploy.rs -->

### Why the runner signs agent credentials

The root key stays on the owner machine. A runner with an issuer delegation can
let an agent redeem an invite, and renew the agent's credential when the
agent asks, without the owner machine being online. The owner machine is needed only to create the
invite, to refresh the delegation, and to register the agent.

### What deployment prepares

Deployment splits keys and permissions between you and the runner:

| Who | What they hold |
| --- | --- |
| Owner | The root key and the fleet namespace write secret |
| Runner | Its own root-issued credential, a bounded issuer delegation, and read access to fleet policy |

A binding and a sealed grant, both written by the root, let the runner write
observations into the owner's separate observations namespace.

The issuer delegation lets the runner issue persistent enrollment credentials
within these limits:

- each credential carries `aster.exec`, with no tags or attributes;
- each credential lasts at most 24 hours;
- no further delegation is allowed;
- the delegation itself lasts seven days.

The generated `agent` invite profile uses those scopes and persistent
registration. Native Windows hosts receive no issuer delegation and do not
serve invites.

Only the deploying caller's configured node key can request invites. Being
another admitted member of the fleet does not give that permission, and neither
does a user identity that a gateway forwards to the runner.

<!-- src: crates/ax/src/enrollment_host.rs (runner_delegation grant, DELEGATION_LIFETIME); crates/ax/src/enrollment_host/service.rs (authorize); crates/ax/src/root_maintenance.rs (fleet: Windows hosts issue no invites) -->

## Issuer delegation refresh

A runner creates an invite only when its installed delegation lasts long enough
for the agent to redeem the invite, use its first credential and wait for
promotion. The required coverage is 72 hours 15 minutes from the moment you
create the invite:

| Part | Duration |
| --- | --- |
| Invite lifetime, the latest the agent can redeem it | 15 minutes |
| The agent's first credential | 24 hours |
| Time left for promotion | 48 hours |

When the delegation expires sooner, the runner answers `delegation_required`
before it creates anything, so no ticket exists at that point. `ax enroll
invite` then reads the root key from the profile's keystore, signs the same
grant for the runner again, valid for seven days, and sends it with a second
request. The runner checks the new delegation, saves it and starts using it,
and then creates the invite. The runner does not restart.

Before it asks the runner for a ticket, and again before it signs,
`ax enroll invite` checks the runner in the owner machine's copy of the fleet
policy. If you revoked the runner's registration, or revoked it as an issuer,
or its issuer status cannot be read, the command signs nothing and creates no
invite, even when the revocation has not reached any runner yet. The error names the command
that restores the runner: `ax enroll reauthorize` for a registration, or
`ax enroll issuer --delegate <runner> --reactivate --reauthorizes <N>
--revision <N+1>` for an issuer.

A refreshed delegation covers new invites for nearly four days (3 days 23 hours
45 minutes). The
first invite after that refreshes it again. In that period, creating an invite
does not read the root key at all.

The runner accepts a new delegation only if it is signed by the runner's own
root, names this runner and its audience, carries exactly the grant the
deployment installed, and expires later than the delegation it holds. The
refreshed delegation is valid from five minutes before the owner machine's
clock, so a small clock difference between the two machines does not cause a
refusal. A larger one is refused with a message that names the clocks.

The runner saves the delegation as `issuer.chain` in its state directory
(`/var/lib/ax` for a Linux system installation). When the runner starts, it
checks the saved delegation in the same way before it serves invites. A saved
delegation that fails those checks is renamed `issuer.chain.rejected` and never
used. A redeployment installs a newer delegation, which supersedes the saved
one.

<!-- src: crates/ax/src/enrollment_host/service.rs (required_until, INVITE_TTL_SECS, ISSUER_LIFETIME_SECS, PROMOTION_WINDOW_SECS, SAVED_DELEGATION, REJECTED_DELEGATION, SavedDelegation::adopt, install, refusal_reply, CLOCK_AHEAD); crates/ax/src/enrollment_host.rs (CLOCK_ALLOWANCE 300 s, DELEGATION_LIFETIME); crates/ax/src/enroll/invite.rs (refreshed_delegation, refuse_revoked_runner); broker/mod.rs an_invite_refreshes_a_near_expiry_delegation_end_to_end, an_invite_signs_no_delegation_for_a_revoked_runner, an_invite_asks_no_revoked_or_unreadable_runner_for_a_ticket -->

### Why ax refreshes at invite time

A runner uses its delegation only to sign a new agent's first credential and to
renew that credential, at the agent's request, until the agent is registered. Every new agent starts
with an invite, and only you can create one, on the owner machine where the
root key is. Refreshing then means the root key is read exactly when it is both
present and needed.

Aster also supports a periodic root, such as a CI/CD job, that in each run
synchronizes observations, promotes nodes, publishes revocations and re-issues
delegations close to expiry. Its delegations are sized so that one missed run
does not leave an issuer without a valid delegation. That sizing assumes the
root misses at most a known number of runs. An owner machine can be offline
for longer than any margin you could plan for, so ax does not tie delegation
renewal to a schedule. With refresh at invite time, a runner's delegation can
lapse while you invite nobody, and the next invite refreshes it.

Promotion still follows the periodic model: the broker runs it hourly while it
is running on the owner machine. Only delegation renewal happens at invite
time.

<!-- src: crates/ax/src/enroll.rs (profile root cadence for root-renewed links) -->

### Refusals and uncertain outcomes

Every refusal is final for that command. ax prints the reason and the refusal
code, and states that no ticket was issued. For example, a runner refuses a
delegation whose grant differs from the deployed one with "grant differs from
the installed one; redeploy to change it".

Two refusals leave a delegation behind, and ax says so:

- `still_insufficient`: the runner installed the new delegation, but it still
  does not cover a new invite.
- `delegation_commit_failed`: the new delegation is not active. The runner may
  apply a saved copy of it at its next check.

An outcome is uncertain when the reply is lost, cannot be read, or reports a
storage failure during invite creation. The runner may then hold a ticket that
was never shown, and if a delegation was sent, it may have installed it. ax
prints:

```text
A ticket may exist on the runner that was not shown. The runner may also have installed a new delegation. ax did not retry; run `ax enroll invite` to create a new one.
```

The middle sentence appears only when a delegation was sent. Run
`ax enroll invite` again for a new ticket. A delegation installed by the
uncertain attempt covers the new invite, so it is not signed again.

<!-- src: crates/ax/src/enroll/invite.rs (ambiguous, create); crates/ax/src/enrollment_host/wire.rs (RefusalCode, ticket_possible); crates/ax/src/enrollment_host/service.rs (refusal_reply, invite_failure) -->

## When the owner machine is offline

| What | While the owner machine is offline |
| --- | --- |
| Runners, and the owner machine's access to them | Keep working indefinitely. Their registrations do not expire. |
| Promoted agents | Keep working indefinitely, by their registrations. |
| New invites | Cannot be created, because only the owner machine can request one. A ticket created before the machine went offline can still be redeemed within its 15 minutes. |
| Agents not yet promoted | Keep working as long as they renew, at least once a day, with their runner. No credential outlasts the runner's delegation, which reaches at least 72 hours 15 minutes past the agent's invite. |

Revocations and promotions are root writes, so neither happens while the
owner machine is offline.

In practice, an agent you invited has at least three days for the owner
machine's broker to run a promotion pass, provided it keeps renewing. If the
agent is not registered before the runner's delegation expires, its access ends
when the delegation expires, because its last renewal is cut to that moment. A
later refresh of the same runner's delegation, for another invite, extends
that limit for every agent still waiting. An agent that cannot reach its runner
until after its current credential expires, at most 24 hours, loses access
whatever the delegation. In either case, create a new invite for it.

<!-- src: crates/ax/src/enrollment_host/service.rs (required_until); docs/ssh-deployment.md (registrations have no expiry); library: a leaf is cut to the delegation's expiry (aster core enrollment issuer, design 261201 §3.3) -->
<!-- verify: an agent whose credential lapsed before promotion can redeem a new invite with its existing identity -->

## Automatic promotion

While the ax broker runs on the owner machine, it registers agents that
redeemed an invite. It starts its first promotion pass two minutes after it is
ready and then runs one every hour. Each pass:

1. reads the root key from the profile's keystore, in a short-lived worker
   process, so the long-running broker never holds it;
2. considers only agents whose credentials were signed by a Linux or macOS
   runner deployed from this owner machine, and only runners whose own
   registration is still active;
3. writes a first registration for each such agent that has no registration
   and has never been revoked, with the claims of the agent's credential;
4. delivers the fleet policy to each runner it reaches.

Promotion never re-admits a node you revoked and never changes an existing
registration. Those cases are reported for you to decide. A runner that is
offline does not hold up promotion of agents on the other runners, and a
registration it missed reaches it with a later pass.

Promotion needs a deployed Linux or macOS runner, the fleet secret and an
observations namespace, all of which deployment creates. Without them it is
inactive and starts nothing. While promotion is active, the broker does not
stop when it is idle. The broker starts when an ax command needs it, for
example `ax enroll invite`, and runs only on Linux and macOS.

A pass holds the profile's root publication lock for at most 90 seconds.
`ax deploy` and the `ax enroll` commands that publish as the root wait up to
120 seconds for that lock.

<!-- src: crates/ax/src/root_maintenance.rs (module docs, fleet, FIRST_PASS, PERIOD, WORKER_LIMIT, PASS_BUDGET, promote: issuers from fleet.runners filtered by runner_standing; root_secret); crates/ax/src/broker/mod.rs (idle_shutdown_allowed); crates/ax/src/enrollment_publish.rs (INTERACTIVE_LOCK_WAIT); library L8 promote_first_registrations (revision 1 only, verified claims) -->

### Promotion status

`ax exec daemon status` includes a `root_maintenance` object:

| Field | Meaning |
| --- | --- |
| `state` | `active`, `running` while a pass is in progress, or `inactive` |
| `reason` | Why promotion is inactive |
| `last_pass_at`, `next_pass_at` | When the last pass finished and when the next starts, in Unix seconds |
| `last_outcome` | `completed`, `disabled`, `aborted`, `skipped`, `inactive` or `failed` |
| `last_error` | The error of a failed or aborted pass |
| `promoted`, `deferred` | How many agents the last pass registered, and how many wait for a later pass |
| `needs_owner` | Agents that promotion will not register by itself, each with a code |
| `disabled` | Why the last pass registered nothing |
| `excluded_runners` | Deployed runners not trusted as issuers, each with a code |
| `unsynchronized` | Runners the last pass did not synchronize with |
| `summary` | One line that sums up the above |

A summary line reads, for example, "Last pass 12 min ago: promoted 1, deferred
0, needs owner 0. Next pass in 48 min."

An entry in `needs_owner` carries one of these codes:

- A refusal, such as `tombstone` or `registration_denied` for a node you
  revoked or deleted, `denied_by_policy`, `chain_invalid` or
  `invalid_registration`. Decide with `ax enroll review`. To readmit a revoked
  node, use `ax enroll reauthorize`.
- `observation_content_pending` or `registration_content_pending`: the record
  has been waiting for its content for 24 hours or more. Until then the agent
  is counted in `deferred`. Check that the runner that observed the agent is
  reachable.
- `observer_standing_unresolved`: for 24 hours or more, the owner machine has
  not been able to confirm the registration of the runner that observed the
  agent. The detail names that runner. Until then the agent is counted in
  `deferred`. Check that the runner is reachable and is not listed in
  `unsynchronized`.
- `policy_content_pending`: a fleet policy entry has been waiting for its
  content for 24 hours or more. This entry names the policy record rather than
  an agent.

An entry in `excluded_runners` is `runner_registration_denied` for a runner you
revoked, or `runner_not_registered`. Agents that such a runner signed are not
promoted.

A disabled pass names its reason, for example
`unreconciled: no deployed runner reconciled the fleet document` when no runner
was reachable, or
`no_registered_runner: no deployed runner holds an active registration`.

<!-- src: crates/ax/src/root_maintenance.rs (Status, status, classify, refusal, runner_standing, promote disabled reasons, PENDING_NEEDS_OWNER, Outcome, Unresolved: first sighting kept in promotion.json) -->

## Review and promote manually

Automatic promotion covers agents invited on your runners. To inspect
observations yourself, or to register a node that automatic promotion leaves
to you, use the enrollment commands. The deployment result names the
observations namespace. For the selected owner profile, deployment stores two
secrets in `~/.ax/deploy-bootstrap/<profile>/`:

- `observations.secret`, the observations namespace write secret;
- `policy.secret`, the fleet secret.

Keep both on the owner machine. Do not transfer them to joiners.

To review and register a joiner:

1. Set the variables below to the deployment's namespace IDs, the paths of the
   secret files, the audience and the runner's node ID.
2. Review the runner's observations:

   ```sh
   ax enroll review \
     --observations-namespace "$observations_id" \
     --observations-secret-file "$observations_secret_file" \
     --fleet-namespace "$fleet_id" --fleet-secret-file "$fleet_secret_file" \
     --audience "$audience" --peer "$runner_node_id"
   ```

3. Inspect the accepted subject, observer, issuer and claims. Synchronization on
   its own creates no registration.
4. Set `joiner_node_id` to the subject you reviewed, and promote it. For its
   first registration, use revision 1:

   ```sh
   ax enroll promote --subject "$joiner_node_id" --revision 1 \
     --observations-namespace "$observations_id" \
     --observations-secret-file "$observations_secret_file" \
     --fleet-namespace "$fleet_id" --fleet-secret-file "$fleet_secret_file" \
     --audience "$audience" --peer "$runner_node_id"
   ```

Promotion writes a root-authored registration with no expiry, using the claims
you reviewed. The registration replaces the credential as the evidence for
admission. The owner's Exec grant is a separate decision, also written by the
root.

Redemption needs a client integration that supplies the owner's trust
configuration.

## Redeploying an existing runner

An existing runner keeps its identity, ceiling and owner settings. An old
configuration that has no issuer gains the generated issuer configuration.
Conflicting issuer settings need an explicit migration. Redeployment refuses to
replace observation policy that has been altered, revoked or deleted. The root's
sealed grant is kept locally, so a retry publishes the same record.

Redeployment installs a new issuer delegation and restarts the API when the
delegation changed. Supervised jobs run in separate systemd units. An
installation-only upgrade does not restart the service. A delegation the runner
receives with an invite takes effect without a restart.

<!-- src: crates/ax/src/deploy/provision/linux.rs and user.rs (restart when issuer.chain changed) -->

## Next

For the deploying client's complete setup, see
[SSH deployment](ssh-deployment.md). If `ax enroll invite` fails, see
[Troubleshooting](troubleshooting.md#invites).
