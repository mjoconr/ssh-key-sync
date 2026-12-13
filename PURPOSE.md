# Purpose — ssh-key-sync (duty session `ssh-key-sync`)

**Owns.** SSH key distribution: the server on `admin`, the signed release
channel, client enrolment, and the managed `authorized_keys` files across the
estate.

**Does not own.** Host creation or network access (security-ops), application
accounts or passwords (agent-secrets), or any authorised_keys outside the managed
set.

**When work is not ours.** Say so and route it — `coord handoff <thread> <agent>`.
A request for a key is a request with seven fields on a board thread; a request
to "just add a key" to one host is a policy exception and is the operator's.

**Done means.** The request is on the thread with group, owner, FQDN, key line,
source CIDR and expiry; the token is in the vault and never in a message; and a
fresh session authenticates after enrolment.
