---
yatl_version: 1
title: "Clean-slate design: per-service management, realms as inventory namespaces, and host join"
id: jbxdd8ad
created: 2026-11-22T01:14:39Z
updated: 2026-11-30T03:11:07Z
author: Claude
priority: high
tags:
- design
- architecture
- inventory
- enrollment
- security
---

## Status

Design direction from discussions with the user between 2026-11-22 and
2026-11-30. The user asked to design as if no code existed because the current
design is flawed. This task describes the target only. It does not cover
migration, and nothing here is authorized for implementation.

"Decided" below marks what the user stated or agreed to. The section "What the
CA requires of an inventory" and the subsection "How it meets the CA's
requirements" were reviewed and agreed. The rest is Claude's proposal: the user
has said they like the direction but has not confirmed each part.

## Summary

A deployment has one CA, one directory service, and any number of inventories.
Each inventory reports one namespace of hosts, called its realm, and may be
served by several replicas. Every host has a host id that nobody chooses and
that is unique within its realm. A certificate carries one principal, which is
a hash of the realm, the host id, and the account, so it works on one host for
one account.

The CA holds each inventory's realm in its own configuration and applies it
itself. An inventory therefore cannot produce a principal for a host in another
realm, whatever it answers. Each service has its own management interface.
There is no control server.

What the CA requires of an inventory is kept apart from what the project's
managed inventory provides.

## Decided by the user

1. A deployment has N inventories, for example one for AWS, one for GCP, one
   for owned hardware, and one for an incus cluster. There may be several of
   one kind, such as one AWS inventory per region.
2. Host configuration is coupled to its inventory.
3. A host must not choose its identity, and a principal is never duplicated.
4. There is no single control server and no single endpoint for everything.
   SCIM is addressed to the directory service, managed inventory to the
   inventory service, and so on.
5. The management surface leaves the CA. A client must know which inventory it
   is talking to, and enrollment must know which inventory it enrolls into. A
   Link from the CA is at most a convenience; out-of-band configuration is
   acceptable.
6. Account-name mode is dropped.
7. Management interfaces are resource-oriented, not actions over JSON.
8. With N inventories, the first valid answer wins. A mechanism for guards on
   inventory lookups comes later and is not designed here.
9. Shared realms are dropped. A principal always belongs to exactly one host.
10. A realm is the namespace of hosts reported by one inventory server. An
    inventory server manages one realm, and inventory servers do not share
    realms.
11. The realm is an assigned value. It is not derived from platform
    identifiers such as an AWS account and region.
12. The realm is a value shared by the CA, the inventory server, and the host.
    The inventory server holds it so that the CA can detect a badly configured
    inventory server; see 14.
13. A certificate carries one principal, so one certificate serves one host and
    account. Batching requests for many hosts may be looked at in a future
    iteration and is not part of this design.
14. Every lookup answer includes the realm the inventory server is configured
    with. The CA compares it with its own configured realm for that inventory.
    A mismatched or missing realm makes that answer a failure, and the CA logs
    both values.
15. The certificate's key ID states the user's identity and the realm, host id,
    and account the certificate was issued for, as one printable line of
    versioned `key=value` fields. It is for diagnosis only.
16. The design keeps the behaviour the CA requires of an inventory separate
    from the behaviour the project's managed inventory implementation provides.
    The split is stated in "What the CA requires of an inventory" and "How it
    meets the CA's requirements".
17. The CA's configuration maps each realm to a list of that inventory's
    replica addresses, for example `incus-badb: ["https://a/", "https://b/"]`.
    The CA fails over between replicas, and "not found" from one replica is the
    inventory's answer. Replicas of one inventory share its realm, so "inventory
    server" in decision 10 means an inventory, not one process.
18. The inventory assigns the host id, whether a host or an admin creates the
    record. The host enrollment flow is left to its own design, and a two-step
    flow is acceptable.
19. An enrollment credential carries an expiry and the one inventory it is
    valid at. Name patterns and other limits are left for later.
20. A service advertises its resources: a GET of its base URL lists each
    resource it offers and its URL, so a client needs only the base URL. The
    CA's lookup uses exactly the URL in the CA's configuration.
21. The project's derived inventories offer read-only list and read, shaped
    like the managed inventory's, and no audit resource.
22. The same separation applies to the directory. The CA requires only user
    lookup. The project's directory provides SCIM, creation of SCIM
    credentials, and an audit read for directory admins, and admin reads go
    through SCIM.

## Services

| Service | What it does | Who calls it |
|---|---|---|
| CA | Authenticates users, asks the directory and inventories, applies policy, signs | Users' agents |
| Directory | User and group facts; SCIM | The CA, the identity provider, directory admins |
| Inventory (N) | Host facts for the hosts in its realm; a managed one also takes enrollment and admin edits | The CA, its admins, and for a managed one its enrolling hosts |

Each service has its own endpoint, authenticates its own callers, holds its own
admin grants, and issues its own credentials. Whether a service's public
authentication runs in the same process as its storage is packaging, not
architecture.

The CA does not distinguish kinds of inventory and requires the same of each;
see "What the CA requires of an inventory". Two kinds are described here
because they come by their hosts differently:

- A derived inventory computes host facts from a platform API (AWS, GCP,
  incus). It accepts no writes. It offers lookup and read-only listing.
- A managed inventory stores records that admins and enrolling hosts create
  (owned hardware).

## Threat and rules

A certificate works on one host, for one account. A host that claims another
host's realm and host id locally only makes itself accept that host's
certificates, which harms nobody else. The attack is on the inventory side: an
answer that pairs facts policy treats permissively with another host's
identity. The people who might try are an enrollment-credential holder, root on
an enrolled host, anyone who can provision or label hosts on a platform, and
anyone who controls or compromises a lower-trust inventory.

Two rules close it:

1. Nobody chooses a host id. The platform or the inventory assigns it, and no
   admin can set or change it.
2. The CA applies the realm from its own configuration, never from an
   inventory's answer.

Under these rules, enrollment always yields a new host id, so false labels or
accounts in an enrollment only produce certificates for the enrolling host
itself. Facts always belong to one host, so no host's facts can open another.
An inventory can only produce principals in its own realm.

What remains is name squatting: enrolling a machine under a name that belongs
to another host. Lookups for that name then return the squatter's record, the
certificate is for the squatter's host id, and the real host refuses it. The
real host becomes unreachable, and the squatter gains no access. It can happen
within one inventory, by claiming a name before the real host enrolls, or
across inventories, by claiming a name whose host is in another inventory.

## Realms, host ids, and principals

- A realm is a name the operator assigns to an inventory in the CA's
  configuration. One inventory has one realm. The configuration is keyed by
  realm, so two inventories cannot have the same one.
- A realm needs to be unique only within one CA's configuration. It is not
  secret.
- A realm is durable. Renaming it changes every principal in it. A host that
  moves to a different inventory gets a different realm, so splitting or
  merging inventories changes the principals of the hosts that move.
- A host id is unique within its realm. The CA requires that and otherwise
  treats the host id as opaque.
- How a host id is produced is each inventory's own business. A derived
  inventory uses the platform's full instance identity; for AWS that is the
  partition, account, region, and instance id, so the id stays unique whatever
  the inventory covers. The project's managed inventory generates a random id
  when it creates a record.
- The principal is a hash of the realm, the host id, and the account.

Three parties hold the realm:

| Holder | Where it gets the realm | What it uses it for |
|---|---|---|
| CA | Its own configuration; this copy is authoritative | Computing the principal it signs |
| Inventory server | Its own configuration | Reporting it in every lookup answer for the CA's check; the project's managed inventory also hands it to enrolling hosts |
| Host | Provisioning data or enrollment | Computing the principals it accepts |

The realm check (decision 14): every lookup answer includes the realm the
inventory server is configured with. The CA compares it with the realm in its
own configuration. If they differ, or the answer has no realm, the CA treats
the answer as failed and logs both values. It never adopts the server's value.

The check runs on every answer because that needs no separate call and catches
one misconfigured replica or a wrong server behind a load balancer. It fails
rather than warns because a mismatch means an honest server is answering at an
address the CA believes belongs to a different inventory. The CA would then
pair that server's host ids and facts with the wrong realm. Where host ids are
globally unique, the resulting certificate works nowhere and failing only gives
a clearer error. Where a provider's host ids are unique only within its realm,
the certificate could be accepted by a host in the other realm, granted on the
wrong host's facts. The check does not defend against a malicious server, which
would report the expected realm.

The cost: the realm is required configuration for every inventory server, and a
derived inventory with a mistyped realm fails every lookup until it is fixed,
even though its certificates would have worked.

The host's copy is the one nobody checks. A host with the wrong realm fails
closed, and the only symptom is a refused login. To make that diagnosable
(decision 15), the certificate's key ID states the user's identity as the CA
logs it, and the realm, host id, and account the certificate was issued for.
The key ID is for diagnosis only: a host computes the principals it accepts
from its own values and never from the key ID.

The key ID is one printable line of `key=value` fields in a fixed order, with a
version marker. Values outside a safe character set are percent-encoded. It
carries no request id, because the certificate's serial already ties a host's
log line to the CA's log.

How sshd exposes the key ID, checked on 2026-11-29 against the OpenSSH 10.6p2
manual and upstream `auth2-pubkey.c`:

- sshd logs the key ID when it refuses a certificate (`Refusing certificate ID
  "..." ... Certificate does not contain an authorized principal`), so what the
  certificate was issued for appears in sshd's log with no work on the host.
  This line was checked in upstream master only.
- `AuthorizedPrincipalsCommand` receives the key ID as `%i` and the target
  account as `%u`. The command only prints acceptable principals; sshd does the
  matching and the refusal. The command can compare the key ID with the host's
  own realm and host id and log a mismatch, but sshd discards its stderr, so it
  must write to syslog or a file. sshd runs the command only for accounts that
  exist on the host.
- sshd splits the command line into arguments before it expands `%i`, so a key
  ID that contains spaces arrives as one argument. Checked in upstream master
  only.

The cost: anyone holding the certificate, and any host it is offered to, can
read the realm and host id. The realm is not secret. For AWS the host id
exposes the account and instance id.

A record holds names, attributes, permitted accounts, and the host id. It has
no principal mode and no realm kind. A host that cannot run a principal command
can still be served: its principals are deterministic, so an operator can
generate a static principals file for it.

The cost of this design is one certificate per host and account. Reaching N
hosts takes N requests to the CA, each with its own lookup and policy decision.
The agent reuses a certificate until it expires.

## Joining a host

A host needs three values: the CA public key, its realm, and its host id. How
it gets them is between the host and its inventory. The CA takes no part and
requires none of it.

### Derived inventory

AWS is the worked example. The user asked how much of its configuration such a
host could work out without contacting an inventory server.

- The CA public key and the realm arrive with the image or provisioning data.
  They are the same for every host in the inventory.
- The host reads its host id from platform metadata. The inventory reads the
  same value from the platform API.
- The host reads its host id when it is needed and does not store it. An image
  taken from a configured host would otherwise give every clone the original's
  host id.
- The rule for a provider's host id is fixed by that provider's specification.
  An operator cannot configure it, because the host and the inventory must
  compute the same value independently.
- There is no enrollment, no credential, and no write interface.
- Every name and fact the inventory reports for an instance comes from that
  instance's own platform attributes, which only someone with write access to
  that instance can set. Resolving names through DNS breaks this: whoever
  controls a zone the inventory trusts can point a permissive name at a
  victim's address, and where policy grants access by name they receive a
  certificate for the victim. Names taken from the instance's own attributes
  can only be squatted.
- Lifecycle follows the platform. A launched instance is reachable once the API
  shows it running. Stopping and starting keeps the host id. Termination ends
  lookup with no deprovisioning step. A replacement instance has a new host id.

### Managed inventory

Joining has two parts: creating the host's record, and putting the three values
on the machine. None of the three values is secret.

- A host can do both. It is given its inventory's URL and an enrollment
  credential, which can carry the URL. The inventory verifies the credential,
  creates the record from the host's claims, assigns the host id, and returns
  the CA keys, the realm, and the host id.
- An admin can create the record before the machine exists. The inventory
  assigns the host id and returns it, and the operator puts the three values on
  the machine however they provision it.

Either way the inventory assigns the host id (decision 18). If a host picked
its own host id, the inventory would have to remember every deleted id forever.
A host whose record was deleted but which is still running still accepts its
old principal, and its host id is readable in the key ID of every certificate
issued for it. Anyone with an enrollment credential could then claim that id
again with permissive facts. With assigned ids nothing has to be remembered: a
request repeated after its record is deleted creates a new record with a new
host id, which the still-valid credential permits anyway.

Enrollment must be safe to retry. How it is made so, the shape of the requests,
and whether a host enrolls in one step or two belong to the enrollment-flow
design, which is not done here. One option discussed is that the host generates
a random value and addresses its request to it, so that a repeat returns the
same record.

### Pointers

A managed-inventory host points at its inventory, and the inventory knows its
CA. A derived-inventory host points at nothing; it holds the CA key and the
realm. A pointer from the CA to an inventory is one-to-many, so a CA Link that
lists inventories would only be a convenience for admin tools.

## What the CA requires of an inventory

Decision 16 keeps two things apart. This section is everything the CA requires
of an inventory, whoever built it. What the project's managed inventory does to
meet these requirements, and what it offers besides, is under "The project's
managed inventory" and binds no other implementation.

### What the CA does

The CA's configuration maps each realm to the addresses of the servers that
answer for it (decision 17), for example
`incus-badb: ["https://a/", "https://b/"]`. Each address is the lookup URL
itself. The CA does no discovery (decision 20).

- Because the configuration is keyed by realm, two inventories cannot share
  one.
- The servers listed under one realm are replicas of one inventory. When a
  replica is unreachable or its answer fails, the CA tries another. The
  inventory has failed only when every replica has.
- "Not found" from one replica is the inventory's answer. The CA does not ask
  the other replicas.
- For a requested hostname the CA asks every inventory and uses the first valid
  answer (decision 8). "Not found" from one inventory does not end the lookup,
  and a failed inventory does not block another's answer. If no inventory
  answers and at least one failed, the result is "unavailable", not "not
  found".
- The CA applies the realm from its own configuration to the answer it uses.

Because the CA applies the realm of the inventory that answered, an answer from
the wrong inventory yields a certificate that works on no host in any other
realm. First answer wins is therefore safe for access. Its cost is
availability: an inventory that answers for names it does not own, by fault or
compromise, can deny SSH to those hosts. The user accepted this for now. Guards
on inventory lookups, such as limiting which hostnames an inventory may answer
for, are the deferred remedy and are compatible with first answer wins.

### What the CA checks

The CA checks two things in each answer:

- It is well formed: either "not found", or one host's names, attributes,
  permitted accounts, and host id.
- It carries the realm in the CA's configuration (decision 14). With replicas
  listed, the CA's log names the address that reported a different one.

### What the CA relies on

The CA cannot check the following. An inventory that breaks one of them breaks
the guarantees in "Threat and rules".

- A host id identifies one host within the realm, does not change during that
  host's life, and is never given to another host.
- Neither a host nor an admin can choose a host id.
- The names, attributes, and accounts in an answer belong to the host whose
  host id the answer carries.
- Every server listed under a realm answers for the same hosts with the same
  host ids. Listing servers under one realm is the operator's statement that
  they are one inventory.

Breaking the last requirement normally costs availability. A host is found on
one replica and not on another, or has two host ids and is refused
intermittently. It produces a certificate that works on the wrong host only
when the listed servers cover different hosts and their host ids are unique
only among each server's own hosts, such as instance names in two incus
clusters. An implementation avoids that case by making host ids unique beyond
its own hosts, as the full AWS instance identity is.

### What the CA does not require

The CA requires nothing about how an inventory comes by its hosts, how a host
joins, where records are stored, or how the inventory is administered.
Enrollment, credentials, admin edits, listing, and audit belong to each
implementation.

## The project's managed inventory

Nothing in this section is required by the CA. It describes the managed
inventory this project provides. Another implementation could meet the CA's
requirements in a different way.

### Interface

| Resource | Operations | Caller |
|---|---|---|
| Hosts | list, read, create, replace, delete | this inventory's admins |
| Enrollments | create | holder of an enrollment credential |
| Enrollment credentials | create | this inventory's admins |
| Audit | read | this inventory's admins |

Enrollment is separate from admin create because the authority differs. An
admin authors a record's names, attributes, and accounts. An enrolling host
submits claims (names, attributes, requested accounts) and receives the record
the inventory made from them. Neither authors the host id.

An enrollment credential carries an expiry and the one inventory it is valid at
(decision 19). Name patterns and other limits are left for later. A name
pattern would limit which names a leaked credential can squat. The safety of
host ids does not depend on it.

A GET of the inventory's base URL lists the resources it offers and the URL of
each (decision 20). A client needs the base URL and the resource names, not the
paths. The enrollment resources may change with the enrollment-flow design.

### How it meets the CA's requirements

- Host ids. It generates a random host id when it creates a record. Neither an
  enrolling host nor an admin can supply or change one.
- Facts. A record holds one host's facts beside its host id, so an answer never
  pairs one host's facts with another's id.
- Replicas. All replicas share one store, and record creation is atomic. An
  enrollment retry that reaches another replica then returns the same record
  and host id. A server with its own store is a different inventory and needs
  its own realm.
- Realm. Every server takes its realm from configuration. The first server to
  start records the realm in the store, and a server whose configuration
  disagrees with the store refuses to start. The CA's realm check finds a wrong
  realm only at lookup, after the server may already have handed it to an
  enrolling host.

## The project's derived inventories

Nothing in this section is required by the CA.

A derived inventory offers read-only list and read of the hosts it would answer
for, shaped like the managed inventory's so that one admin tool serves both
(decision 21). Listing exists to answer why a host cannot be reached. There is
no audit resource: a derived inventory takes no writes, and the platform's own
trail records changes to instances.

A derived inventory meets the CA's requirements as follows. Its host id is the
platform's full instance identity, and its facts come from the instance's own
attributes; see "Realms, host ids, and principals" and "Joining a host". Its
replicas read the same platform scope, so they answer alike. Its realm is
per-process configuration, because it has no store.

## The directory

The same separation applies to the directory (decision 22). The CA requires
only user lookup. The project's directory provides SCIM for the identity
provider, and creation of SCIM credentials and an audit read for directory
admins. Admin reads of users and groups go through SCIM. This is the least
developed part of the design, and anything deeper belongs in its own task.

## Admin tools

An admin tool is configured with named service endpoints. Each is a service's
base URL, from which the tool reads the resources that service offers. The
local agent sends the user's identity token only to endpoints in its own
configuration, never to an address supplied by a local caller.

## Open questions

1. The host enrollment flow: how a retry is made safe, the shape of the
   requests, whether a host enrolls in one step or two, and whether a host can
   fetch the values of a record an admin created.
2. Name patterns and other limits on an enrollment credential.
3. The key ID's exact encoding: field names, order, and the safe character set.
4. The resource names a service advertises, and the format of the document at
   its base URL.
5. The directory's interface in detail, in its own task.

## Relation to existing tasks

Bookkeeping only; these are not constraints on the design.

- [dfcm2548](dfcm2548.md): its proposed design assumes a control server and is
  superseded if this design is accepted. The resource-oriented goal carries
  over to each service's own interface.
- [8dinmfpf](8dinmfpf.md): the two host documents exist because control sits in
  front of the provider. With no control server there is one document.
- [mf2js8xw](mf2js8xw.md) and its children: [7oeid3c2](7oeid3c2.md)
  (destination identity is answered by assigned host ids within a realm),
  [ttxxxg3i](ttxxxg3i.md) (host configuration becomes the join flow), and
  [yrwrrbyf](yrwrrbyf.md) (federation becomes the CA with N inventories).
- [ldh8oxeq](ldh8oxeq.md): SCIM credentials would be issued by the directory
  service.

---
# Log: 2026-11-22T01:14:39Z Claude

Recorded the clean-slate design discussed with the user. Proposal only; the
user's stated decisions are listed separately from Claude's proposals. No
implementation changes.
---
# Log: 2026-11-22T01:14:55Z Claude

The user confirmed two points: account-name mode is dropped, and the first
valid inventory answer wins. Recorded the availability cost of the second and
removed the hostname-ownership question.
---
# Log: 2026-11-22T01:16:20Z Claude

The user confirmed first answer wins for now, with a guard mechanism on
inventory lookups deferred.
---
# Log: 2026-11-22T02:31:19Z Claude

The user dropped shared realms: every realm is per-host, and "realm" may
become a namespace for an inventory or disappear. Replaced the realm sections
with a per-host identity proposal qualified by its issuer, and recorded the
analysis of a self-configuring AWS host. The inventory-name-in-hash proposal is
withdrawn and kept only as an alternative. All of this beyond decision 9 is
unconfirmed.
---
# Log: 2026-11-22T02:48:56Z Claude

The user settled the meaning of realm: an assigned namespace for the hosts one
inventory server reports, shared by the CA, the inventory server, and the host,
and never shared between inventory servers. This replaces the issuer-qualified
identity from the previous entry, which is withdrawn. The user also confirmed
one certificate per host and account, with batching left for a later iteration,
and said they like the direction. Rewrote the design to match and added
decisions 10 to 13. The replica analysis, the per-answer realm check, and the
key ID proposal are Claude's and unconfirmed.
---
# Log: 2026-11-30T03:11:07Z Claude

Recorded the outcome of a review with the user of the three unconfirmed
proposals and the open questions. Added decisions 14 to 22, and separated what
the CA requires of an inventory from what the project's managed inventory
provides. The enrollment flow is left to its own design. Decisions 19 and 20
were accepted without comment after Claude listed them as taken to be accepted;
on 20 the user had said they dislike paths a client has to know in advance.
