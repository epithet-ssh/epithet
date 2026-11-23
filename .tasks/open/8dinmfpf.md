---
yatl_version: 1
title: "Decide whether public control and inventory providers share one host document"
id: 8dinmfpf
created: 2026-11-22T00:45:39Z
updated: 2026-11-22T01:14:39Z
author: Claude
priority: medium
tags:
- design
- control
- inventory
- api
---

## Status

Design question, deferred by the user from
[dfcm2548](dfcm2548.md) (resource-oriented control API) to a later change. The
user intends to elaborate before any design is chosen. This task records what
"host vocabulary" meant in that review. Nothing here is decided or authorized
for implementation.

## What "host vocabulary" means

One managed host is written four ways:

| Where | Go type | Host facts | Record metadata |
|---|---|---|---|
| Fact lookup, read by the CA | `Host` in `docs/inventory-api.yaml` | `name`, `attributes`, `accounts`, `principal: {mode, realm}` | optional `id` |
| Provider management | `facts.InventoryRecord`, `facts.InventoryHost` | `name`, `attributes`, `accounts`, `principal: {mode, realm}` | `id`, `status`, `createdAt`, `updatedAt`; version in `ETag` |
| Public control | `facts.HostRecord`, `facts.InventoryInput` | `names`, `labels`, `accounts`, `principal-mode`, `realm` | `id`, `status`, `created-at`, `updated-at`, `version` |
| Operator YAML and domain | `inventory.Host` | `names`, `labels`, `accounts`, `principal-mode`, `realm` | not serialized |

So there are two vocabularies. The fact vocabulary serves lookup and the
provider API. The operator vocabulary serves the editor YAML and public control.
The same host on the two wires:

```json
{"id": "ID", "status": "active",
 "host": {"name": ["web.example"], "attributes": {"env": "prod"},
          "accounts": ["deploy"],
          "principal": {"mode": "epithet-principal-v1", "realm": "prod-web"}},
 "createdAt": "2026-10-14T09:00:00Z", "updatedAt": "2026-10-14T09:00:00Z"}
```

```json
{"id": "ID", "status": "active", "version": "7",
 "host": {"names": ["web.example"], "labels": {"env": "prod"},
          "accounts": ["deploy"],
          "principal-mode": "epithet-principal-v1", "realm": "prod-web"},
 "created-at": "2026-10-14T09:00:00Z", "updated-at": "2026-10-14T09:00:00Z"}
```

The first is the provider document; the second is public control's. They carry
the same information. Three converter pairs move between the spellings:

- `inventoryHost`, `controlInput`, `inventoryRecord`, `controlRecord` in
  `pkg/facts/control/inventory.go` (provider and public control).
- `hostRecord`, `inventoryHost` in `pkg/facts/server/inventory.go` (provider and
  domain).
- `controlHost`, `hostFromControl` in `cmd/epithet/inventory_editor.go` (public
  control and domain).

Two smaller differences ride along. Lookup attributes may be strings or lists
of strings; managed attributes are strings only. The fact side uses camelCase
timestamps; public control uses kebab-case.

## Why it matters once dfcm2548 lands

After that change both hops are resource-oriented. Control's host GET, POST,
PUT, and DELETE are then the provider's operations with different
authentication and renamed fields. The renaming is the only thing that stops
control forwarding inventory the way it already forwards SCIM. Its costs:

- A new host field is added to four types and three converter pairs.
- An edit sends only host facts, so control reads the provider record to
  rebuild the complete document for PUT (`editHost`). That is an extra provider
  request per edit, plus a version comparison in control that repeats the
  provider's `If-Match` check.
- Control must advertise its own relations (`control-hosts`,
  `control-host-audit`) instead of the provider's `inventory-records` and
  `inventory-audit`, because the documents differ.
- Operators edit `labels`; lookup facts expose the same values as `attributes`.

## Options, none chosen

A. Public control adopts the provider document. Control forwards bodies,
   `ETag`, and `If-Match` unchanged. The client PUTs the complete record it
   read, so the read in `editHost` goes away. Control could advertise the
   provider's relation names, giving one client contract for both. The CLI
   converts between YAML and the provider document. This is a wire break for
   `host enroll` and automation clients.

B. Providers adopt the operator vocabulary. This breaks the contract external
   providers implement and separates management from the lookup vocabulary they
   also serve.

C. Keep both and treat public control's document as a deliberate public shape,
   decoupled from providers. The costs above remain.

A separate question is whether the operator YAML should also move to the fact
vocabulary or stay as it is. It can be answered independently of A.

## Related

- [dfcm2548](dfcm2548.md) keeps both vocabularies and only changes transport.
- [n4pge2o8](n4pge2o8.md) splits the provider's handlers; option A would touch
  the same code.
- [yrwrrbyf](yrwrrbyf.md) covers federation and provider-scoped capabilities; a
  pass-through control interacts with how management targets are chosen.

---
# Log: 2026-11-22T00:45:39Z Claude

Filed at the user's request during review of dfcm2548. Explanation only; the
user will elaborate before design. No implementation changes.
---
# Log: 2026-11-22T01:14:39Z Claude

The user has since decided there is no single control server; see
[jbxdd8ad](jbxdd8ad.md). With one service per inventory there is one host
document, which would make this question moot.
