# Login protection

Login protection counts failed logins and acts when there are too many: against guessing one password after another, and
against trying stolen passwords on many accounts.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: accounts, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: accounts}
  defaults:
    loginProtection:
      endpoints:
        - {name: web, path: /api/login, accountField: /username}
      perClient: {failures: 10, period: 10m, action: Block}
      perAccount: {failures: 20, period: 1h, action: Tag, tag: login-suspicious}
      perEndpoint: {failures: 500, period: 10m, action: Tag, tag: login-attack}
```

## Endpoints

| Field | Meaning |
|---|---|
| `path` | the whole path that takes the credentials, after [normalization](../concepts/pipeline.md) and without the query; letter case and a slash at the end make no difference |
| `methods` | default `[POST]` |
| `accountField` | where the body has the account: a JSON pointer such as `/user/email`, or `/` and the name of a form field. It is read from the query and the body, whatever the `Content-Type` says |
| `failureStatuses` | statuses of the backend that say the login failed; default `[401, 403]` |
| `failureLocations` | for an application that answers with a redirect: values of `Location` that say it failed, such as `/login?error*` |

An application that answers a failed login with status 200 and a message in the page cannot be told from a success. Limit
its attempts with [rate limits](rate-limit-identity.md) instead.

## Limits

| Limit | Counts the failures | Finds |
|---|---|---|
| `perClient` | of one client address (IPv6: one /64) | one machine that guesses |
| `perAccount` | for one account, from any address | many machines that guess the password of one account |
| `perEndpoint` | of the endpoint | many machines that try one password on many accounts |

Each limit has `failures`, a `period` (default 10 minutes) over which the count drains evenly, and an `action` for the
attempts over it: `Log`, `Tag`, `Score` or `Block`. `Block` answers 429 with `Retry-After`; successful logins are refused
as well until there is room again.

An attempt counts when it is forwarded and is given back when the login succeeds, so a client cannot send many attempts at
once. An attempt that the backend does not answer stays counted.

**Choosing an action.** Block per client, but leave room for offices and mobile networks where many people share one
address. Prefer `Tag` for `perAccount` and `perEndpoint`: with `Block`, anyone could lock an account or the whole login by
failing on purpose. The backend reads the tag from `X-Fastwaf-Tags` and can ask for a second factor.

## Where it works

The gateway must pass responses to FastWAF: FastWAF's own gateway, Envoy Gateway, kgateway and Istio do. Every pod counts
on its own. The check uses the client address that FastWAF resolved; see [Client IP](../concepts/client-ip.md).

A static `Allow` rule does not switch the limits off. A login that names several accounts counts for each of them, and one
that names more than eight counts as over the limit. Bodies that FastWAF cannot read count per client address.

Account names are trimmed, compared without case and kept only as keyed hashes in memory. The audit log names the limit,
such as `login-protection.web.account`, and never the account.
