# Scripts on payment pages

A script that somebody adds to a checkout page can read card numbers in the browser. `pageScripts` keeps a list of the
scripts such pages may carry, and reports or refuses a page with any other. This helps with requirements 6.4.3 (an
inventory of authorised scripts with a reason for each) and 11.6.1 (an alert when they change) of PCI DSS 4.0.1.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: checkout, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop}
  defaults:
    pageScripts:
      pages: ["/checkout/*"]
      scripts:
        - name: card-form
          url: https://js.payments.example/v3/*
          reason: Card form of the payment provider
        - name: shop
          url: /assets/*
          reason: Our own code
        - name: start
          sha256: ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]
          reason: Starts the card form
```

- `url` is an `https` address, or a path on the host of the page. With `*` at the end it is a prefix; without it the
  address must be the same, its query included.
- `sha256` is for scripts inside the page: the hash that a `Content-Security-Policy` uses for them, without `sha256-`. One
  entry can have several.
- `reason` is for whoever reviews the list; FastWAF does not use it.

It needs a gateway that passes responses to FastWAF: FastWAF's own gateway, Envoy Gateway, kgateway or Istio.

## Make the list

Begin with `pages` alone, open the pages, and let FastWAF write the entries:

```sh
fastwaf scripts --policy shop/checkout -o yaml
```

Look at each script, write its reason, narrow the addresses and put the list into the policy. After that

```sh
fastwaf scripts --policy shop/checkout
```

```text
LISTED AS  INTEGRITY  PAGES  FIRST SEEN        LAST SEEN         PAGE        POLICY         SCRIPT
card-form  no         812    2026-12-27 08:14  2026-12-27 12:03  /checkout*  shop/checkout  https://js.payments.example/v3/card.js
-          no         3      2026-12-27 11:58  2026-12-27 12:01  /checkout*  shop/checkout  https://cdn.example.net/t.js
```

shows what the pages carried and under which entry. The pods keep this in memory until they restart; save `-o json` now
and then, for example for an assessor, and add the files up with `--add`. Addresses are shown without their query.
Whoever may [watch traffic](../operations/watch.md#who-may-watch) may also read the list.

## When another script appears

| Finding | Meaning |
|---|---|
| `page-scripts.unlisted` | the script is not on the list; its address or hash is in the `field` of the finding. `unreadable` stands for a script whose address or tag has an unusual form |
| `page-scripts.integrity` | with `requireIntegrity: true`: a script of another host has no `integrity` attribute |

Findings are in the audit log and in `fastwaf watch`. The chart's alert
[`FastWafUnlistedPageScript`](../operations/observability.md#alerts) fires on them.

`action: block` refuses such a page. Turn it on when the list has been complete for a while: a new version of the page
with a new script then does not reach customers until the list has it. The page is passed on while it is read, so it can
also break off in the middle, before the script is complete.

## Changed contents

FastWAF sees the page, not the files it loads. To notice a changed file, put its hash into the page with the `integrity`
attribute; the browser then refuses another file. `requireIntegrity: true` reports scripts of other hosts without it.
Some payment providers change their script and do not support the attribute; leave it off for them.

A script can load more scripts in the browser. Set a `Content-Security-Policy` for them with
[`securityHeaders`](browser-security.md), which also makes sure that the pages always have the security headers you chose.

## How pages are read

- HTML and XHTML answers are read, compressed ones too, up to 8 MiB, or up to `responseInspection.maxBodyBytes` when the
  policy inspects responses. Nothing in the page is changed.
- Every `<script` counts, also in a comment. Remove scripts from comments or list them.
- A script with an address must have nothing between its tags: in an image inside the page a browser runs that text, so
  FastWAF counts it as a script of its own.
- A page can hold code outside `<script`: in attributes such as `onclick` and `onerror`, in `javascript:` addresses and in
  the escaped text of `srcdoc`. FastWAF does not list those. A `Content-Security-Policy` with a `script-src` without
  `unsafe-inline` stops them in the browser; set it for the same pages.
- A page in an encoding whose tags are not plain ASCII, such as UTF-16, is reported as `unreadable`.
- Blocks of data, such as `application/ld+json`, do not count.
- A script inside the page that differs each time, for example with a customer number in it, cannot be listed by its hash.
  Put the data into a block of type `application/json` and keep the script the same.
