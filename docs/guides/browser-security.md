# Browser security

Two policy blocks protect the users of a web page: `csrf` refuses requests that another site makes their browser send,
and `securityHeaders` adds the headers with which a browser protects a page.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: web, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: web}
  defaults:
    csrf:
      trustedOrigins: ["https://admin.example.com"]
      exemptPaths: ["/payment/return"]
    securityHeaders:
      strictTransportSecurity: {maxAgeSeconds: 31536000, includeSubDomains: true}
      contentSecurityPolicyReportOnly: "default-src 'self'; frame-ancestors 'none'"
      noSniff: true
      frameOptions: Deny
      referrerPolicy: strict-origin-when-cross-origin
      remove: ["Server", "X-Powered-By"]
```

## CSRF

A browser sends the cookies of a site also when another site starts the request. FastWAF looks at where the browser says
the request comes from: `Sec-Fetch-Site`, or `Origin` in browsers that do not send it. A page cannot change these headers.
The application needs no tokens in its forms.

- Checked are all methods but `GET`, `HEAD` and `OPTIONS`. An application that changes something on a `GET` is not
  protected.
- Allowed are requests from the same origin, from `trustedOrigins`, and those the user started, for example from a
  bookmark. Another subdomain is another origin: list it, or use `https://*.example.com`.
- Requests with neither header do not come from a browser and are not affected, so programs and webhooks keep working.
- `exemptPaths` are for pages that another site posts to on purpose, such as the return address of a payment or a
  single sign-on service. In `overrides`, set `trustedOrigins: []` and `exemptPaths: []` when routes may not add their own.

A refused request has the reason `csrf` and the rule id `csrf.cross-site`. Start with `action: Log` when you do not
know which sites use the application.

Without `Sec-Fetch-Site`, the origin is compared with the `Host` that reaches the gateway. If a proxy in front of it
changes the host, add the public origin to `trustedOrigins`.

## Security headers

| Field | Header |
|---|---|
| `strictTransportSecurity` | `Strict-Transport-Security` |
| `contentSecurityPolicy` | `Content-Security-Policy` |
| `contentSecurityPolicyReportOnly` | `Content-Security-Policy-Report-Only` |
| `noSniff` | `X-Content-Type-Options: nosniff` |
| `frameOptions` | `X-Frame-Options`, `Deny` or `SameOrigin` |
| `referrerPolicy` | `Referrer-Policy` |
| `permissionsPolicy` | `Permissions-Policy` |

A header that the backend sends itself stays, unless `replace: true`. `remove` takes headers of the backend away.

It needs a gateway that passes responses to FastWAF: FastWAF's own gateway, Envoy Gateway, kgateway or Istio. Responses
of FastWAF itself, such as a block page, do not get the headers, and neither does anything while the policy only monitors.

Two of the headers can lock users out, so introduce them in steps:

1. `strictTransportSecurity`: a browser remembers it for `maxAgeSeconds` and then refuses plain HTTP. Start with 300, and
   raise it once every host answers over HTTPS. `includeSubDomains` covers hosts that you may not think of.
2. `contentSecurityPolicy`: begin with `contentSecurityPolicyReportOnly`, look at the messages in the browser's console,
   and move the text over when nothing useful is reported.
