# SAML Configuration Guide

## settings.json field reference

### SP (Service Provider) — your app

| Field | Description |
|---|---|
| `sp.entityId` | Unique ID for your app. Must match exactly what you register with the IdP. |
| `sp.assertionConsumerService.url` | Where the IdP POSTs the SAMLResponse after login. |
| `sp.singleLogoutService.url` | Where the IdP sends logout notifications. |
| `sp.x509cert` | Your app's public certificate. Strip the `-----BEGIN/END CERTIFICATE-----` headers before pasting. |
| `sp.privateKey` | Your app's private key. Used to sign AuthnRequests and decrypt assertions. Strip the `-----BEGIN/END-----` headers. |

Generate a self-signed SP cert/key pair:
```bash
openssl req -x509 -newkey rsa:2048 -keyout sp.key -out sp.crt -days 365 -nodes -subj "/CN=localhost"
```

---

### IdP (Identity Provider) — e.g. mocksaml, Azure AD, Okta

| Field | Where to find it |
|---|---|
| `idp.entityId` | Azure: "Azure AD Identifier" / Okta: "Identity Provider Issuer" |
| `idp.singleSignOnService.url` | Azure: "Login URL" / Okta: "Identity Provider Single Sign-On URL" |
| `idp.singleLogoutService.url` | Azure: "Logout URL" / Okta: "Identity Provider Single Logout URL" |
| `idp.x509cert` | Azure: download Federation Metadata XML, copy the `<X509Certificate>` value. Strip headers. |

---

## Switching IdPs

### mocksaml.com (current — for local dev)
No registration needed. Works out of the box with the cert already in `settings.json`.
Test users available at https://mocksaml.com.

### Azure AD
1. In Azure Portal go to **Enterprise Applications → New Application → Create your own**
2. Set up **SAML-based SSO**
3. Set Entity ID and Reply URL to match your `sp` values above
4. Copy the **Login URL**, **Azure AD Identifier**, and **Certificate (Base64)** into the `idp` block

### Okta
1. Create a new **SAML 2.0 app integration** in the Okta admin console
2. Set the **Single sign-on URL** to your ACS URL and **Audience URI** to your entity ID
3. Copy the **Identity Provider metadata** values into the `idp` block


openssl req -x509 -newkey rsa:2048 -keyout sp_key.key -out sp_cert.crt -days 365 -nodes
```
### Open SSL SP Cert generation
OpenSSL generates **two files simultaneously**:
```
sp_key.key  ← private key  (stays on your server, never shared)
sp_cert.crt ← certificate  (contains your public key, shared with Azure AD)
```

The certificate (`sp_cert.crt`) is essentially just a **wrapper around your public key** with some metadata (expiry date, who it belongs to). It does not contain the private key.

---

## Why They Must Be a Pair

They work on a **lock and key** principle:
```
Private key signs the outgoing SAML request   → "This message came from our app"
          ↓
Azure AD uses the certificate         → "I can verify this signature is genuine"
          ↓
If they don't match                   → Azure rejects the request entirely