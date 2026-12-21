# AGENTS.md

This file describes the agent-relevant context for Inji Certify — its architecture, plugin model, key flows, and
conventions that agents need to work effectively in this codebase.

---

## Project Identity

Inji Certify is an **OpenID4VCI 1.0 compliant Verifiable Credential issuance service**. It signs and issues credentials
in W3C JSON-LD (`ldp_vc`), SD-JWT (`dc+sd-jwt`), and `mso_mdoc` (ISO/IEC 18013-5 mDL and ISO/IEC TS 23220 Photo ID, DataProvider mode) formats. It is a Spring Boot 3.2.3 / Java 21
multi-module Maven project licensed under Apache 2.0.

- **GitHub**: https://github.com/inji/inji-certify
- **Docs**: https://docs.inji.io/inji-certify/overview
- **API Docs**: https://mosip.stoplight.io/docs/inji-certify
- **Base URL** (local): `http://localhost:8090/v1/certify`

---

## Maven Modules

| Module | Role |
|---|---|
| `certify-parent` | Root POM; manages dependency versions and build plugins |
| `certify-service` | Spring Boot application — all controllers, services, credential generators, filters, DB entities |
| `certify-core` | Shared DTOs, constants, exception types, and service interfaces (`spi.*`) |
| `certify-integration-api` | Plugin SPI interfaces (`DataProviderPlugin`, `VCIssuancePlugin`, `AuditPlugin`) and DTOs published to plugin authors |

---

## Plugin Architecture (Critical to Understand)

Certify uses a **runtime plugin model**. Two plugin modes exist, set via `mosip.certify.plugin-mode`:

### `DataProvider` mode (recommended default)
- Plugin implements `certify-integration-api/.../spi/DataProviderPlugin`:
  ```java
  JSONObject fetchData(Map<String, Object> identityDetails) throws DataProviderExchangeException;
  ```
- Certify handles: templating (Apache Velocity), credential format construction, proof generation, signing.
- Plugin dependency is added to `certify-service/pom.xml` and loaded via Spring component scan
  (`mosip.certify.integration.scan-base-package`).

### `VCIssuance` mode (proxy/pass-through)
- Plugin implements `certify-integration-api/.../spi/VCIssuancePlugin` — returns a fully signed VC itself.
- Certify acts as an OpenID4VCI proxy. Used when integrating with pre-existing VC stacks (e.g., MOSIP IDA, Sunbird RC).

### Plugin Loading at Runtime (Docker/Helm)
- Plugin JARs can be mounted into the container's `loader_path/certify/` directory — no rebuild needed.
- `certify-service-with-plugins` image pre-bundles mock plugins.

---

## Credential Formats

| Format | Class | Notes |
|---|---|---|
| `ldp_vc` | `W3CJsonLD` | JSON-LD with linked-data proofs, supports revocation |
| `dc+sd-jwt` | `SDJWT` | Selective Disclosure JWT (renamed from `vc+sd-jwt` in OpenID4VCI 1.0) |
| `mso_mdoc` | `MDocCredential` | ISO/IEC 18013-5 mDL (`MdlDataElements`) and ISO/IEC TS 23220 Photo ID (`PhotoIdDataElements`), issued in DataProvider mode; device key must be EC P-256 (`jwk` or `did:jwk`), `proofTypesSupported` only `ES256` |

`CredentialFactory` selects the right class based on `credentialFormat` in the `credential_config`.

---

## Proof Generation

`ProofGeneratorFactory` selects a proof generator from the `signatureCryptoSuite` in `credential_config`. Supported
suites: `Ed25519Signature2018/2020`, `EcdsaSecp256r1Signature2019`, `EcdsaSecp256k1Signature2019`,
`EcdsaKoblitzSignature2016`, `RsaSignature2018`, `ecdsa-rdfc-2019`, `ecdsa-jcs-2019`, `eddsa-rdfc-2022`,
`eddsa-jcs-2022`.

---

## Key Controllers and Endpoints

| Controller | Prefix | Purpose |
|---|---|---|
| `VCIssuanceController` | `/issuance/credential` | Core VC issuance (OpenID4VCI 1.0 — single unified endpoint) |
| `NonceController` | `/nonce` | Dedicated `POST /nonce` endpoint for c_nonce generation (OpenID4VCI 1.0; no longer returned in token response) |
| `WellKnownController` | `/.well-known/` | Issuer metadata, DID document, JWKS |
| `CredentialConfigController` | `/credential-configurations` | CRUD for credential type configs |
| `OAuthController` | `/oauth/` | Token issuance and IAR (Interactive Auth Request) |
| `PreAuthorizedCodeController` | `/credential-offer-data/`, `/pre-authorized-data/` | Pre-auth code flow |
| `CredentialStatusController` | `/credentials/status`, `/credentials/status-list/{id}` | VC revocation/suspension |
| `CredentialLedgerController` | `/ledger-search` | Search issued credentials |
| `RenderingTemplateController` | `/rendering-template` | SVG/HTML templates for credential display |
| `SystemInfoController` | `/system-info/certificate` | Fetch signing certificates (key export) |
| `IacaCrlController` | `/crl/iaca.crl` | Public IACA CRL (DER, `application/pkix-crl`) for the mDL Document Signer certificates |
| `IacaCertificateController` | `/.well-known/iaca/certificate` | Public IACA root certificate, the mDL trust anchor (PEM bundle, `application/x-pem-file`); read-only, never generates a key |
| `IacaKeyController` | `/iaca/revoke-key` | Revoke the IACA root or an mDL Document Signer key; needs a token with the `mosip.certify.mdoc.iaca.revoke-key-scope` scope |

> **Note:** The vd11 and vd12 versioned issuance endpoints (`/issuance/vd11/credential`, `/issuance/vd12/credential`) and `CredentialConfigControllerV2` have been removed as part of the OpenID4VCI 1.0 cleanup.

---

## DPoP (RFC 9449)

Certify accepts an access token under either the `Bearer` or the `DPoP` scheme, on the URLs listed in
`mosip.certify.authn.filter-urls`. `AccessTokenValidationFilter` decodes and validates the token the same way for both,
then applies the scheme rules:

| Token | Scheme | Result |
|---|---|---|
| plain (no `cnf`) | `Bearer` | accepted |
| DPoP-bound (`cnf.jkt`) | `DPoP` + valid proof | accepted |
| DPoP-bound | `Bearer` | refused — downgrade guard (RFC 9449 section 7.1) |
| plain | `DPoP` | refused — nothing to bind the proof to |

The downgrade guard is the point of the feature: accepting a sender-constrained token as a plain Bearer token would
discard exactly the protection the binding provides, so a stolen token would work again.

`DpopProofValidator` decides everything about the proof — structure, signature, `htm`/`htu` request binding, `ath` token
binding, `cnf.jkt` key binding, freshness, and single use. The `jti` replay cache is `dpopJti`; its TTL **must** be at
least `proof-max-age + 2 × clock-skew`, or a proof stays replayable after its jti is evicted, and startup fails below it.
Replay is checked last, so a request rejected for any other reason does not burn a valid jti.

`mosip.certify.dpop.enabled` (default `true`) switches the DPoP path off. Only `true` or `false` (any case) is accepted:
`DpopEnabledPropertyCheck` fails startup on any other value, under every profile, because `DpopProofValidator` is
`@ConditionalOnProperty` on it, a string match that would read `yes`, `1` or a typo as disabled. The filter and
`ExceptionHandlerAdvice` treat the absent bean as disabled. When disabled, a `DPoP`-scheme request is refused at the
start of the filter, before the token is decoded or the request reaches a controller, and answered through
`HandlerExceptionResolver` with `401 invalid_token` and a Bearer challenge with no `algs`. The downgrade guard still
refuses a DPoP-bound token presented as Bearer.

Certify does not issue DPoP-bound tokens — the authorization server does. eSignet stamps `cnf.jkt` only for clients
registered with `additionalConfig.dpop_bound_access_tokens: true`, and that arrived in eSignet **1.8**; against an older
build every DPoP path fails by construction because no token carries the claim.

Apart from the disabled-mode DPoP rejection above, which always challenges with `Bearer`, failures answer `401` with a
`WWW-Authenticate` challenge **in the scheme the caller used**, carrying `error` and `error_description`. The `algs`
list is a DPoP parameter and appears in three cases only: on the DPoP challenge for `invalid_dpop_proof`; on the DPoP
challenge when a valid proof arrives with a token not bound to its key (RFC 9449 section 7.1, Figure 16); and, when a
DPoP-bound token is presented as Bearer, on a separate error-free `DPoP algs="..."` challenge after the Bearer one
(RFC 9449 section 7.2, Figure 18). Every other 401 carries no `algs`, and with DPoP disabled, no challenge contains
`algs`. The description names the failing claim, so a wallet developer is told which check rejected the proof rather
than a bare `invalid_dpop_proof`.

`invalid_dpop_proof` is reserved for a proof that fails the checks of RFC 9449 section 4.3. The downgrade guard answers
`invalid_token`, because no proof took part in that request. So does the binding check under the DPoP scheme (no `cnf`,
no `cnf.jkt`, or a `cnf.jkt` that is not the proof key's thumbprint), because the token is at fault. That check runs only
after every proof check, `jti` presence included, and the `jti` replay check stays last.

See `docs/postman_collections/authorization_code_flow/data_provider_plugin/README-mock-identity-dpop.md` for the 26-scenario conformance suite covering each rule.

---

## Core Service Flow (DataProvider mode)

```
Client → VCIssuanceController → CertifyIssuanceServiceImpl
  → AccessTokenValidationFilter (JWT validation against AuthZ server JWKS)
  → CredentialRequestValidator (format-specific: LdpVc / SdJwt / MsoMdoc)
  → DataProviderPlugin.fetchData()
  → VelocityTemplatingEngine (Velocity template from credential_config)
  → CredentialFactory.createCredential()
  → [Optional] StatusListCredentialService.addCredentialStatus()  ← revocation
  → ProofGeneratorFactory → ProofGenerator.addProof()
  → CredentialLedgerService.save()  ← if ledger enabled
  → return CredentialResponse
```

---

## Database Schema

PostgreSQL (`inji_certify` DB, `certify` schema). Key tables:

| Table | Purpose |
|---|---|
| `credential_config` | Registered credential types and their issuance config |
| `ledger` | Audit log of every issued credential |
| `status_list_credential` | BitstringStatusList VCs for revocation |
| `status_list_available_indices` | Index pool for status list slots |
| `credential_status_transaction` | Per-credential status change events |
| `rendering_template` | SVG/HTML templates referenced by DIDs |
| `key_alias`, `key_store`, `ca_cert_store`, `key_revoc`, `crl_store` | MOSIP key manager tables (`key_revoc` and `crl_store`: revoked IACA root / mDL Document Signer keys and the IACA CRLs) |

A `StatusListUpdateBatchJob` runs every minute to re-sign updated status list credentials.

---

## Configuration Properties (Most Important)

```properties
# Plugin selection
mosip.certify.plugin-mode=DataProvider          # or VCIssuance
mosip.certify.integration.data-provider-plugin=MockCSVDataProviderPlugin
mosip.certify.integration.scan-base-package=io.mosip.certify.mock.integration

# AuthZ server (e.g., eSignet)
mosip.certify.authorization.url=http://localhost:8088
mosip.certify.authn.issuer-uri=...
mosip.certify.authn.jwk-set-uri=...

# DPoP (RFC 9449). enabled defaults to true; false makes Certify Bearer-only and the
# other dpop.* properties are then ignored. Algorithms are enforced on the proof and
# advertised in the WWW-Authenticate challenge; asymmetric only, whatever is listed.
mosip.certify.dpop.enabled=true
mosip.certify.dpop.allowed-algorithms=ES256,ES384,ES512,RS256,PS256,EdDSA
mosip.certify.dpop.proof-max-age=60
mosip.certify.dpop.clock-skew=10
# MUST be at least proof-max-age + 2 x clock-skew, or an evicted jti leaves its proof replayable
mosip.certify.dpop.jti.cache-expire-seconds=120

# Issuer identity
mosip.certify.domain.url=http://localhost:8090
mosip.certify.data-provider-plugin.did-url=did:web:...

# DB
spring.datasource.url=jdbc:postgresql://localhost:5432/inji_certify?currentSchema=certify

# Claim 169 QR signing: only these algorithms are accepted for qrSignatureAlgo
mosip.certify.claim169.qr-signing-algorithms=ES256,EdDSA

# Credential status (revocation)
mosip.certify.data-provider-plugin.credential-status.allowed-status-purposes={'revocation'}
mosip.certify.issuer.ledger-enabled=true
```

---

## Caching

Certify uses Spring Cache with either `simple` (in-memory) or Redis backend. Cache names: `userinfo`, `vcissuance`,
`templatecache`, `certificatedatacache`, `credentialConfig`, `renderTemplate`, `jwks`, `preAuthCodeCache`,
`credentialOfferCache`, `issuerMetadataCache`.

Switch to Redis by setting `spring.cache.type=redis` and configuring `spring.data.redis.*`.

---

## Key Design Conventions

- All property names use the `mosip.certify.*` namespace.
- Credential config validation is done at the API level (`CredentialConfigController`) and enforced again at issuance
  time.
- `didUrl` in `credential_config` can differ from `mosip.certify.data-provider-plugin.did-url` — the former is
  per-credential-type, the latter is the issuer-level DID.
- Velocity templates are stored in DB (`rendering_template` table) and referenced by UUID in `credential_config`.
- The `kid` prefix in SD-JWT (`dc+sd-jwt`) credentials is configurable via
  `mosip.kernel.keymanager.signature.kid.prepend`.
- c_nonce is **no longer returned in the access token response** (OpenID4VCI 1.0); clients must fetch it explicitly via
  `POST /nonce` (`NonceController` / `NonceServiceImpl`).
- DID document is auto-generated at `/.well-known/did.json` — copy and host it externally for VC verification.

---

## External Dependencies

- **eSignet** (or compatible OIDC server): acts as the OAuth 2.0 authorization server.
- **MOSIP Key Manager**: signs VCs via HSM/SoftHSM; key config in `mosip.kernel.keymanager.*`.
- **digital-credential-plugins** repo: provides mock and reference plugin implementations.

---

## References

- [Plugin interfaces](./certify-integration-api/src/main/java/io/mosip/certify/api/spi/)
- [Credential format classes](./certify-service/src/main/java/io/mosip/certify/credential/)
- [Proof generators](./certify-service/src/main/java/io/mosip/certify/proofgenerators/) *(if present)*
- [Sample local config](./certify-service/src/main/resources/application-local.properties)
- [DB scripts](./db_scripts/)
- [Docker Compose quickstart](./docker-compose/docker-compose-injistack/README.md)
- [Local dev guide](./docs/technical_docs/Local_Development.md)
- [Credential config guide](./docs/technical_docs/Credential_Issuer_Configuration.md)
- [VCIssuance vs DataProvider](./docs/technical_docs/VCIssuance_Vs_DataProvider.md)
- [SD-JWT support](./docs/technical_docs/SD_JWT_Support.md)
- [VC Revocation](./docs/technical_docs/VC_Revocation_Support.md)
