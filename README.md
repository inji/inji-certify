[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?branch=develop&project=inji_inji-certify&metric=alert_status)](https://sonarcloud.io/summary/overall?id=inji_inji-certify&branch=develop)

> ❗ **Important\!** Before you proceed, you should be aware of OpenID4VCI & W3C VC. Please read the following standards before proceeding:
>
>   * [OpenID4VCI – OpenID for Verifiable Credential Issuance – 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html)
>   * [W3C VC - Verifiable Credentials Overview](https://www.w3.org/TR/vc-overview/)

-----

### Table of Contents

* [Overview](#overview)
* [Architecture](#architecture)
* [Repository Structure](#repository-structure)
* [Plugin Support](#plugin-support)
* [Local Setup](#local-setup)
* [Deployment](#deployment)
* [Configuration](#configuration)
* [Auth Service Integration](#auth-service-integration)
* [Certify as its own Authorization Server](#certify-as-its-own-authorization-server)
* [DPoP-constrained access tokens (RFC 9449)](#dpop-constrained-access-tokens-rfc-9449)
* [Issuer DID](#issuer-did)
* [Enable VC Issuance with mDoc/mDL format](#enable-vc-issuance-with-mdocmdl-format)
* [Security Considerations](#security-considerations)
* [Databases](#databases)
* [Upgrades](#upgrades)
* [Upcoming Features](#upcoming-features)
* [Documentation](#documentation)
* [Contribution & Community](#contribution--community)
* [License](#license)

-----

## Overview

Inji Certify enables issuers to generate, sign and issue verifiable credentials. It follows the standard of OpenID4VCI
(OpenID for VC Issuance) 1.0. It also issues VCs compliant with W3C Verifiable Credentials (1.1 & 2.0). Issuers can
configure credential schemas for different credential types, generating credentials in different VC formats such as
JSON-LD (`ldp_vc`), SD-JWT (`dc+sd-jwt`) and mDL (`mso_mdoc`).

In particular, Certify focuses on the issuer’s role in OpenID4VCI and provides the following features from OpenID4VCI 1.0:

| Feature                                                                                           | Coverage | Docs                                                                                        |
|:--------------------------------------------------------------------------------------------------|:---------|:--------------------------------------------------------------------------------------------|
| Issuer Metadata                                                                                   | ✅       |                                                                                             |
| Support for access token validation                                                               | ✅       |                                                                                             |
| Credential Issuance                                                                               | ✅       |                                                                                             |
| Support for dedicated nonce endpoint (`POST /nonce`)                                              | ✅       |                                                                                             |
| Credential Binding with did:key / did:jwk (`ldp_vc`), jwk (`dc+sd-jwt`) and cose_key (`mso_mdoc`) | ✅       |                                                                                             |
| Credential Binding with jwt proof                                                                 | ✅       |                                                                                             |
| DPoP-constrained access token support (RFC 9449)                                                  | ✅       | [DPoP Support](./docs/technical_docs/DPoP_Support.md)                                       |
| Support for JSON\_LD VC Format                                                                    | ✅       |                                                                                             |
| Linked Data proofs (Ed25519, ECDSA secp256r1 / secp256k1 / Koblitz and RSA signature suites)      | ✅       | [Credential Issuer Configuration](./docs/technical_docs/Credential_Issuer_Configuration.md) |
| Data Integrity proofs (`ecdsa-rdfc-2019`, `ecdsa-jcs-2019`, `eddsa-rdfc-2022`, `eddsa-jcs-2022`)  | ✅       | [Data Integrity Proof Support](./docs/technical_docs/Data_Integrity_Proof_Support.md)       |
| Support for IETF SD-JWT VC Format with support only for `dc+sd-jwt`                               | ✅       | [SD-JWT Support](./docs/technical_docs/SD_JWT_Support.md)                                   |
| Revocation (BitstringStatusList), `ldp_vc` only                                                   | ✅       | [VC Revocation Support](./docs/technical_docs/VC_Revocation_Support.md)                     |
| Credential Offer with Pre-Authorized Code Flow                                                    | ✅       | [Pre-Authorized Code](./docs/technical_docs/Pre_Authorized_Code.md)                         |
| Presentation during Issuance (Interactive Authorization Request)                                  | ✅       | [Presentation During Issuance](./docs/technical_docs/Presentation_During_Issuance.md)       |
| Support for mDoc/mDL VC Format (DataProvider mode)                                                | ✅       | [Credential Issuer Configuration](./docs/technical_docs/Credential_Issuer_Configuration.md) |
| Credential Offer with Authorization Code Flow (redirect-to-web)                                   | ❌       |                                                                                             |
| Credential Binding with cwt proof                                                                 | ❌       |                                                                                             |
| Batch credential issuance (`batch_credential_issuance`)                                           | ❌       |                                                                                             |
| Deferred credential endpoint                                                                      | ❌       |                                                                                             |
| Notification endpoint                                                                             | ❌       |                                                                                             |
| Credential request and response encryption                                                        | ❌       |                                                                                             |
| Signed issuer metadata                                                                            | ❌       |                                                                                             |
| Key attestation (`key_attestation`)                                                               | ❌       |                                                                                             |

To know more about features available in Certify please refer to [this
documentation](https://docs.inji.io/inji-certify/overview/features).

## Architecture

Certify features a modular architecture that supports both direct issuance and proxying of VCs from external sources. It
interacts with wallets over OpenID4VCI.

For a detailed view of Inji Certify’s architecture and components, check this
[link](https://docs.inji.io/inji-certify/technical-overview/components).

## Repository Structure

| Path | Contents |
|:-----|:---------|
| `certify-service/` | Spring Boot application: controllers, services, credential generators, filters, DB entities |
| `certify-core/` | Shared DTOs, constants, exception types and service interfaces |
| `certify-integration-api/` | Plugin SPIs (`DataProviderPlugin`, `VCIssuancePlugin`, `AuditPlugin`) published to plugin authors |
| `certify-service-with-plugins/` | Docker image that bundles the plugin JARs ([README](./certify-service-with-plugins/README.md)) |
| `db_scripts/` | Database creation scripts ([README](./db_scripts/README.md)) |
| `db_upgrade_script/` | Database upgrade and rollback scripts per release ([README](./db_upgrade_script/README.md)) |
| `docker-compose/` | Local Docker Compose setup ([README](./docker-compose/docker-compose-injistack/README.md)) |
| `helm/` | Helm charts for Kubernetes deployment |
| `deploy/` | Kubernetes install scripts ([README](./deploy/README.md)) |
| `api-test/` | API test automation ([README](./api-test/README.md)) |
| `docs/` | Technical docs and Postman collections ([README](./docs/README.md)) |

## Plugin Support

Inji Certify provides a **plugin-based architecture** that enables modular, extensible, and customizable credential
issuance workflows.

### Types of Plugins

* **VC Issuance Plugins** Handle the retrieval and alignment of Verifiable Credentials (VCs) as per standards, and
  manage the issuance process.
* **Data Provider Plugins** Fetch raw data from various sources, generate the credential, sign it, and issue it.
* Currently supported integrations:
  * Data Provider: PostgreSQL, CSV files, and MOSIP IDA
    ([guide](./docs/technical_docs/How_To_Use_Mosip_IDA_DataProvider_Plugin.md))
  * VC Issuance: Sunbird RC (sample integration in the [Postman collections](./docs/README.md#postman-collections))

### How to Use Plugins

* **[Overview: Choosing the Right Plugin](./docs/technical_docs/VCIssuance_Vs_DataProvider.md)** – Learn the differences between the
  two plugin types and how to decide which suits your issuer requirements.
* **[Postgres Data Provider
  Plugin](https://github.com/inji/digital-credential-plugins/tree/master/postgres-dataprovider-plugin)** – Example
  walkthrough using the **Land Registry use case**. The same steps can be adapted for other use cases.
* **[Mock CSV Data Provider
  Plugin](https://github.com/inji/digital-credential-plugins/tree/master/mock-certify-plugin#mockcsvdataproviderplugin)**
  – Guide for trying out the CSV-based plugin.
* **[VC Issuance
  Plugin](https://github.com/inji/digital-credential-plugins/tree/master/mock-certify-plugin#mockvcissuanceplugin)** -
  Guide for trying VC issuance plugin.

### Advanced: Creating Custom Plugins

For advanced users, you can develop your own plugins by implementing one of the SPIs in `certify-integration-api`
(`io.mosip.certify.api.spi`):

* `DataProviderPlugin` – supplies the holder's data; Certify builds and signs the credential.
* `VCIssuancePlugin` – returns a fully signed credential itself (Certify acts as an OpenID4VCI proxy).
* `AuditPlugin` – receives audit events.

```java
public interface DataProviderPlugin {
    JSONObject fetchData(Map<String, Object> identityDetails) throws DataProviderExchangeException;
}
```

A plugin is wired in through these properties. Each plugin value is the name the plugin is registered under (its
`@ConditionalOnProperty` value), by convention the class's simple name. A wrong value fails silently: no plugin bean is
created.

```properties
# Plugin mode: DataProvider (recommended) or VCIssuance
mosip.certify.plugin-mode=DataProvider
# Both modes: package that Spring scans to find the plugin
mosip.certify.integration.scan-base-package=<your.plugin.base.package>
# DataProvider mode only
mosip.certify.integration.data-provider-plugin=<YourDataProviderPlugin>
# VCIssuance mode only
mosip.certify.integration.vci-plugin=<YourVCIssuancePlugin>
# Both modes: audit plugin, e.g. LoggerAuditService
mosip.certify.integration.audit-plugin=<YourAuditPlugin>
```

* See [VCIssuance vs DataProvider](./docs/technical_docs/VCIssuance_Vs_DataProvider.md) for the differences.
* Once a custom plugin has been developed, mount its JAR into the container's plugin directory, `/home/inji/additional_jars/`
  (the `loader_path_env` set in the [Dockerfile](./certify-service/Dockerfile)), as described in
  [Certify Service with Plugins](./certify-service-with-plugins/README.md). With Docker Compose, place the JAR in the
  host's `loader_path/certify/` directory and mount it at `/home/inji/additional_jars/`; see
  [this guide](./docker-compose/docker-compose-injistack/README.md).

## Local Setup

Local setup is intended for experimentation, debugging and proof-of-concepts (POCs). It is for developers, community
members, and country representatives who want to explore the application or demonstrate its usage to external
stakeholders.

> ⚠️ **The `local` profile disables token validation.** It replaces the access token filter with
> `LocalAccessTokenValidationFilter`, which gives every request the same fixed fake claims (claims sent in a
> `TestBearer <jwt>` token are ignored) and does not check signature, issuer, audience or DPoP. `bootstrap.properties` sets
> `spring.profiles.active=local`, so this is the default when running from source. Never use it outside a developer
> machine. To test token validation and DPoP, use the default profile, as the Docker Compose setup does.

### Prerequisites

* Java 21
* Maven
* PostgreSQL. For a fresh database, run `./deploy.sh deploy.properties` in `db_scripts/inji_certify`. The script drops
  and recreates the configured database and role, so back up existing data first. Before running the script, set
  `DB_SERVERIP` in `deploy.properties` and export `SU_USER_PWD` (password of the
  PostgreSQL admin user `SU_USER`, `postgres` by default) and `DBUSER_PWD` (password for the new `certifyuser` role).
* Set the `POSTGRES_PASSWORD` environment variable to the `postgres` admin password before starting Certify: the
  `local` profile connects as `postgres`.
* An authorization server: eSignet (1.8 or later for DPoP) or Keycloak, with an authenticator plugin matching your
  Certify plugin, or Certify itself for the pre-authorized code and presentation during issuance flows (see
  [Certify as its own Authorization Server](#certify-as-its-own-authorization-server))
* A plugin JAR on the classpath, added as a dependency in `certify-service/pom.xml` (see
  [Local Development](./docs/technical_docs/Local_Development.md))
* Redis (optional; the `local` profile uses an in-memory cache, `spring.cache.type=simple`)

### Build

```sh
mvn clean install -DskipTests -Dgpg.skip=true
```

### Run

Local setup can be carried out in two ways:

* **With Docker Compose**
  * Recommended for users who want to experience the product from a technical/backend perspective.
  * Refer to [this guide](./docker-compose/docker-compose-injistack/README.md).
* **Without Docker Compose**
  * Recommended for developers or community contributors who want to debug or gain a deeper understanding of the
    Inji Certify codebase.
  * Run `CertifyServiceApplication` from your IDE; it starts with the `local` profile and serves
    `http://localhost:8090/v1/certify`.
  * Refer to [Local Development](./docs/technical_docs/Local_Development.md) for the full steps.

## Deployment

Inji Certify supports two deployment modes for different users:

1. **Local setup** – see [Local Setup](#local-setup).
2. **Deployment with Kubernetes cluster**
   * Designed for production environments.
   * Enables issuers to host and utilize the product at scale.
   * Helm charts are in [helm/inji-certify](./helm/inji-certify/) and install scripts in [deploy](./deploy/README.md).
   * Click [here](https://docs.inji.io/readme/setup/deploy#deploying-inji-certify) to learn more about this mode of
     deployment.

Before exposing a deployment, read [Security Considerations](#security-considerations).

If you are creating your own custom plugin, see [Advanced: Creating Custom Plugins](#advanced-creating-custom-plugins)
for how to wire it in and mount its JAR into the container.

## Configuration

This section lists the key configuration needed to enable specific features or run the application.

### Auth Service Integration

For authentication flows with eSignet, Keycloak or other OAuth 2.0-compliant providers, modify the following
configuration. Set the common properties, then only the lines for your provider:

```properties
# All providers: Certify's own URL
mosip.certify.domain.url=https://<your-certify-host>
mosip.certify.identifier=${mosip.certify.domain.url}
# All providers: audiences accepted in the access token; tokens with any other audience are rejected
mosip.certify.authn.allowed-audiences={ '${mosip.certify.domain.url}${server.servlet.path}/issuance/credential', '<audience-in-your-access-token>' }
# All providers: URLs that require an access token
mosip.certify.authn.filter-urls={ '${server.servlet.path}/issuance/credential' }

# Keycloak only
mosip.certify.authorization.url=https://<your-keycloak-host>/auth/realms/<your-realm>
mosip.certify.authn.issuer-uri=${mosip.certify.authorization.url}
mosip.certify.authn.jwk-set-uri=${mosip.certify.authorization.url}/protocol/openid-connect/certs

# eSignet only: issuer-uri must equal the iss of the deployment's tokens (copy it from discovery or a decoded token).
# The default issuer is the host from eSignet 1.8.0, and ${mosip.certify.authorization.url}/v1/esignet before it.
mosip.certify.authorization.url=https://<your-esignet-host>
mosip.certify.authn.issuer-uri=${mosip.certify.authorization.url}
mosip.certify.authn.jwk-set-uri=${mosip.certify.authorization.url}/v1/esignet/oauth/.well-known/jwks.json
```

The audience your authorization server puts in the token (`aud`) must match one of the `allowed-audiences` values.

To know more about this configuration please refer to [this
link](https://docs.inji.io/inji-certify/build-and-deploy/local-setup#configuring-certify-with-keycloak-authorization-server).


### Certify as its own Authorization Server

Certify's OAuth endpoints are always exposed, but tokens are only accepted from the issuer configured in
`mosip.certify.authn.issuer-uri`. For the Pre-Authorized Code and Interactive Authorization (IAR / PDI) flows, Certify
acts as its own authorization server through these endpoints:

* `GET /.well-known/oauth-authorization-server`
* `POST /oauth/token` (`authorization_code` and `urn:ietf:params:oauth:grant-type:pre-authorized_code` grants)
* `POST /oauth/iae` (Interactive Authorization Endpoint)

To use it, point the `mosip.certify.authn.*` properties at Certify itself instead of an external server, and set the
`mosip.certify.oauth.*` metadata properties (see the "OAuth AS Metadata Configuration" block in
[application-local.properties](./certify-service/src/main/resources/application-local.properties)):

```properties
mosip.certify.authorization.url=https://<your-certify-host>
mosip.certify.authn.issuer-uri=${mosip.certify.authorization.url}
mosip.certify.authn.jwk-set-uri=${mosip.certify.authorization.url}${server.servlet.path}/.well-known/jwks.json
mosip.certify.authn.allowed-audiences={ '${mosip.certify.authorization.url}${server.servlet.path}/issuance/credential', '<audience-in-your-access-token>' }
# Pre-Authorized Code flow: issue from the claims cached by /pre-authorized-data
mosip.certify.integration.data-provider-plugin=PreAuthDataProviderPlugin
```

An instance validates tokens from one issuer only (one `issuer-uri` and one `jwk-set-uri`). Pointing `authn.*` at
Certify means tokens from Keycloak or eSignet are rejected on that instance, and the reverse. To serve the external
authorization code flow and the pre-authorized code or IAR flows at the same time, deploy two instances or profiles.

See [Pre-Authorized Code](./docs/technical_docs/Pre_Authorized_Code.md) and
[Presentation During Issuance](./docs/technical_docs/Presentation_During_Issuance.md) for the flows.

### DPoP-constrained access tokens (RFC 9449)

Certify accepts an access token presented either as `Bearer` or as `DPoP`; a DPoP-bound token (`cnf.jkt`) must come with
a proof of possession in the `DPoP` header, and is refused if presented as plain `Bearer`. DPoP is enabled by default
(`mosip.certify.dpop.enabled=true`) and follows whatever the authorization server issued.

**Note**: eSignet issues DPoP-bound tokens only from eSignet **1.8** onward, and only for clients registered with
`dpop_bound_access_tokens: true`.

See [DPoP Support](./docs/technical_docs/DPoP_Support.md) for the full rules and properties.

### Issuer DID

In DataProvider mode, `ldp_vc` credentials are signed under the issuer DID set in
`mosip.certify.data-provider-plugin.did-url` (for example `did:web:<host>:<path>`). Certify generates the DID document
at `/.well-known/did.json`; copy it and host it at the location the DID resolves to, or verifiers can't verify the
credential. See [Local Development](./docs/technical_docs/Local_Development.md) for an example.

### Enable VC Issuance with mDoc/mDL format

Certify issues an ISO/IEC 18013-5 mDL (`mso_mdoc`) in `DataProvider` plugin mode: a data provider plugin supplies the
holder's data, and Certify builds the mDL and signs it with its mDL Document Signer key, `CERTIFY_ISO_MDL` /
`EC_SECP256R1_SIGN`, whose certificate Certify's IACA root issues. Every `mso_mdoc` configuration names that key
(`keyManagerAppId`, `keyManagerRefId`) and `signatureAlgo` `ES256`. No external key onboarding is needed: with
`mosip.certify.mdoc.iaca.enabled=true` Certify generates both keys at startup, and verifiers take the IACA root from
`/.well-known/iaca/certificate` as their trust anchor.

The [docker-compose setup](./docker-compose/docker-compose-injistack/README.md) demonstrates this in DataProvider mode
(`mock-mdl` profile), and [Credential Issuer Configuration](./docs/technical_docs/Credential_Issuer_Configuration.md)
describes the `mso_mdoc` credential configuration.

Certify issues other `mso_mdoc` documents the same way, such as an ISO/IEC TS 23220 Photo ID
(docType `org.iso.23220.photoid.1`), whose portrait, dates and mandatory elements Certify encodes and checks as the
specification requires. [Photo ID Support](./docs/technical_docs/Photo_ID_Support.md) describes how to set it up.

```properties
# Digest algorithm of the MSO value digests: SHA-256, SHA-384 or SHA-512; any other value stops startup
mosip.certify.mdoc.digest-algorithm=SHA-256
# Years from validFrom to validUntil; must be at least 1, or Certify stops at startup
mosip.certify.mdoc.validity-period-years=2
```

Only an EC P-256 holder key is accepted as the device key, sent as a `jwk` or `did:jwk`, and the
configuration's `proofTypesSupported` must list only `ES256`. See
[Releases.md](./docs/technical_docs/Releases.md#mso_mdoc-device-keys-follow-isoiec-18013-5).

## Security Considerations

The shipped configurations ([application-local.properties](./certify-service/src/main/resources/application-local.properties)
and the docker-compose `certify-default.properties`) list the following paths in
`mosip.certify.security.ignore-auth-urls`, so they are reachable **without authentication**:

| Endpoint | What it does |
|:---------|:-------------|
| `POST`/`PUT`/`DELETE /credential-configurations/**` | Create, change or delete credential types |
| `POST /system-info/generate-csr`, `/system-info/uploadCertificate`, `/system-info/upload-ca-certificate` | Replace signing certificates |
| `POST /credentials/status` | Revoke or suspend credentials |
| `POST /ledger-search` | Return data about issued credentials |
| `POST /pre-authorized-data` | Create credential offers with pre-authorized codes |
| `/actuator/**` | Actuator endpoints |

In any deployment reachable from outside, keep these endpoints off the public internet with gateway or ingress rules or
a network policy.

## Databases

Refer to [SQL scripts](./db_scripts/README.md) and go through its README. Upgrade scripts are in
[db_upgrade_script](./db_upgrade_script/README.md).

## Upgrades

Breaking changes for every release are documented in [Releases.md](./docs/technical_docs/Releases.md), which is the
single source for what to change when upgrading. To upgrade across several versions, run the scripts in
[db_upgrade_script](./db_upgrade_script/README.md) in version order (for example `0.12.0_to_0.12.1` through
`0.13.1_to_0.14.0`), and read each release's section in Releases.md.

### Upgrade from 0.14.0 to 1.0.0

* Run the database script `db_upgrade_script/inji_certify/sql/0.14.0_to_1.0.0_upgrade.sql`; see the
  [db_upgrade_script README](./db_upgrade_script/README.md).

Details and required actions for each item are in Releases.md:
[Changes in release 1.0.0-rc.1](./docs/technical_docs/Releases.md#changes-in-release-100-rc1) and
[Changes in release 1.0.0-rc.2](./docs/technical_docs/Releases.md#changes-in-release-100-rc2).

### Upgrade from 0.11.0 to 0.12.0

Please refer to step-by-step [migration guide](./docs/technical_docs/Migration_Guide_0.11.0_To_0.12.0.md) for upgrade from 0.11.0 to
0.12.0.

## Upcoming Features

* Additional formats: Signed JWT
* Credential Revocation APIs & discovery mechanisms (SD-JWT, mDoc/mDL)

## Documentation

* **API Documentation:** API endpoints, base URL (`/v1/certify`; locally `http://localhost:8090/v1/certify`), and mock
  server details are available via Stoplight and Swagger documentation:
  [Inji Certify API Documentation](https://mosip.stoplight.io/docs/inji-certify). The OpenAPI spec is also in the repo:
  [inji-certify-openapi.yaml](./docs/stoplight_docs/inji-certify-openapi.yaml).

* **Product Documentation:**
  * To know more about Inji Certify in the perspective of functional and use cases you can refer to our main document:
    [Overview | Inji](https://docs.inji.io/inji-certify/overview)
  * Inji Certify is part of Inji Stack, to know more about Inji Stack you can refer to our stack document: [Inji |
    Inji](https://docs.inji.io/)

* **Postman Collections:** ready-to-import collections for the authorization code (Bearer and DPoP), mDoc,
  pre-authorized code, presentation during issuance and status list flows. See
  [Postman Collections](./docs/README.md#postman-collections).

* **Further reading:** the full index of technical docs is in [docs/README.md](./docs/README.md), including:
  * [DCQL Support](./docs/technical_docs/DCQL_Support.md)
  * [Claim 169 QR Code Support](./docs/technical_docs/Claim_169_QR_Code_Support.md)
  * [Credential Ledger and Ledger Search](./docs/technical_docs/Ledger_Issuance.md)
  * [Rendering Templates](./docs/technical_docs/Rendering_Template.md)
  * [PKI / X.509 with SD-JWT](./docs/technical_docs/PKI_Support_And_Integration_With_SD_JWT_VC.md)
  * [JSON-LD Context Loader](./docs/technical_docs/JSON_LD_Context_Loader.md)
  * [Inji Verify as a Library](./docs/technical_docs/Inji_Verify_As_A_Library.md)

## Contribution & Community

We welcome contributions from everyone\!

* [Check here](https://docs.inji.io/readme/contribution/code-contribution) to learn how you can contribute code to this
  application.
* If you have any questions or run into issues while trying out the application, feel free to post them in the [MOSIP
  Community](https://community.mosip.io/) — we’ll be happy to help you out.

## License

This project is licensed under the [Apache License 2.0](./LICENSE).
