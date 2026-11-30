> ❗ **Important\!** Before you proceed, you should be aware of OpenID4VC & W3C VC. Please read the following standards before proceeding:
>
>   * [OpenID4VC - OpenID for Verifiable Credential Issuance - draft 13](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-ID1.html)
>   * [W3C VC - Verifiable Credentials Overview](https://www.w3.org/TR/vc-overview/)

-----

### Table of Contents

* [Overview](#overview)
* [Architecture](#architecture)
* [Plugin Support](#plugin-support)
* [Deployment](#deployment)
* [Local Setup](#local-setup)
* [Configuration](#configuration)
* [Databases](#databases)
* [Upgrades](#upgrades)
* [Upcoming Features](#upcoming-features)
* [Documentation](#documentation)
* [Contribution & Community](#contribution--community)

-----

## Overview

Inji Certify enables issuers to generate, sign and issue a verifiable credentials. It follows the standard of OpenID4VCI
(Open ID For VC Issuance) draft 13. It also issues VC complaints with W3C Verifiable Credentials (1.1 & 2.0). Issuers
can configure credential schemas for different certificate types, generating credentials in different VC formats such
JSON-LD, SD-JWT etc.

In particular, certify focuses on the issuer’s role in and provides the following features from OpenID4VC (draft 13):

| Feature                                                             | Coverage |
|:--------------------------------------------------------------------|:---------|
| Issuer Metadata                                                     | ✅        |
| Support for access token validation                                 | ✅        |
| Credential Issuance                                                 | ✅        |
| Credential Binding with did:.. keys                                 | ✅        |
| Credential Binding with jwt proof                                   | ✅        |
| Support for JSON\_LD VC Format                                      | ✅        |
| Support for IETF SD\_JWT VC Format with support only for dc+sd\_jwt | ✅        |
| Revocation support for JSON\_LD                                     | ✅        |
| Credential Offer with Pre Authorization Code Flow                   | ✅        |
| Credential Issuance with Interactive Authorization Request          | ✅        |
| Support for mDoc/mDL VC Format                                      | ❌        |
| Credential Offer with Authorization Code Flow(redirect-to-web)      | ❌        |
| Credential Binding with cwt proof                                   | ❌        |

To know more about features available in certify please refer to [this
documentation](https://docs.inji.io/inji-certify/overview/features).

## Architecture

Certify features a modular architecture that supports both direct issuance and proxying of VCs from external sources. It
interacts with external digital wallets via APIs.

For a detailed view of Inji Certify’s architecture and components, check this
[link](https://docs.inji.io/inji-certify/technical-overview/components).

## Plugin Support

Inji Certify provides a **plugin-based architecture** that enables modular, extensible, and customizable credential
issuance workflows.

### Types of Plugins

* **VC Issuance Plugins** Handle the retrieval and alignment of Verifiable Credentials (VCs) as per standards, and
  manage the issuance process.
* **Data Provider Plugins** Fetch raw data from various sources, generate the credential, sign it, and issue it.
* Currently supported integrations: PostgresSQL and CSV files.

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

For advanced users, you can develop your own plugins by implementing the `DataProviderPlugin` interface:

```java
public interface DataProviderPlugin {
    // Implement your custom logic here
}
```

* **Reference Implementation:** [Postgres Data Provider
  Plugin](https://github.com/inji/digital-credential-plugins/tree/master/postgres-dataprovider-plugin)
* Once a custom plugin has been developed refer to this
  [document](https://github.com/inji/inji-certify/blob/master/docs/Custom-Plugin-K8s.md) to deploy the plugin.

## Deployment

Inji Certify supporting two mode of deployment to cater different users with different purpose:

1.  **Local Development Setup**

* Intended for experimentation and user experience. Local Setup can be carried out in two ways:
* **Local Setup with Docker Compose**
* Recommended for users who want to experience the product from a technical/backend perspective.
* Refer to [this guide](./docker-compose/docker-compose-injistack/README.md) to try this mode of setup.
* **Local Setup without Docker Compose**
* Recommended for developers or community contributors who want to perform debugging or gain a deeper understanding of
  the Inji Certify codebase.
* Refer to [this guide](./docs/technical_docs/Local_Development.md) to try this mode of setup.
* This is for developers, community members, and country representatives to explore the application, demonstrate its
  usage to external stakeholders, or conduct proof-of-concepts (POCs).

2.  **Deployment with Kubernetes cluster**

* Designed for production environments.
* Enables issuers to host and utilize the product at scale.
* Click [here](https://docs.inji.io/readme/setup/deploy#deploying-inji-certify) to learn more about this mode of
  deployment.

If you are creating your own custom plugin, you can refer to [this
link](https://github.com/inji/inji-certify/blob/master/docs/Custom-Plugin-K8s.md) to know steps to deploy custom plugins
using kubernetes.

## Configurations

In this section, you will refer to the key configurations which required to be enabled for specific feature or to run
the whole applications.

### Auth Service Integration (e.g., Keycloak)

For authentication flows (e.g., with eSignet or other OIDC providers who are compliant with oAuth 2.0), below
configuration to be modified as part of integration:

```properties
mosip.certify.authorization.url= https://keycloak-26.collab.mosip.net/auth/realms/inji
mosip.certify.authn.issuer-uri=${mosip.certify.authorization.url} 
mosip.certify.authn.jwk-set-uri=${mosip.certify.authorization.url}/protocol/openid-connect/certs
mosip.certify.identifier=${mosip.certify.domain.url}
mosip.certify.domain.url=https://injicertify-mock.collab.mosip.net
```

**Note** : OIDC scopes relevant to VC issuance.

To know more about this configuration please refer to [this
link](https://docs.inji.io/inji-certify/build-and-deploy/local-setup#configuring-certify-with-keycloak-authorization-server).


### DPoP-constrained access tokens (RFC 9449)

Certify accepts an access token presented either as `Bearer` or as `DPoP`. A DPoP-bound token carries a `cnf.jkt` claim
naming the key it is bound to, and each request must also send a proof of possession in the `DPoP` header, signed by
that key.

A bound token presented as a plain `Bearer` token is **refused**. That is the point of the binding: honouring it would
let a stolen token be replayed, which is what sender constraining exists to prevent.

DPoP is enabled by default, so no configuration is needed to use it — Certify follows whatever the authorization server
issued. A deployment whose authorization server does not issue DPoP-bound tokens can switch the DPoP path off. The
properties are:

```properties
# Whether Certify offers the DPoP authentication path; true when unset. With false, Certify
# is Bearer-only: a DPoP-scheme request gets 401 invalid_token with a Bearer challenge, a
# DPoP-bound token presented as Bearer is still refused, and the properties below are ignored.
# Only true or false is accepted; any other value fails startup.
mosip.certify.dpop.enabled=true
# Signature algorithms accepted on a proof, and advertised in the WWW-Authenticate
# challenge. Asymmetric only; MAC and none are refused whatever is listed here.
mosip.certify.dpop.allowed-algorithms=ES256,ES384,ES512,RS256,PS256,EdDSA
# How old a proof's iat may be, and the tolerance for clock drift on either side
mosip.certify.dpop.proof-max-age=60
mosip.certify.dpop.clock-skew=10
# TTL of the replay cache. MUST be at least proof-max-age + 2 x clock-skew: a proof
# stays acceptable that long, and Certify refuses to start with a shorter dpopJti TTL.
mosip.certify.dpop.jti.cache-expire-seconds=120
```

**Note**: the authorization server issues the binding, not Certify. eSignet does so only for clients registered with
`dpop_bound_access_tokens: true`, and only from eSignet **1.8** onward — against an older build no token carries
`cnf.jkt` and every DPoP request is rejected as unbound.

### Enable VC Issuance with mDoc/mDL format

Certify issues an ISO/IEC 18013-5 mDL (`mso_mdoc`) in `DataProvider` plugin mode: a data provider plugin supplies the
holder's data, and Certify builds the mDL and signs it with its own key, so no issuer key or certificate needs to be
onboarded. The [docker-compose setup](./docker-compose/docker-compose-injistack/README.md) shows this with the CSV plugin
(`mock-mdl` profile), and [Credential Issuer Configuration](./docs/technical_docs/Credential_Issuer_Configuration.md)
describes the `mso_mdoc` credential configuration.

Certify issues other `mso_mdoc` documents the same way, such as an ISO/IEC TS 23220 Photo ID
(docType `org.iso.23220.photoid.1`), whose portrait, dates and mandatory elements Certify encodes and checks as the
specification requires. [Photo ID Support](./docs/technical_docs/Photo_ID_Support.md) describes how to set it up.

## Databases

Refer to [SQL scripts](./db_scripts/README.md) and go through its README.

## Upgrades

### Upgrade from 0.11.0 to 0.12.0

Please refer to step-by-step [migration guide](./docs/technical_docs/Migration_Guide_0.11.0_To_0.12.0.md) for upgrade from 0.11.0 to
0.12.0.

## Upcoming Features

* Additional formats: mDoc/mDL, Signed JWT
* Credential Revocation APIs & discovery mechanisms (SD-JWT, mDoc/mDL)
* Presentation during Issuance
* Pre authorised code & credential offer

**Note** : Currently, mDoc/mDL support is available only in mock mode. A full implementation will be provided in a
future release.

## Documentation

* **API Documentation:** API endpoints, base URL (`/v1/certify`), and mock server details are available via Stoplight
  and Swagger documentation: [Inji Certify API Documentation](https://mosip.stoplight.io/docs/inji-certify).

* **Product Documentation:**

* To know more about Inji Certify in the perspective of functional and use cases you can refer to our main document:
  [Overview | Inji](https://docs.inji.io/inji-certify/overview)
* Inji Certify is part of Inji Stack, to know more about Inji Stack you can refer to our stack document: [Inji |
  Inji](https://docs.inji.io/)

## Contribution & Community

We welcome contributions from everyone\!

* [Check here](https://docs.inji.io/readme/contribution/code-contribution) to learn how you can contribute code to this
  application.
* If you have any questions or run into issues while trying out the application, feel free to post them in the [MOSIP
  Community](https://community.mosip.io/) — we’ll be happy to help you out.
