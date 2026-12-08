# Postman collections

Each flow collection issues one sample credential, and its sample configuration and environment are written for one Certify plugin. This page gives the order to run things in and the plugin each flow expects. The collection and request descriptions in Postman have the details.

## Run order

For each flow that issues a credential (the Credential Status And Ledger Search collection needs none of these steps; see its row below):

1. **Add the credential configuration it issues**, from the [Credential Configuration collection](./credential_configuration/inji-certify-credential-configuration.postman_collection.json) with the environment `ENV Credential Configuration`. The table below names it, and so does the flow collection's description. A configuration is stored in Certify's database, so add it once per database.
2. **Register an OIDC client**, only when your eSignet doesn't already have the environment's client: the flow's OIDC Client Mgmt folder. [Registering an OIDC client](#registering-an-oidc-client) gives the variables to set and what to check afterwards.
3. **Create the holder**, only for a new holder: in the mock identity system, with the `Mock-Identity-System` folder of the Bearer collection; in Sunbird RC, with the `Sunbird RC Insurance Registry` folder of the Sunbird collection.
4. **Run the flow**: its issuance folder, top to bottom.

## Flows

| Collection | Environment | Credential to add first (Credential Configuration collection) | Written for | Steps 2 and 3 |
|---|---|---|---|---|
| [Inji Certify With Mock Identity VCI](./authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity-vci.postman_collection.json) | `ENV Mock Identity Bearer` | `MockVerifiableCredential` (`ldp_vc` > Mock Identity), or `MockIdentitySdJwtCredential` (`dc+sd-jwt` > Mock Identity) with `configId` set to it and `scope` to `mock_identity_vc_sdjwt` | DataProvider mode, `MockIdaDataProviderPlugin` | `OIDC Client Mgmt`, `Mock-Identity-System` |
| [Inji Certify With Mock Identity DPoP VCI](./authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity-dpop-vci.postman_collection.json) | `ENV Mock Identity DPoP` | `MockVerifiableCredential` (`ldp_vc` > Mock Identity) | DataProvider mode, `MockIdaDataProviderPlugin` | `OIDC Client Mgmt (DPoP)`; the holder comes from the mock identity system, as for Bearer |
| [Inji Certify With mDoc mDL VCI](./authorization_code_flow/data_provider_plugin/inji-certify-with-mdoc-mdl-vci.postman_collection.json) (the mDL) | `ENV Mock Identity Bearer` | `DrivingLicenseCredential` (`mso_mdoc` > Mobile Driving Licence) | DataProvider mode, `MockCSVDataProviderPlugin` | `2. OIDC Client Mgmt`; the holder is a row of the CSV file |
| [Inji Certify With mDoc Photo ID VCI](./authorization_code_flow/data_provider_plugin/inji-certify-with-mdoc-photoid-vci.postman_collection.json) (the Photo ID) | `ENV Mock Identity Bearer` | `PhotoIDCredential` (`mso_mdoc` > Photo ID) | DataProvider mode, `MockCSVDataProviderPlugin`, with the `mdoc-photoid` profile that [Photo ID Support](../technical_docs/Photo_ID_Support.md) has you create | `2. OIDC Client Mgmt`; the holder is a row of `photo_id_data.csv` |
| [Inji Certify With Sunbird Insurance](./authorization_code_flow/vc_issuance_plugin/inji-certify-with-sunbird-insurance.postman_collection.json) | `ENV Sunbird Insurance` | `InsuranceCredential` (`ldp_vc` > Sunbird Insurance) | VCIssuance mode, `SunbirdRCVCIssuancePlugin` | `OIDC Client Mgmt`, `Sunbird RC Insurance Registry` |
| [Inji Certify Pre Auth Code](./pre_authorization_code_flow/inji-certify-pre-auth-code.postman_collection.json) | `ENV Pre Auth Code` | `FarmerCredential` (`ldp_vc` > Pre-Auth) | DataProvider mode, `PreAuthDataProviderPlugin` | None: there is no OIDC client, and the holder's claims are sent with the pre-authorized code |
| [Inji Certify Presentation During Issuance VCI](./presentation_during_issuance_flow/inji-certify-presentation-during-issuance-vci.postman_collection.json) | `ENV Presentation During Issuance VCI` | `DrivingLicenseCredential` (`mso_mdoc` > Mobile Driving Licence) | DataProvider mode, `MockCSVDataProviderPlugin`; Certify is the authorization server | None: see [Setting up Presentation During Issuance](../technical_docs/Local_Development.md#setting-up-presentation-during-issuance) |
| [Inji Certify Credential Status And Ledger Search](./vc_status_list/inji-certify-credential-status-and-ledger-search.postman_collection.json) | None; set the `certifyurl` collection variable | None: it reads and updates the status of credentials already issued | Any | None |

The plugin is what the sample is written for, not a requirement. A use case can be served by another data provider, such as `MockCSVDataProviderPlugin` or `PostgresDataProviderPlugin`, with a configuration whose template uses the fields that plugin returns. [Local Development](../technical_docs/Local_Development.md) shows how to set each plugin up.

## Registering an OIDC client

The environments ship a client and its key: `wallet-demo` in `ENV Mock Identity Bearer`, `dpop-wallet-demo` in `ENV Mock Identity DPoP`. They work only on the eSignet they were registered on. On any other eSignet, `Get Tokens V2` fails with `invalid_client`, so register your own client there.

A registered client's key can't be changed, and eSignet can't give it back. Keep the private key the registration writes to your environment: if you lose it, you have to register another client ID.

### Mock identity, DPoP, mDL and Photo ID

These collections keep the client the flow uses separate from the one being registered:

| Environment | You set | `3. Create OIDC client` creates, while the registration is pending | The flow uses |
|---|---|---|---|
| `ENV Mock Identity Bearer` (mock identity, mDL, Photo ID) | `newClientId` | `clientId_candidate`, `privateKey_jwk_candidate`, `publicKey_jwk_candidate` | `clientId`, `privateKey_jwk`, `publicKey_jwk` |
| `ENV Mock Identity DPoP` | `newDpopClientId` | `dpopClientId_candidate`, `dpop_privateKey_jwk_candidate`, `dpop_publicKey_jwk_candidate` | `dpopClientId`, `dpop_privateKey_jwk`, `dpop_publicKey_jwk` |

1. Set `newClientId` (`newDpopClientId`) to a client ID that isn't registered yet. On a hosted eSignet, such as collab or released, also set that deployment's `internalUrl` and `partnerSecret`.
2. Send `1. Authenticate (partner)`, `2. Get CSRF token` and `3. Create OIDC client`, in that order. Skip request 1 on a local eSignet container, which doesn't need a partner token. Send the requests one at a time, or turn on **Keep variable values** in the Collection Runner: otherwise the Runner discards the new client ID and key when the run ends, and eSignet keeps a client you no longer have the key for.
3. Check that `clientId` (`dpopClientId`) now holds the new client ID. If it doesn't, request 3's test results and the Postman Console say why. A rejected registration leaves the previous client and key in place.

The `_candidate` variables aren't in the environment before you send request 3. Its pre-request script creates them, with a new key pair, from `newClientId` (`newDpopClientId`), so until then the request body shows `{{clientId_candidate}}` and `{{publicKey_jwk_candidate}}` (or the `dpop` ones) as unresolved. Don't add them yourself. When eSignet confirms the registration, the test script copies them into the variables the flow uses and removes them. [Client registration](./authorization_code_flow/data_provider_plugin/README-mock-identity-dpop.md#client-registration) explains what happens when no response arrives, and how to recover a client.

### Sunbird Insurance

The Sunbird collection registers the client in `clientId` directly. It has no `newClientId` and no candidate variables.

1. Set `clientId` to the client ID to register, and clear `privateKey_jwk` and `publicKey_jwk`. The pre-request script generates a key pair only when one of them is empty. Otherwise it sends the existing public key, and eSignet rejects it with `duplicate_public_key`, because each client needs its own key.
2. Set `internalUrl` and `partnerSecret`, then send `1. Authenticate (partner)`, `2. Get CSRF token` and `3. Create OIDC client`, one at a time or with **Keep variable values** on.
3. Check that the response shows `ACTIVE`. The new client ID and key are written to the environment before eSignet answers, so if the registration fails they don't match a registered client: put the previous `clientId` and key back, or register again under another client ID.

## When a flow fails because Certify runs another plugin

Certify runs one plugin at a time, so a sample written for another one is usually accepted at Add Config, and fails only when the credential is requested. Check:

1. **Which plugin Certify runs**: `mosip.certify.plugin-mode` and `mosip.certify.integration.data-provider-plugin` (DataProvider mode) or `mosip.certify.integration.vci-plugin` (VCIssuance mode), in the active profile. Under docker-compose, the certify service's `active_profile_env` picks the profile: `default,csvdp-farmer` (the default), `default,mock-mdl` and `default,mdoc-photoid` all run `MockCSVDataProviderPlugin`, each with its own CSV file (see [docker-compose-injistack](../../docker-compose/docker-compose-injistack/README.md)). A local run reads `application-local.properties`.
2. **Whether the holder exists where that plugin looks**: in the mock identity system for `MockIdaDataProviderPlugin`; as a row of the file in `mosip.certify.mock.data-provider.csv-registry-uri`, whose `mosip.certify.mock.data-provider.csv.identifier-column` matches the access token's `sub`, for `MockCSVDataProviderPlugin`; in the claims sent to `POST /pre-authorized-data` for `PreAuthDataProviderPlugin`.
3. **Whether the configuration's template uses the fields that plugin returns**: each Add Config request's description lists the placeholders its sample expects.
