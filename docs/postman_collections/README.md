# Postman collections

Each flow collection issues one sample credential, and its sample configuration and environment are written for one Certify plugin. This page gives the order to run things in and the plugin each flow expects. The collection and request descriptions in Postman have the details.

## Run order

For each flow that issues a credential (the Credential Status And Ledger Search collection needs none of these steps; see its row below):

1. **Add the credential configuration it issues**, from the [Credential Configuration collection](./credential_configuration/inji-certify-credential-configuration.postman_collection.json) with the environment `ENV Credential Configuration`. The table below names it, and so does the flow collection's description. A configuration is stored in Certify's database, so add it once per database.
2. **Register an OIDC client**, only for a new client: the flow's OIDC Client Mgmt folder. In the mock identity, DPoP, mDL and Photo ID collections, set the client ID to register in `newClientId` (`newDpopClientId` in the DPoP environment) first; `clientId` (`dpopClientId`) changes to it, with the new key, once eSignet confirms the registration. The environments ship a registered client and its key, so skip this step while that client is registered on your eSignet. If you run the folder in the Collection Runner, turn on **Keep variable values** first, or send the requests one at a time: otherwise the Runner discards the new client ID and key when the run ends, and eSignet keeps a client you no longer have the key for. A client's key can't be changed, so you would have to register another one.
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

## When a flow fails because Certify runs another plugin

Certify runs one plugin at a time, so a sample written for another one is usually accepted at Add Config, and fails only when the credential is requested. Check:

1. **Which plugin Certify runs**: `mosip.certify.plugin-mode` and `mosip.certify.integration.data-provider-plugin` (DataProvider mode) or `mosip.certify.integration.vci-plugin` (VCIssuance mode), in the active profile. Under docker-compose, the certify service's `active_profile_env` picks the profile: `default,csvdp-farmer` (the default), `default,mock-mdl` and `default,mdoc-photoid` all run `MockCSVDataProviderPlugin`, each with its own CSV file (see [docker-compose-injistack](../../docker-compose/docker-compose-injistack/README.md)). A local run reads `application-local.properties`.
2. **Whether the holder exists where that plugin looks**: in the mock identity system for `MockIdaDataProviderPlugin`; as a row of the file in `mosip.certify.mock.data-provider.csv-registry-uri`, whose `mosip.certify.mock.data-provider.csv.identifier-column` matches the access token's `sub`, for `MockCSVDataProviderPlugin`; in the claims sent to `POST /pre-authorized-data` for `PreAuthDataProviderPlugin`.
3. **Whether the configuration's template uses the fields that plugin returns**: each Add Config request's description lists the placeholders its sample expects.
