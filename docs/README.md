# Developer READMEs

- [Local Development](./technical_docs/Local_Development.md)
- [How to decide b/w VCIssuance & DataProviderPlugin while writing your own](./technical_docs/VCIssuance_Vs_DataProvider.md)
- [Adding credential configuration to Inji Certify](./technical_docs/Credential_Issuer_Configuration.md)
- [SD-JWT VC Support](./technical_docs/SD_JWT_Support.md)
- [Data Integrity Proof Support](./technical_docs/Data_Integrity_Proof_Support.md)
- [VC Revocation Support](./technical_docs/VC_Revocation_Support.md)
- [Presentation During Issuance](./technical_docs/Presentation_During_Issuance.md)
- [DCQL Support](./technical_docs/DCQL_Support.md)
- [Inji Verify as a Library](./technical_docs/Inji_Verify_As_A_Library.md)
- [DPoP Support (RFC 9449)](./technical_docs/DPoP_Support.md)
- [Bearer Credentials](./technical_docs/Bearer_Credentials.md)
- [ISO/IEC TS 23220 Photo ID Support](./technical_docs/Photo_ID_Support.md)

# Integrator READMEs

- [Pre-Authorized Code Flow](./technical_docs/Pre_Authorized_Code.md)
- [Ledger Issuance and Ledger Search](./technical_docs/Ledger_Issuance.md)
- [Claim 169 QR Code Support](./technical_docs/Claim_169_QR_Code_Support.md)
- [Rendering Template](./technical_docs/Rendering_Template.md)
- [PKI Support and Integration with SD-JWT VC](./technical_docs/PKI_Support_And_Integration_With_SD_JWT_VC.md)
- [JSON-LD Context Loader](./technical_docs/JSON_LD_Context_Loader.md)
- [How to use the MOSIP IDA DataProvider Plugin](./technical_docs/How_To_Use_Mosip_IDA_DataProvider_Plugin.md)

# Postman Collections

Ready-to-import collections and environments under [postman_collections/](./postman_collections/), organized into one folder per flow:

## [credential_configuration/](./postman_collections/credential_configuration/)
Adds, gets, updates and deletes the credential configurations that the flow collections below issue, with one folder per format (`ldp_vc`, `dc+sd-jwt`, `mso_mdoc`) and a sample for each data provider plugin. Add the configuration a flow needs before running it; each flow collection's description names it.
- `inji-certify-credential-configuration.postman_collection.json` + `.postman_environment.json` (`ENV Credential Configuration`)

## [authorization_code_flow/](./postman_collections/authorization_code_flow/)
Collections that exercise the OAuth authorization code grant, split by which Certify plugin architecture they demonstrate (see [VCIssuance vs DataProvider](./technical_docs/VCIssuance_Vs_DataProvider.md) for the distinction):

- **[data_provider_plugin/](./postman_collections/authorization_code_flow/data_provider_plugin/)** – exercises the **DataProviderPlugin** architecture.
  - `inji-certify-with-mock-identity.postman_collection.json` + `.postman_environment.json` (`ENV Mock Identity Bearer`) – Bearer credential issuance against the mock identity system (CSV data-provider "farmer" credential).
  - `inji-certify-bearer-credential.postman_collection.json` (uses `ENV Mock Identity Bearer`) – Bearer Credential issuance: the VCI flow for `ldp_vc` and `dc+sd-jwt` without a Nonce request or proofs, plus a **Negative Scenarios** folder of configurations that must be rejected. A Bearer Credential is configured by omitting or emptying both `cryptographicBindingMethodsSupported` and `proofTypesSupported`; add its configurations from the `Bearer-Credential` folders of the [credential configuration collection](./postman_collections/credential_configuration/).
  - `inji-certify-with-mock-identity-dpop.postman_collection.json` + `inji-certify-with-mock-identity-dpop.postman_environment.json` (`ENV Mock Identity DPoP`) – DPoP-constrained credential issuance (RFC 9449). It has its own environment: the two flows write the same variable names, so sharing one lets either run silently clobber the other's client keys and tokens.
  - `inji-certify-with-mock-mdoc-vci.postman_collection.json` – mock mDoc/mDL VCI collection; uses `ENV Mock Identity Bearer`.
  - `inji-certify-with-mdoc-photoid-vci.postman_collection.json` – ISO/IEC TS 23220 Photo ID (`PhotoIDCredential`) VCI collection, for Certify set up as in [Photo ID Support](./technical_docs/Photo_ID_Support.md); uses `ENV Mock Identity Bearer`.
  - [README-mock-identity-dpop.md](./postman_collections/authorization_code_flow/data_provider_plugin/README-mock-identity-dpop.md) – 26-scenario DPoP conformance suite covering the two mock-identity collections above.
- **[vc_issuance_plugin/](./postman_collections/authorization_code_flow/vc_issuance_plugin/)** – exercises the **VCIssuancePlugin** architecture ("Sunbird VCI Plugin Mode"), using Sunbird RC as the sample integration.
  - `inji-certify-with-sunbird-insurance.postman_collection.json` + `.postman_environment.json`

## [pre_authorization_code_flow/](./postman_collections/pre_authorization_code_flow/)
Tests the Credential Offer with Pre-Authorized Code flow.
- `inji-certify-pre-auth-code.postman_collection.json` + `.postman_environment.json`

## [presentation_during_issuance_flow/](./postman_collections/presentation_during_issuance_flow/)
Tests VC issuance gated behind a presentation request (IAR).
- `inji-certify-presentation-during-issuance-vci.postman_collection.json` + `.postman_environment.json`

## [vc_status_list/](./postman_collections/vc_status_list/)
Tests credential status updates and ledger search.
- `inji-certify-credential-status-and-ledger-search.postman_collection.json`

# Changes between release
- [Releases](./technical_docs/Releases.md)