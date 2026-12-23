# Credential Configuration

This guide explains how to manage (add, update, view, and delete) credential configurations in the Inji Certify service. These configurations tell Inji Certify how to issue different types of Verifiable Credentials using various formats and settings.

## What is a Credential Configuration?

A credential configuration defines the rules and details for issuing a specific type of digital credential. For example, it specifies the format, signing method, and any templates or types needed for the credential.

## Why is this important?

Before Inji Certify can issue a new type of credential, you need to define its configuration using the API endpoints described below. Additionally, this configuration will be used in openid-credential-issuer metadata to help clients understand how to interact with the credential issuer. This is crucial for ensuring that the credentials are issued correctly and can be verified by other systems.

---

## Available API Endpoints

You can use these endpoints to manage your credential configurations:

1. **Add a New Configuration**
    - **POST** `/credential-configurations`
    - Use this to create a new credential configuration.
    - You must provide all required details in the request body.

2. **Get a Configuration by ID**
    - **GET** `/credential-configurations/{credentialConfigKeyId}`
    - Use this to view the details of a specific configuration.

3. **Update an Existing Configuration**
    - **PUT** `/credential-configurations/{credentialConfigKeyId}`
    - Use this to change the details of an existing configuration.

4. **Delete a Configuration**
    - **DELETE** `/credential-configurations/{credentialConfigKeyId}`
    - Use this to remove a configuration you no longer need.

---

## What Information Do You Need to Provide?

When adding or updating a configuration, you need to send a JSON object with details related to the credential format you are configuring. The required fields depend on the credential format (e.g., `ldp_vc`, `mso_mdoc`, `dc+sd-jwt`). For more details regarding the API fields and examples, refer to the [Inji Certify API docs](https://mosip.stoplight.io/docs/inji-certify).

---

## Configuration Properties

The Inji Certify uses several configuration properties to control how credential configurations work. These are typically set in your `application.properties` or `application.yml` file.

| Property Name                                                          | Description                                                               | Example Value                                                                                                                                                                                                                                                                                     |
|------------------------------------------------------------------------|---------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `mosip.certify.data-provider-plugin.credential-status.allowed-status-purposes` | List of supported credential status purposes. Default value 'revocation'. | `["suspension", "revocation"]`                                                                                                                                                                                                                                                                    |
| `mosip.certify.credential-config.cryptographic-binding-methods-supported` | Supported cryptographic binding methods per credential format.            | `{ 'ldp_vc': {'did:jwk','did:key'}, 'mso_mdoc': {'cose_key'},'dc+sd-jwt': {'jwk'} }`                                                                                                                                                                                                                         |
| `mosip.certify.credential-config.credential-signing-alg-values-supported` | Supported signing algorithms per crypto suite, used to validate the `signatureAlgo` of an `ldp_vc` configuration. | `{ 'RsaSignature2018': {'RS256'}, 'Ed25519Signature2018': {'EdDSA'}, 'Ed25519Signature2020': {'EdDSA'}, 'EcdsaKoblitzSignature2016': {'ES256K'}, 'EcdsaSecp256k1Signature2019': {'ES256K'}, 'EcdsaSecp256r1Signature2019': {'ES256'}, 'ecdsa-rdfc-2019': {'ES256'}, 'ecdsa-jcs-2019': {'ES256'}}` |
| `mosip.certify.credential-config.proof-types-supported`                | Supported proof types for credentials.                                    | `{'jwt': {'proof_signing_alg_values_supported': {'RS256', 'PS256', 'ES256', 'EdDSA'}}}`                                                                                                                                                                                                           |
| `mosip.certify.signature-algo.key-alias-mapper`                       | Maps signature algorithms to list of key-aliases in key_alias table.      | `{'EdDSA': {{'CERTIFY_VC_SIGN_ED25519', ''}, {'CERTIFY_VC_SIGN_ED25519', 'ED25519_SIGN'}}`                                                                                                                                                                                                        |
| `mosip.certify.claim169.qr-signing-algorithms`                         | Comma-separated algorithms a Claim 169 QR may be signed with. Defaults to `ES256,EdDSA`, the algorithms Inji Verify and the Inji Wallet (vc-verifier) verify a Claim 169 QR with. See [QR signing algorithm](#qr-signing-algorithm). | `ES256,EdDSA`                                                                                                                                                                                                                                                                                     |

## Validations and Rules

**Note** : 
In case of VCIssuance plugin mode, `ldp_vc` and `mso_mdoc` formats are supported by credential-configurations endpoints. 
In case of DataProviderPlugin mode, `ldp_vc`, `mso_mdoc` and `dc+sd-jwt` formats are supported by credential-configurations endpoints.

Inji Certify checks your configuration for required fields and possible duplicates:

- **Required fields** depend on the credential format.
- **No duplicate configurations**: You cannot add two configurations with the same key details. For example, 
  - for `ldp_vc` format, combination of context & type should be unique. 
  - for `mso_mdoc` format, docType value should be unique.
  - for `dc+sd-jwt` format, sdJwtVct value should be unique.
- **`mso_mdoc` templates**: in DataProvider plugin mode, Add and Update check an `mso_mdoc` template, and issuance checks its rendered values before signing. See [`mso_mdoc` templates](#mso_mdoc-templates) for the rules.
- **Validation for `signatureCryptoSuite`, `signatureAlgo`, `keyManagerAppId`, `keyManagerRefId`**.
  - In DataProvider plugin mode, `signatureAlgo` is mandatory for every credential format, on Add and on Update. It is the algorithm the credential is signed with, and nothing is filled in for it from the properties: a request that leaves it out is rejected with the format's mandatory-fields code, `ldp_vc_mandatory_fields_missing`, `mso_mdoc_mandatory_fields_missing` or `dc_sd_jwt_mandatory_fields_missing`.
  - In VCIssuance plugin mode the plugin signs the credential, so `signatureAlgo` is optional. A value that is sent is validated as below, in both modes. An `mso_mdoc` or `dc+sd-jwt` configuration without `signatureAlgo` leaves `credential_signing_alg_values_supported` out of the credential issuer metadata; an `ldp_vc` one still advertises its crypto suite.
  - `ldp_vc`: `signatureCryptoSuite` is mandatory and must be declared in `mosip.certify.credential-config.credential-signing-alg-values-supported` (`unsupported_crypto_suite` otherwise), and `signatureAlgo` must be one of the algorithms declared for that suite (`unsupported_signature_algo` otherwise).
  - `mso_mdoc`: an mdoc's issuerAuth is signed with `signatureAlgo` alone, so `signatureCryptoSuite` is optional. If one is sent, its value is not validated, and it is not stored. The deployment must hold a signing key for `signatureAlgo` in `mosip.certify.signature-algo.key-alias-mapper` (`key_chooser_config_not_found` otherwise), and it must be `ES256`, the only algorithm supported for an mdoc's issuerAuth. `EdDSA`, `RS256` and `ES256K` are rejected with `unsupported_credential_signing_alg`.
  - `dc+sd-jwt`: the deployment must hold a signing key for `signatureAlgo` in `mosip.certify.signature-algo.key-alias-mapper` (`key_chooser_config_not_found` otherwise).
  - `keyManagerAppId` and `keyManagerRefId` must refer to the correct keys defined in `mosip.certify.signature-algo.key-alias-mapper`.
  - `mso_mdoc` in DataProvider plugin mode: Certify signs the MSO with the key `keyManagerAppId` and `keyManagerRefId` name, so they are mandatory and must be one of the pairs the key-alias-mapper gives for `signatureAlgo` (for `ES256`, `CERTIFY_VC_SIGN_EC_R1` / `EC_SECP256R1_SIGN` or `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN` by default). Add and Update reject a configuration without them, or with another pair, with `key_chooser_app_ref_not_found`; there is no default key. A configuration stored without them is rejected on its next Update.
  - `CERTIFY_ISO_MDL` is the Document Signer key. Its certificate is issued for signing mdocs only, so in DataProvider plugin mode Add and Update reject an `ldp_vc` or `dc+sd-jwt` configuration that names it, with `key_not_allowed_for_format`. An `mso_mdoc` configuration that names it with `qrSettings` must set `qrSignatureAlgo`, or it is rejected the same way: without `qrSignatureAlgo` the QR code is signed with the credential's key. The IACA root issues the Document Signer certificate, so an `mso_mdoc` configuration that names `CERTIFY_ISO_MDL` while `mosip.certify.mdoc.iaca.enabled` is false is rejected with `key_not_allowed_for_format` too.
  - An mDL (docType `org.iso.18013.5.1.mDL`) or a Photo ID (docType `org.iso.23220.photoid.1`) in DataProvider plugin mode must be signed with `CERTIFY_ISO_MDL` and needs `mosip.certify.mdoc.iaca.enabled=true`: without the IACA root, it has no certificate chain or CRL that verifiers can trust. Add and Update reject such a configuration with another key, or while the flag is false, with `mdoc_requires_iaca`. While the flag is false, issuance fails with `MDOC_CREATION_FAILED` for an mDL, a Photo ID and any other mdoc signed with `CERTIFY_ISO_MDL`, also when the configuration was stored before these checks (seeded by `certify_init.sql`, or moved by the upgrade script). Other docTypes may use any key-alias-mapper pair.
- **`signatureAlgo` and `signatureCryptoSuite` by format and plugin mode**.

  | Format | Plugin mode | `signatureAlgo` | `signatureCryptoSuite` | `credential_signing_alg_values_supported` |
  |---|---|---|---|---|
  | `ldp_vc` | DataProvider | Required | Required | The suite, e.g. `["Ed25519Signature2020"]` |
  | `ldp_vc` | VCIssuance | Not required, validated if sent | Required | The suite, e.g. `["Ed25519Signature2020"]` |
  | `mso_mdoc` | DataProvider | Required | Not required, ignored and not stored | COSE number of the algorithm, e.g. `[-7]` for `ES256` |
  | `mso_mdoc` | VCIssuance | Not required, validated if sent | Not required, ignored and not stored | COSE number if set, e.g. `[-7]`. Omitted if null. |
  | `dc+sd-jwt` | DataProvider | Required | Must not be sent (the request is rejected) | The algorithm, e.g. `["ES256"]` |
  | `dc+sd-jwt` | VCIssuance | Not required, validated if sent | Must not be sent | The algorithm if set. Omitted if null. |

  The plugin mode comes from `mosip.certify.plugin-mode`, not from the request.

- **What the credential issuer metadata advertises in `credential_signing_alg_values_supported`**.
  - It is derived from the credential configuration; the Add and Update requests no longer take a `credentialSigningAlgValuesSupported` list, and a request that still sends it is rejected with `invalid_request` as an unrecognised field, storing nothing. Each configuration advertises the one value it is signed with, so what is advertised can never differ from how the credential is signed.
  - `ldp_vc` advertises its `signatureCryptoSuite`, for example `Ed25519Signature2020` or `eddsa-rdfc-2022`, as OpenID4VCI 1.0 Appendix A.1.2.2 requires ([#1110](https://github.com/inji/inji-certify/issues/1110)). A JWS algorithm such as `EdDSA` stands for more than one suite, so a wallet could not act on it.
  - `dc+sd-jwt` advertises its `signatureAlgo`, for example `ES256`, and `mso_mdoc` advertises the COSE identifier of its `signatureAlgo`, `-7` for `ES256`.
  - Nothing is resolved from the properties for it, in the issuer metadata or the Get response. Existing configurations advertise their own signing algorithm (or crypto suite for `ldp_vc`) without being re-submitted.
- **Per-configuration selection of `cryptographicBindingMethodsSupported` and `proofTypesSupported`**.
  - The two attributes go together in the Add and Update Credential Configuration requests, and a configuration can never have only one of them:
    - **Both with values**: holder binding is required. The values are checked against the properties and stored as sent.
    - **Both omitted or `null`**: the configuration is a Bearer Credential, and both are stored as NULL.
    - **Both sent empty** (`[]` and `{}`), or one empty and the other omitted or `null`: the same as omitting both, a Bearer Credential.
    - **Only one with values**, and the other omitted, `null` or empty: rejected with `invalid_request`, because the two attributes must be given together.
    - **A value not declared in the properties**: rejected, as before.
  - The Get response returns both, except for a Bearer Credential.
  - The configuration properties above are the allow-list, and only the allow-list. A request can select from or narrow what the deployment declares; it can never exceed it, and nothing is filled in from the properties when a value is missing.
  - `cryptographicBindingMethodsSupported` is validated against the methods declared for the credential format in `mosip.certify.credential-config.cryptographic-binding-methods-supported`.
  - `proofTypesSupported` is validated against `mosip.certify.credential-config.proof-types-supported`. Each proof type must be declared there and must carry a non-empty `proof_signing_alg_values_supported`, which must be a subset of the algorithms declared for that proof type. `proof_signing_alg_values_supported` is the only recognised attribute within a proof type entry. A proof type sent as `null`, without `proof_signing_alg_values_supported`, or with an empty list is rejected with `invalid_request`.
  - For `mso_mdoc`, the proof key becomes the mDL device key, which must be an EC key on P-256, so `proof_signing_alg_values_supported` may only list `ES256` (ISO/IEC 18013-5, 9.1.3.4). Any other algorithm the deployment declares is rejected with `unsupported_proof_signing_alg`.
  - A deployment may declare a proof type with no proof signing algorithms. It still starts and serves requests; only a request naming that proof type is rejected.
  - On Update the same rules apply and what is sent replaces what is stored. Any valid selection may be changed to any other valid selection, including from holder binding required to a Bearer Credential (omit both or send both empty) and back. An Update that sends neither attribute makes the configuration a Bearer Credential.
  - **Warnings**: the Add and Update response flags a Bearer Credential with a `warnings` list of `{ "warningCode", "warningMessage" }`. Add, and an Update of a configuration that was already a Bearer Credential, return `bearer_credential_configured`. An Update that turns a configuration that required holder binding into a Bearer Credential returns `holder_binding_removed` instead, whose message says holder binding was removed. A configuration that requires holder binding gets no warning, and `warnings` is left out of its response. See [Bearer Credentials](./Bearer_Credentials.md#changing-an-existing-configuration).
  - If several values across the attributes and the signing algorithm are invalid, all of them are reported together so the payload can be corrected in a single pass.
  - A value listed more than once, in either attribute or in a proof type's `proof_signing_alg_values_supported`, is stored once, in the order first given. The request is not rejected for it; for example, `["did:jwk", "did:jwk"]` is stored as `["did:jwk"]`.
  - Whatever is stored against a credential configuration is what the Get response returns and the credential issuer metadata advertises for it.
  - **Configurations created before these attributes were stored** need not be re-submitted. Where nothing is stored for the binding methods or proof types, the Get response and the issuer metadata keep resolving them from the properties as before.
  - **Upgrading existing automation:** an Update request must send `signatureAlgo` in DataProvider plugin mode, even one that only changes an unrelated field such as the display name. An Update that sends neither `cryptographicBindingMethodsSupported` nor `proofTypesSupported` makes the configuration a Bearer Credential, so a script that must keep holder binding required has to send both on every Update. `credentialSigningAlgValuesSupported` must be removed from every request body.
  - **Bearer Credential**: omitting `cryptographicBindingMethodsSupported` and `proofTypesSupported`, or sending them as `[]` and `{}`, configures a Bearer Credential: a credential that needs no proof of possession and carries no holder key. Both are stored as NULL, no proof is required at issuance (a proof sent anyway is ignored, so wallets that always send one keep working), and neither the Get response nor the issuer metadata includes them. Sending both with values makes holder binding required again. If every credential configuration in the deployment is a Bearer Credential, set `mosip.certify.allow-c-nonce=false` at deployment so no nonce endpoint is advertised; keep it `true` if any configuration requires holder binding. See [Bearer Credentials](./Bearer_Credentials.md) for how to create one, how it is issued, the nonce setting, and migration.
  - `mso_mdoc` always requires holder binding, as ISO/IEC 18013-5 requires `deviceKeyInfo` in the mobile security object, so it cannot be a Bearer Credential, and the VCIssuance plugin mode does not support Bearer Credentials either.
  - For a Bearer Credential in `ldp_vc`, a `credentialSubject.id` that renders to an unresolved `${_holderId}` or an empty value is removed before signing. Guarding it in the template, for example `#if($_holderId)"id": "${_holderId}",#end`, keeps the intent explicit.
- **Purpose of `didUrl` in `credential_config`**:
  - `didUrl` in `credential_config` can be different from the issuer did url specified by the property `mosip.certify.data-provider-plugin.did-url`.
  - It is used to point to temporary `didUrl` which is specific to a VC type. The did document fetched from the `./well-known/did.json` endpoint can be copied and hosted on the credentialConfig didUrl.
  - **Example**: `mosip.certify.data-provider-plugin.did-url=did:mosip:12345`
  - `credential_config.didUrl=did:mosip:12345:driver_license`
  - In this case, the did document for `did:mosip:12345:driver_license` can be copied from `did:mosip:12345` and hosted on this url.
    
If you miss a required field or try to add a duplicate, Certify will return an error.

## QR signing algorithm

A Claim 169 QR is signed with `qrSignatureAlgo`, or with `signatureAlgo` when `qrSignatureAlgo` is not set. That algorithm must be listed in `mosip.certify.claim169.qr-signing-algorithms`, the algorithms Inji Verify and the Inji Wallet can verify a Claim 169 QR with.

When `qrSettings` is set, Add and Update reject any other algorithm with `invalid_qr_signing_algorithm`. If `signatureAlgo` is not in the list, set `qrSignatureAlgo` to one that is. Issuance checks again, for configurations stored before this rule; see the [upgrade note](./Releases.md#claim-169-qr-codes-are-signed-with-es256-or-eddsa-only).

## `mso_mdoc` templates

In DataProvider plugin mode Certify builds and signs an `mso_mdoc` credential from the configuration's `vcTemplate`, following ISO/IEC 18013-5, and for a Photo ID (`org.iso.23220.photoid.1`) ISO/IEC TS 23220. Add and Update check the template itself; issuance checks the rendered values, before signing. These rules apply in DataProvider plugin mode only; in VCIssuance mode the plugin builds the credential.

### `docType`

Write the template's `docType` as `"${_doctype}"`, which Certify sets to the configuration's `doctype` at issuance, or as that same `doctype`. Add and Update reject a template without a `docType`, which issuance could not sign, and any other written-out `docType`, with `mdoc_template_processing_failed`: the mdoc would be signed with a docType the issuer metadata does not advertise, and the mDL and Photo ID checks, which issuance selects by the template's `docType`, would not apply. A `docType` written as another reference, or in a template that can only be read once Velocity renders it, is not checked at Add and Update. Issuance compares the rendered `docType` with the configuration's `doctype` before signing and fails with the same error when they differ, for example when a reference such as `${docType}` renders another value or the data provider returns its own `_doctype`.

### `validityInfo`

Every `mso_mdoc` template must have `validityInfo` with `signed`, `validFrom` and `validUntil` set to the strings `"${_signed}"`, `"${_validFrom}"` and `"${_validUntil}"`; Certify sets these dates at issuance (ISO/IEC 18013-5, 9.1.2.4). Add and Update reject a template that leaves out `validityInfo` or one of these fields, or writes anything else in it (a date, or an unquoted `${_signed}`), with `mdoc_template_processing_failed`, naming the field.
- A template that can only be read once Velocity renders it (a directive such as `#if`) is not checked at Add and Update; it fails issuance with the same error instead. A configuration stored before this check is checked on its next Update.
- Certify sets the three dates at issuance, as tdates in UTC without fractions of seconds (ISO/IEC 18013-5, 7.2.1 and 9.1.2.4):
  - `signed` is the start (00:00:00Z) of the UTC day of issuance, or the signing certificate's `notBefore` if that is later (on the day a signing key is generated or rotated). This reduces timestamp precision but does not guarantee unlinkability.
  - `validFrom` is the same time, or the start of the document's `issue_date` if that is later, so that it is not valid before it was issued: the mDL `issue_date`, or for a Photo ID (docType `org.iso.23220.photoid.1`) its `org.iso.23220.1` `issue_date`. For an mDL `issue_date` that is a date-time, it is the next 00:00:00Z at or after it.
  - `validUntil` is `mosip.certify.mdoc.validity-period-years` (at least 1) after `validFrom`.
- An mdoc (an mDL or a Photo ID) whose `signed` is outside the validity of the certificate in the MSO header after signing (the key was rotated in between) fails issuance with `MDOC_PROOF_FAILED`.

### `digestID`

`digestID` is optional and ignored: each issued mdoc gets random digest IDs, unique within each namespace (ISO/IEC 18013-5, 9.1.2.4).

### Elements

`nameSpaces` maps each namespace to an array of elements, each an object with a text `elementIdentifier` and an `elementValue` (which may be `null`, see [Null values and numbers](#null-values-and-numbers)). Add and Update reject a template that breaks this with `mdoc_template_processing_failed`, naming the element by its namespace and position, for example `nameSpaces.org.iso.23220.1[3] (nationality): elementValue is missing.`
- A part written as a Velocity reference (such as `"elementValue": ${drivingPrivileges}` or `"nameSpaces": ${nameSpaces}`), or a template that can only be read once Velocity renders it, is not checked at Add and Update; issuance checks it, before signing, with the same error. A configuration stored before this check is checked on its next Update.
- An `elementIdentifier` that appears more than once in a namespace, counting elements whose value is `null`, is rejected with `mdoc_template_processing_failed` on Add and Update and at issuance, which runs the same check and also catches duplicates in elements rendered from a reference. The same identifier may appear once in each namespace.

### Mandatory mDL elements

An `mso_mdoc` configuration with docType `org.iso.18013.5.1.mDL` must declare every ISO/IEC 18013-5 (Table 5) mandatory data element in the `org.iso.18013.5.1` namespace of its template: `family_name`, `given_name`, `birth_date`, `issue_date`, `expiry_date`, `issuing_country`, `issuing_authority`, `document_number`, `portrait`, `driving_privileges` and `un_distinguishing_sign`. Otherwise Add and Update are rejected with `mdl_mandatory_fields_missing`, naming the missing elements. A configuration stored before this check is checked on its next Update.
- Only the element identifiers are checked, not their values, so a value may be an unquoted reference such as `"elementValue": ${drivingPrivileges}`. The exception is an element whose `elementValue` is the literal `null`, which counts as missing. A reference that only renders as `null` can't be seen before issuance; it fails issuance with `mdoc_template_processing_failed` before signing. A template that can only be read once Velocity renders it is not checked: one with a directive such as `#if` or `#foreach`, or one where `nameSpaces`, the mDL namespace, its element list, an element or an element identifier is a reference such as `${nameSpaces}`, `${elements}` or `${element.id}`.
- An element identifier declared twice in the `org.iso.18013.5.1` namespace is rejected with `mdoc_template_processing_failed`.
- At issuance, the rendered mDL must still hold every mandatory element in the `org.iso.18013.5.1` namespace, none of them `null`, so a template Add and Update could not read, or one whose directive leaves an element out, is caught there. Issuance otherwise fails with `mdoc_template_processing_failed` before signing, naming the missing elements. This applies to every configuration, including one stored before these checks.

### Mandatory Photo ID elements

An `mso_mdoc` configuration with docType `org.iso.23220.photoid.1` must declare every ISO/IEC TS 23220-4 (Annex C, Table C.1) mandatory data element in the `org.iso.23220.1` namespace of its template: `family_name`, `given_name`, `birth_date`, `portrait`, `issue_date`, `expiry_date`, `issuing_authority`, `issuing_country` and `age_over_18`. Otherwise Add and Update are rejected with `photo_id_mandatory_fields_missing`, naming the missing elements. The rules of the mDL check above apply too: only the identifiers are checked, a literal `null` value counts as missing, a template only known once rendered is not checked, an identifier declared twice in the `org.iso.23220.1` namespace is rejected with `mdoc_template_processing_failed`, and at issuance a mandatory element that is missing from the rendered template, or `null`, fails with `mdoc_template_processing_failed`.

### Dates in the mDL namespace

In the `org.iso.18013.5.1` namespace, `birth_date`, `issue_date`, `expiry_date` and the `issue_date` and `expiry_date` inside each `driving_privileges` entry are encoded as full-dates (CBOR tag 1004) when their value is a date (YYYY-MM-DD) (ISO/IEC 18013-5, 7.2.1 and 7.2.4). No other element of this namespace is automatically tagged as a date, whatever its value looks like; an explicit `__cbor_tag` can still tag one (see [Explicit CBOR tags](#explicit-cbor-tags)).
- The top-level `issue_date` and `expiry_date` may instead be a date-time, encoded as a tdate (CBOR tag 0) in UTC without fractions of seconds.
- `driving_privileges` must be an array of DrivingPrivilege entries (7.2.4): each a map with a text `vehicle_category_code`, an optional `issue_date` and `expiry_date`, and optional `codes`, a non-empty array of maps with a text `code` and an optional text `sign` and `value`. No other keys are allowed.
- A value of one of these elements that is not a date (or, for the top-level `issue_date` and `expiry_date`, a date-time), whether as text, another type or a different tag, fails issuance with `mdoc_template_processing_failed` before signing, and so does a `driving_privileges` value that breaks the structure above.

### Photo ID elements

In the `org.iso.23220.1` namespace, the ISO/IEC TS 23220-2 data elements a Photo ID (`org.iso.23220.photoid.1`) carries, `birth_date` (see below), `issue_date` and `expiry_date` are encoded as full-dates (CBOR tag 1004) and `portrait_capture_date` as a tdate (CBOR tag 0) in UTC without fractions of seconds (ISO/IEC TS 23220-4, Annex C). No other element of this namespace is automatically tagged as a date, whatever its value looks like; an explicit `__cbor_tag` can still tag one (see [Explicit CBOR tags](#explicit-cbor-tags)). The rules in this section apply only when the docType is `org.iso.23220.photoid.1`: another document that uses the `org.iso.23220.1` namespace is neither checked nor encoded by them.
- `birth_date` is either a date, encoded as a full-date, or a map such as `{"birth_date": "1985-04-29", "approximate_mask": "00001111"}`, whose `birth_date` is encoded as a full-date (ISO/IEC TS 23220-2, 6.3.1.1.3). `approximate_mask` is optional: eight digits, each `0` or `1`, marking which of the YYYYMMDD digits are unknown. The map may have no other keys.
- Unlike the mDL, `issue_date` and `expiry_date` must be a date (YYYY-MM-DD); a date-time is rejected.
- `portrait_capture_date` must be an RFC 3339 date-time, for example `2026-01-10T09:30:00Z`.
- Each of these dates may also be given already tagged (`1004` for a date, `0` for a date-time). Any other value, type or tag fails issuance with `mdoc_template_processing_failed` before signing.
- `age_in_years` and `age_birth_year` must be unsigned (non-negative) integers, written unquoted (`"elementValue": ${ageInYears}`); text such as `"41"` or a negative number fails issuance with `mdoc_template_processing_failed` before signing.
- `sex` must be an ISO/IEC 5218 code, `0` (not known), `1` (male), `2` (female) or `9` (not applicable), written unquoted (`"elementValue": ${sex}`); any other number, or text such as `"1"`, fails issuance with `mdoc_template_processing_failed` before signing.
- `family_name`, `given_name`, `issuing_authority` and `issuing_country` must be text (tstr, ISO/IEC TS 23220-2, Table 2). A number or any other non-text value, for example from an unquoted reference, is not converted: it fails issuance with `mdoc_template_processing_failed` before signing.
- Every age attestation, `age_over_NN` such as `age_over_18`, must be a JSON boolean (ISO/IEC TS 23220-2, 6.3.2.2). Write the reference unquoted, `"elementValue": ${ageOver18}`: a quoted `"${ageOver18}"` renders as the text `"true"`, which fails issuance with `mdoc_template_processing_failed` before signing.

### Byte strings

`portrait`, `signature_usual_mark` and every `biometric_template_xx` (for example `biometric_template_face`) in the `org.iso.18013.5.1` namespace carry base64 or base64url text (a data URI such as `data:image/jpeg;base64,...` is accepted too), which Certify encodes as a byte string (ISO/IEC 18013-5, 7.2.2 and 7.2.7). So is `portrait` in the `org.iso.23220.1` namespace of a Photo ID (docType `org.iso.23220.photoid.1` only; ISO/IEC TS 23220-4, Annex C). `portrait` must be a JPEG or JPEG2000 image. A value that is not base64 text, or a `portrait` that is not a JPEG or JPEG2000 image (for example a PNG or an empty value), fails issuance with `mdoc_template_processing_failed` before signing.
- Byte strings are produced only in the `org.iso.18013.5.1` namespace and in the `org.iso.23220.1` namespace of a Photo ID. `__cbor_tag` can tag a date but cannot produce a byte string, so in any other namespace an image or other binary value is always encoded as text.

### Null values and numbers

- An optional element whose `elementValue` is `null` is unset: it is left out of the issued mdoc, with no digest in the MSO, rather than written as a CBOR null. A namespace left without any element is left out too. A mandatory mDL or Photo ID element whose `elementValue` is the literal `null` is rejected on Add and Update as missing; one that only renders as `null` (an unquoted reference) fails issuance with `mdoc_template_processing_failed` before signing.
- A JSON integer is encoded as a CBOR integer, which holds -2^64 to 2^64 - 1; a larger one, at any depth, fails issuance with `mdoc_template_processing_failed` before signing. A number with a fraction is encoded as a floating-point number.

### Explicit CBOR tags

An `mso_mdoc` template may tag a value itself, for example `{"__cbor_tag": 1004, "__cbor_value": "2024-06-15"}`, which is how a full-date or tdate is written for an element Certify does not tag itself (see [Dates in the mDL namespace](#dates-in-the-mdl-namespace) and [Photo ID elements](#photo-id-elements)). Add and Update reject a `__cbor_tag` that is not the integer `1004` (full-date) or `0` (tdate), with `mdoc_template_processing_failed`, naming where it is. At issuance, in an element's value, any other tag is rejected, a value tagged `1004` must be a date (YYYY-MM-DD) and one tagged `0` an RFC 3339 date-time, or issuance fails with the same error; this also covers a template that Add and Update could not read before Velocity renders it.

---