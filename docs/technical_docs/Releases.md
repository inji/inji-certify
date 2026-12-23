# Changes in release 0.11.0

## Removal of  Artifactory dependency

```text
artifactory_url_env - this field is removed from configure_start.sh to remove dependency on artifactory
any new plugin to be added can be added by volume mount to loader_path

is_glowroot_env - this field is removed from configure_start.sh to remove dependency on glowroot apm



```
moved client.zip to build time dependency in dockerfile - addition of new hsm-client zip can be done by adding it to volume mount in docker-compose or helm charts with same structure as [client.zip](https://raw.githubusercontent.com/mosip/artifactory-ref-impl/v1.3.0-beta.1/artifacts/src/hsm/client.zip)

---

# Changes in release 0.12.0

## Restructure of credential_template table

Step-by-Step Migration guide for upgrade from 0.11.0 to 0.12.0 is available at [Migration Guide](./Migration_Guide_0.11.0_To_0.12.0.md)

---

# Changes in release 1.0.0-rc.1

## Velocity upgraded from 1.7 to 2.4.1: template behaviour changes

Credential templates (`vc_template`) are now rendered with Velocity 2.4.1. This fixes CVE-2020-13936.

**1. `#if` treats empty values as false**

| `phone` value | Before (1.7) | After (2.4.1) |
|---|---|---|
| `"+91..."` | included | included |
| `""` | `"phone": ""` included | **omitted** |
| null | omitted | omitted |

If a field must always appear, use `#if($var || $var == '')`, or drop the `#if` and use `$!{var}`.

**2. Loop variables renamed**

Replace `$velocityCount` with `$foreach.count`, and `$velocityHasNext` with `$foreach.hasNext`.

**3. Reflection blocked**

`SecureUberspector` is enabled. Templates can no longer call methods on classes like `Class`, `ClassLoader`, `Runtime` or `System`, so `$x.getClass().forName(...)` no longer works. Normal field access and the `$_dateTool` and `$_esc` tools are unaffected.

## Credential configuration metadata attributes and Bearer Credentials

In the Add (`POST /credential-configurations`) and Update (`PUT /credential-configurations/{credentialConfigKeyId}`) requests, `cryptographicBindingMethodsSupported` and `proofTypesSupported` must now be given together, and `signatureAlgo` is mandatory in DataProvider plugin mode, for every credential format. Both attributes with values means holder binding is required, and each is validated against the deployment properties. Both omitted, `null` or empty makes the configuration a Bearer Credential: no proof is needed to get it and it carries no holder key (see [Bearer Credentials](./Bearer_Credentials.md)). Sending only one of them is rejected with `invalid_request`. `mso_mdoc` and the VCIssuance plugin mode do not support Bearer Credentials. Nothing is filled in from the deployment properties any more. In particular, an `ldp_vc` configuration without `signatureAlgo` no longer takes the first algorithm declared for its crypto suite. `signatureAlgo` is mandatory in DataProvider plugin mode only: in VCIssuance plugin mode the plugin signs the credential, so it is optional, but a value that is sent is validated in both modes.

| Format | Plugin mode | `signatureAlgo` | `signatureCryptoSuite` | `credential_signing_alg_values_supported` |
|---|---|---|---|---|
| `ldp_vc` | DataProvider | Required | Required | The suite, e.g. `["Ed25519Signature2020"]` |
| `ldp_vc` | VCIssuance | Not required, validated if sent | Required | The suite, e.g. `["Ed25519Signature2020"]` |
| `mso_mdoc` | DataProvider | Required | Not required, ignored and not stored | COSE number of the algorithm, e.g. `[-7]` for `ES256` |
| `mso_mdoc` | VCIssuance | Not required, validated if sent | Not required, ignored and not stored | COSE number if set, e.g. `[-7]`. Omitted if null. |
| `dc+sd-jwt` | DataProvider | Required | Must not be sent (the request is rejected) | The algorithm, e.g. `["ES256"]` |
| `dc+sd-jwt` | VCIssuance | Not required, validated if sent | Must not be sent | The algorithm if set. Omitted if null. |

The plugin mode comes from `mosip.certify.plugin-mode`, not from the request.

`credentialSigningAlgValuesSupported` is no longer part of the request; a request that still sends it is rejected with `invalid_request` as an unrecognised field. What the credential issuer metadata advertises in `credential_signing_alg_values_supported` is derived from the configuration instead, so it is always what the credential is signed with:

- `ldp_vc` advertises its crypto suite, for example `Ed25519Signature2020`, as OpenID4VCI 1.0 Appendix A.1.2.2 requires ([#1110](https://github.com/inji/inji-certify/issues/1110)), where it previously advertised a JWS algorithm such as `EdDSA`.
- `dc+sd-jwt` advertises its `signatureAlgo`, and `mso_mdoc` the COSE identifier of its `signatureAlgo`, as before.

Nothing is resolved from the properties for it any more. Existing configurations advertise their own signing algorithm (or crypto suite for `ldp_vc`) without being re-submitted.

`mso_mdoc` is signed with `signatureAlgo` alone, so it now requires `signatureAlgo` in DataProvider plugin mode (optional in VCIssuance mode), and `signatureCryptoSuite` is optional. If one is sent for `mso_mdoc`, its value is not validated, and it is not stored.

**Action for existing automation:** an Update request must send `signatureAlgo` in DataProvider plugin mode, even one that only changes an unrelated field such as the display name. It must also send both `cryptographicBindingMethodsSupported` and `proofTypesSupported` to keep holder binding required: sending neither (or both empty) makes it a Bearer Credential, and sending only one is rejected. This includes configurations created before these attributes were stored. `credentialSigningAlgValuesSupported` must be removed from every request body.

See [Credential Issuer Configuration](./Credential_Issuer_Configuration.md) for the validation rules.

---

# Changes in release 1.0.0-rc.2

## `dc+sd-jwt` credentials carry the holder key as `cnf.jwk`

An issued `dc+sd-jwt` credential now carries the holder's public key in `cnf.jwk` ([RFC 7800 §3.2](https://www.rfc-editor.org/rfc/rfc7800.html#section-3.2)), where it previously carried a DID in `cnf.kid` ([#1141](https://github.com/inji/inji-certify/issues/1141)). `cnf.jwk` holds only the key members (`kty` with `n`, `e` for RSA, `crv`, `x`, `y` for EC, or `crv`, `x` for OKP), never `kid`, `use`, `alg` or a private member:

```diff
- "cnf": { "kid": "did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2Iiwi..." }
+ "cnf": { "jwk": { "crv": "P-256", "kty": "EC", "x": "...", "y": "..." } }
```

Proofs are accepted as before: the holder key can still be sent as a `jwk` header, or as a `did:jwk` or `did:key` `kid`.

`cryptographic_binding_methods_supported` describes how the key appears in the issued credential ([OID4VCI 1.0 §12.2.4](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-12.2.4)), not which proofs are accepted. So `dc+sd-jwt` now advertises `jwk` only.

**Action for existing deployments:** set the `dc+sd-jwt` entry of `mosip.certify.credential-config.cryptographic-binding-methods-supported` to `{'jwk'}`.

**Action for existing credential configurations:** The upgrade script rewrites stored `dc+sd-jwt` configurations to `["jwk"]`.

Upgrading from 1.0.0-rc.1: re-run `0.14.0_to_1.0.0_upgrade.sql` (`CURRENT_VERSION=0.14.0`, `UPGRADE_VERSION=1.0.0` in `upgrade.properties`). It is safe to re-run.

## An unknown `credential_configuration_id` is answered with `unknown_credential_configuration`

A credential request whose `credential_configuration_id` this credential issuer does not offer is now answered with `unknown_credential_configuration` ([#1144](https://github.com/inji/inji-certify/issues/1144)), as [OID4VCI 1.0 §8.3.1.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-8.3.1.2) defines. It was answered with `invalid_credential_request`, which the specification keeps for a malformed request. The HTTP status (400) and the response shape are unchanged:

```diff
- { "error": "invalid_credential_request", "error_description": "No credential configuration found for credential_configuration_id" }
+ { "error": "unknown_credential_configuration", "error_description": "The requested credential configuration is unknown: this credential issuer does not offer the given credential_configuration_id." }
```

The other cases: a `credential_configuration_id` the issuer offers, but outside the access token's scope, is answered with `invalid_scope`; a request with neither `credential_configuration_id` nor `credential_identifier`, with a blank one, or with both is answered with `invalid_credential_request`; a `credential_identifier` is covered by the next entry.

**Action for clients:** a client or test that expects `invalid_credential_request` for an unknown `credential_configuration_id` must expect `unknown_credential_configuration`.

## A `credential_identifier` is answered with `unknown_credential_identifier`

A credential request that carries a non-blank `credential_identifier` and no `credential_configuration_id` is now answered with `unknown_credential_identifier` ([#1177](https://github.com/inji/inji-certify/issues/1177)), as [OID4VCI 1.0 §8.3.1.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-8.3.1.2) defines. Certify never returns `credential_identifiers` in a token response, so every non-blank identifier it receives is unknown. The field was not read before: the request was treated as one without a `credential_configuration_id` and answered with `invalid_credential_request`. The HTTP status (400) and the response shape are unchanged:

```diff
- { "error": "invalid_credential_request", "error_description": "invalid_credential_request" }
+ { "error": "unknown_credential_identifier", "error_description": "The requested credential identifier is unknown: this credential issuer does not return credential_identifiers in its token response, so credential_configuration_id must be used." }
```

A request that carries both `credential_identifier` and `credential_configuration_id` is malformed ([OID4VCI 1.0 §8.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-8.2): the two must not be present together) and is answered with `invalid_credential_request`, before any configuration lookup. Before this change, such a request was issued: since #1139 the unknown `credential_identifier` field was ignored and the request was handled by its `credential_configuration_id`. A request with neither `credential_configuration_id` nor `credential_identifier`, or with a blank one, keeps its code, `invalid_credential_request`, and now says why in `error_description`.

Issuing `credential_identifiers` in `authorization_details` and resolving them to credential datasets is out of scope: Certify and eSignet do not use identifiers.

**Action for clients:** a wallet must not send `credential_identifier` to Certify; send only `credential_configuration_id`.

## `mso_mdoc` device keys follow ISO/IEC 18013-5

The holder's key that Certify writes into an mDL's Mobile Security Object (`deviceKeyInfo.deviceKey`) now follows ISO/IEC 18013-5, 9.1.5.2 and 9.1.3.4 ([#1148](https://github.com/inji/inji-certify/issues/1148)):

- The device key carries only the key: `kty`, `crv`, `x` and `y`. `alg` and `kid` are left out.
- Only an EC key on P-256 can be a device key. Any other holder key (RSA, secp256k1, P-384, P-521, Ed25519, Ed448), or a holder key sent as a DID other than `did:jwk` (for example `did:key`), is refused with `invalid_proof`. Before, these passed proof validation and then failed while the MSO was built, with `MDOC_PROOF_FAILED`. Each coordinate must be 32 bytes, leading zero bytes included (RFC 9053, 7.1.1; RFC 7518, 6.2.1.2), or the key is refused with `invalid_proof`.
- An `mso_mdoc` configuration's `proofTypesSupported` may only list `ES256`, since the proof key becomes the device key. Any other algorithm is rejected on Add and Update with `unsupported_proof_signing_alg`. This also applies in VCIssuance plugin mode, where the plugin builds the MSO and its device key: an `mso_mdoc` configuration that lists `EdDSA` (or any other algorithm) is rejected on its next Update.

**Action for existing `mso_mdoc` configurations:** this applies to each stored `mso_mdoc` credential configuration (the `proof_types_supported` column of the `credential_config` table), not to the deployment property `mosip.certify.credential-config.proof-types-supported`, which stays as it is for the other formats. Update each configuration (`PUT /credential-configurations/{credentialConfigKeyId}`) with `proofTypesSupported` listing only `ES256`, for example `{"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}`. Until then, a configuration that still lists other algorithms keeps advertising them and refuses proofs made with those keys with `invalid_proof`, and an Update that still lists them is rejected.

## `mso_mdoc` credentials follow ISO/IEC 18013-5 for the MSO and the mDL data elements

Certify now builds the Mobile Security Object and encodes the mDL data elements as ISO/IEC 18013-5 requires ([#1147](https://github.com/inji/inji-certify/issues/1147)). The full template rules are in [Credential Issuer Configuration](./Credential_Issuer_Configuration.md#mso_mdoc-templates). In DataProvider plugin mode:

- **Digests:** the value digests use `mosip.certify.mdoc.digest-algorithm` (default `SHA-256`), the algorithm the MSO declares; they were always SHA-256 before. Only `SHA-256`, `SHA-384` and `SHA-512` are accepted (9.1.2.5), and any other value stops Certify at startup.
- **digestIDs:** each issued mdoc gets random digest IDs, unique within each namespace (9.1.2.4). A `digestID` in the template is ignored, so it can be left out.
- **validityInfo:** `signed`, `validFrom` and `validUntil` must be the placeholders `${_signed}`, `${_validFrom}` and `${_validUntil}`. Add and Update reject a template that writes anything else, or leaves one out, with `mdoc_template_processing_failed`; a template that can only be read once Velocity renders it fails issuance with the same error instead. `signed` is the start (00:00:00Z) of the UTC day of issuance, or the signing certificate's `notBefore` if that is later (on the day a signing key is generated or rotated), so it is never before the certificate in the MSO header; an mdoc (an mDL or a Photo ID) whose `signed` is still outside that certificate's validity after signing (the key was rotated in between) fails issuance with `MDOC_PROOF_FAILED`. This reduces timestamp precision but does not guarantee unlinkability. `validFrom` is the same time, or the start of the document's `issue_date` if that is later, so that it is not valid before it was issued: the mDL `issue_date`, or for a Photo ID (docType `org.iso.23220.photoid.1`) its `org.iso.23220.1` `issue_date`. For an mDL `issue_date` that is a date-time, it is the next 00:00:00Z at or after it. `validUntil` is `mosip.certify.mdoc.validity-period-years` (default 2) after `validFrom`. A validity period below 1 year stops Certify at startup.
- **Full-dates:** in the `org.iso.18013.5.1` namespace, only `birth_date`, `issue_date`, `expiry_date` and the `issue_date` / `expiry_date` inside each `driving_privileges` entry are encoded as full-dates (CBOR tag 1004) (7.2.1, 7.2.4). Any other value that looks like a date stays text, in every namespace except for the automatically tagged date elements of docType `org.iso.23220.photoid.1` in `org.iso.23220.1` (see the Photo ID entry below). The top-level `issue_date` and `expiry_date` may instead be a date-time, which is encoded as a tdate (CBOR tag 0) in UTC without fractions of seconds. A value of one of these elements that is not a date (or, for `issue_date` / `expiry_date`, a date-time), whether as text, another type or a different tag, fails issuance with `mdoc_template_processing_failed` (before signing), and so does a `driving_privileges` value that is not an array of `DrivingPrivilege` entries (7.2.4): each a map with a text `vehicle_category_code`, an optional `issue_date` / `expiry_date` and optional `codes`, a non-empty array of maps with a text `code` and an optional text `sign` and `value`, and no other keys.
- **Byte strings:** `portrait`, `signature_usual_mark` and every `biometric_template_xx` carry base64 or base64url text (a `data:` URI is accepted too), which Certify encodes as a byte string (7.2.2, 7.2.7). `portrait` must be a JPEG or JPEG2000 image (7.2.2). A value that is not base64 text, or a `portrait` that is not a JPEG or JPEG2000 image (for example a PNG or an empty value), fails issuance with `mdoc_template_processing_failed` (before signing).
- **Signing key:** the MSO is signed with the key `keyManagerAppId` and `keyManagerRefId` name, which must be one of the `mosip.certify.signature-algo.key-alias-mapper` pairs for `signatureAlgo` (`CERTIFY_VC_SIGN_EC_R1` / `EC_SECP256R1_SIGN` for `ES256` by default). Add and Update reject an `mso_mdoc` configuration without them, or with another pair, with `key_chooser_app_ref_not_found`. Such a configuration used to be signed with keymanager's default key.
- **Mandatory elements:** Add and Update reject an `org.iso.18013.5.1.mDL` template that lacks one of the 11 Table 5 mandatory elements in the `org.iso.18013.5.1` namespace, or sets one to the literal `null`, with `mdl_mandatory_fields_missing`, naming the missing elements. Only the element identifiers are checked; a value may be an unquoted reference such as `${drivingPrivileges}`. A template with a directive (`#if`, `#foreach`, ...), or where `nameSpaces`, the mDL namespace, its element list, an element or an element identifier is a reference, is not checked on Add and Update. Issuance checks the rendered mDL again before signing: a mandatory element that is missing or renders as `null`, or a missing `org.iso.18013.5.1` namespace, fails with `mdoc_template_processing_failed`, naming the missing elements (never their values). This issuance check applies to every stored mDL configuration as soon as Certify is upgraded.

**Action for existing deployments:** make sure `mosip.certify.mdoc.digest-algorithm` is `SHA-256`, `SHA-384` or `SHA-512`, and `mosip.certify.mdoc.validity-period-years` is at least 1.

**Action for existing `mso_mdoc` templates:**
- Set `keyManagerAppId` and `keyManagerRefId` to the key-alias-mapper pair for `signatureAlgo`. A configuration without them, or with another pair, is rejected on its next Add or Update.
- Replace any date written in `validityInfo` with its placeholder. A stored template is checked on its next Update.
- Give `portrait`, `signature_usual_mark` and `biometric_template_xx` as base64 text, and `portrait` as a JPEG or JPEG2000 image.
- Outside the `org.iso.18013.5.1` namespace and the automatically tagged date elements of docType `org.iso.23220.photoid.1` in `org.iso.23220.1`, tag a value that must be a full-date explicitly: `{"__cbor_tag": 1004, "__cbor_value": "2024-06-15"}`. It was tagged automatically before. An explicit `__cbor_tag` must be the integer `1004` (full-date) or `0` (tdate): Add and Update reject any other with `mdoc_template_processing_failed`, and issuance fails with the same error when an element's value has any other tag, a value tagged `1004` is not a date (YYYY-MM-DD) or one tagged `0` is not an RFC 3339 date-time.
- Make sure an mDL template declares all 11 mandatory elements, each with a value other than `null`. Issuance checks the rendered mDL straight away; Add and Update check a stored template on its next Update.

## `mso_mdoc` template checks for every docType, the mDL included

These changes came with the Photo ID ([#1181](https://github.com/inji/inji-certify/issues/1181)), but they apply to every `mso_mdoc` configuration, so existing mDL configurations are affected too. In DataProvider plugin mode:

- **Null values:** an optional element whose `elementValue` is `null` is now left out, with no digest, rather than written as a CBOR null; a namespace left without elements is left out too. A mandatory element is never left out: on Add and Update, a literal `null` counts as missing (`mdl_mandatory_fields_missing` or `photo_id_mandatory_fields_missing`), and one that only renders as `null` fails issuance with `mdoc_template_processing_failed`, as a `null` mDL date or `portrait` did before. The mandatory elements are the mDL's in `org.iso.18013.5.1` for docType `org.iso.18013.5.1.mDL` and the Photo ID's in `org.iso.23220.1` for docType `org.iso.23220.photoid.1`; in any other document every element is optional.
- **Template structure:** a template whose `nameSpaces` is not an object, a namespace that is not an array, an element that is not an object, or an element without an `elementIdentifier` or without an `elementValue` is rejected with `mdoc_template_processing_failed`, naming the element by its namespace, position and identifier (for example `nameSpaces.org.iso.23220.1[3] (nationality): elementValue is missing.`), never its value. So is an `elementIdentifier` repeated in the same namespace, counting elements whose value is `null`. Add and Update check the parts of a template they can read before rendering; issuance checks the rendered template, including the parts Add and Update could not read. Issuance failed with a generic error before.
- **`docType`:** Add and Update reject a template that has no `docType`, or whose `docType` is written out (with no Velocity reference) and is not the configuration's `doctype`, with `mdoc_template_processing_failed`; issuance could not sign it. A reference such as `"${_doctype}"` passes there, and issuance fails with the same error, before signing, when the rendered `docType` is not the configuration's `doctype` (for example, when a data provider value replaces it). The MSO is therefore always signed with the docType the issuer metadata advertises.
- **Integers:** an integer beyond the range of a Java `long`, which was issued as text, is now a CBOR integer; one beyond -2^64 to 2^64 - 1 fails issuance with `mdoc_template_processing_failed`.

**Action for existing `mso_mdoc` templates, the mDL included:** the issuance checks apply to every stored configuration as soon as Certify is upgraded, while Add and Update check a stored template only on its next Update, so check stored templates before upgrading.
- Make sure every element is an object with an `elementIdentifier` and an `elementValue`, and that no identifier appears twice in a namespace.
- If a template relies on a `null` element being issued, give it a value instead; it is now left out.
- Give every mandatory mDL or Photo ID element a value other than `null`, including one that only renders as `null`, such as an unquoted `${portrait}` for a holder without a portrait.
- If a template's directives (`#if`, `#foreach`, ...) can leave out a mandatory mDL or Photo ID element, make sure they don't: issuance now rejects the credential instead of signing it without the element.
- Give every template a `docType`, written as `"${_doctype}"` or as the configuration's `doctype`.

## `mso_mdoc` credentials other than the mDL: ISO/IEC TS 23220 Photo ID

Certify issues an ISO/IEC TS 23220 Photo ID (docType `org.iso.23220.photoid.1`, ISO/IEC TS 23220-4 Annex C) as it issues the mDL ([#1181](https://github.com/inji/inji-certify/issues/1181)). It is not seeded in docker-compose: [Photo ID Support](./Photo_ID_Support.md) describes how to add the `PhotoIDCredential` configuration and issue one with Postman. The full template rules are in [Credential Issuer Configuration](./Credential_Issuer_Configuration.md#mso_mdoc-templates). The MSO rules above (digests, digestIDs, validityInfo, signing key, `ES256` device keys) and the checks for every docType apply to it too. In DataProvider plugin mode, and for docType `org.iso.23220.photoid.1` only (another document that uses the generic `org.iso.23220.1` namespace is neither checked nor encoded this way):

- **Mandatory elements:** Add and Update reject a template that lacks one of the 9 Table C.1 mandatory elements in the `org.iso.23220.1` namespace (`family_name`, `given_name`, `birth_date`, `portrait`, `issue_date`, `expiry_date`, `issuing_authority`, `issuing_country` and `age_over_18`), or sets one to the literal `null`, with the new error code `photo_id_mandatory_fields_missing`, naming the missing elements. As for the mDL, only the identifiers are checked, and a template that is only known once rendered is not checked there. Issuance checks the rendered Photo ID again before signing: a mandatory element that is missing or renders as `null`, or a missing `org.iso.23220.1` namespace, fails with `mdoc_template_processing_failed`, naming the missing elements.
- **Element values:** in the `org.iso.23220.1` namespace, `family_name`, `given_name`, `issuing_authority` and `issuing_country` must be text; `portrait` is encoded as a byte string and must be a JPEG or JPEG2000 image; `issue_date` and `expiry_date` are encoded as full-dates (tag 1004), and a date-time is rejected, unlike the mDL; `portrait_capture_date` is encoded as a tdate (tag 0); and `birth_date` is encoded as a full-date, alone or inside a `{"birth_date": ..., "approximate_mask": ...}` map whose `approximate_mask` is 8 digits, each 0 or 1. `age_in_years` and `age_birth_year` must be unsigned integers, `sex` must be `0`, `1`, `2` or `9` (ISO/IEC 5218), and every `age_over_NN` must be a boolean. A date the template already tagged (1004 or 0) is accepted in the matching element. An invalid value fails issuance with `mdoc_template_processing_failed` (before signing), naming the element but not its value.
- **`validFrom`:** as for the mDL, a Photo ID is not valid before its `issue_date`: when that is later than the day of issuance, `validityInfo.validFrom` is the start (00:00:00Z) of the `issue_date`.

## A plugin failure is answered with the plugin's reason in `error_description`

In VCIssuance plugin mode, when the plugin refuses or fails a credential request, `error_description` now carries the plugin's reason ([#723](https://github.com/inji/inji-certify/issues/723)). It repeated the error code before. The `error` field, the HTTP status and the response shape are unchanged:

```diff
- { "error": "vci_exchange_failed", "error_description": "vci_exchange_failed" }
+ { "error": "vci_exchange_failed", "error_description": "The issuer could not issue the requested credential." }
```

This fallback is returned when the plugin throws `VCIExchangeException(errorCode)`. A plugin that throws `VCIExchangeException(errorCode, errorMessage)` has its `errorMessage` returned instead.

**Action for clients:** match on `error`, not on `error_description`, which is human-readable text and may change.

**Action for plugin authors:** the `errorMessage` passed to `VCIExchangeException(String errorCode, String errorMessage)` now reaches the wallet as is. Keep it a short sentence a user may see, with no stack traces, URLs, hostnames or other internal details.

## New tables and key policies for the IACA root and Document Signer keys

Certify now uses keymanager `1.4.2`, which adds an ISO/IEC 18013-5 IACA root key and Document Signer (DS) keys ([#1132](https://github.com/inji/inji-certify/issues/1132), [#1145](https://github.com/inji/inji-certify/issues/1145)). Keymanager runs inside Certify and keeps its tables in Certify's `certify` schema, so its two new tables and two new key policies are added there:

| Table | Holds |
|---|---|
| `key_revoc` | One row per revoked IACA root or DS key. The CRL is built from it. |
| `crl_store` | Each CRL issued by an IACA root, with its CRL number, `thisUpdate` and `nextUpdate`. |

| `key_policy_def.app_id` | Key validity (days) | Pre-expire (days) | ISO/IEC 18013-5 limit |
|---|---|---|---|
| `IACA_ROOT` | 7305 | 1125 | at most 20 years (Table B.1) |
| `CERTIFY_ISO_MDL` | 457 | 30 in this row, but the DS key uses 60, the `BASE` row's value ([#1271](https://github.com/inji/inji-certify/issues/1271)) | at most 457 days (Table B.3) |

**Action for existing deployments:** re-run `0.14.0_to_1.0.0_upgrade.sql` (`CURRENT_VERSION=0.14.0`, `UPGRADE_VERSION=1.0.0` in `upgrade.properties`). Its SECTION 7 creates both tables and adds both key policies, and leaves them unchanged when they already exist. It also moves the stored mDL and Photo ID configurations to the Document Signer key (see [The shipped mDL and Photo ID configurations are signed with the Document Signer key](#the-shipped-mdl-and-photo-id-configurations-are-signed-with-the-document-signer-key)). The re-run also applies SECTION 4 and SECTION 5 again: they set `cryptographic_binding_methods_supported` to `jwk` for every `dc+sd-jwt` configuration and to `cose_key` for every `mso_mdoc` configuration. If a configuration's binding was changed after the first upgrade, such as a Bearer Credential configuration, run only SECTION 7, or set that binding again after the re-run.

Rolling back with `0.14.0_to_1.0.0_rollback.sql` drops both tables and deletes both key policies. A configuration that signs with `CERTIFY_ISO_MDL` goes back to `CERTIFY_VC_SIGN_EC_R1`, so it keeps issuing. The revocation records and the issued CRLs are lost.

## The IACA root and Document Signer keys are generated at startup, when enabled

With `mosip.certify.mdoc.iaca.enabled=true`, Certify generates two keys at startup in `DataProvider` mode: the IACA root (`IACA_ROOT`), then the Document Signer key (`CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN`), whose certificate the root issues. In `VCIssuance` mode the property has no effect, and Certify logs a warning at startup when it is `true`. A restart keeps the current keys. Certify logs a warning whenever keymanager generates a new IACA root: at startup, the first time or once the current root has reached its pre-expiry period; on a revocation with `autoGenNewKey`; and during mdoc issuance, when a new Document Signer key is generated while no root is current, for example after the root was revoked without a replacement. Give the new root certificate to the verifiers. When Certify cannot read the roots, it logs "Could not read the IACA root certificates, so a newly generated IACA root may not be reported" instead, so after that warning check `/.well-known/iaca/certificate` for a new root. With several Certify instances, more than one may log the warning for the same root. The property defaults to `false`, so an existing deployment starts as before.

Keymanager writes the `mosip.kernel.keymanager.iaca.*` properties into both certificates when it generates the keys:

| Property | Goes into |
|---|---|
| `iaca.root.country`, `iaca.root.state-or-province` | `C=` and `ST=` of both subjects. `C=` must equal the mDL's `issuing_country`. `ST=` is optional; when set, it must equal the mDL's `issuing_jurisdiction`. |
| `iaca.root.common-name`, `iaca.ds.common-name` | `CN=` of the root and of the DS certificate. Keep the two different. |
| `iaca.issuer-alt-name.email`, `iaca.issuer-alt-name.uri` | Issuer Alternative Name. At least one is required. |
| `iaca.crl-distribution-url` | CRL Distribution Point. Required. It must be the public URL of the IACA CRL endpoint (see below). |

**Action for deployments that turn it on:** set these properties first. When the issuer contact, the CRL URL or a common name is missing, the key generation fails and Certify stops at startup. The startup failure names the key, keymanager's error code and what to correct: the `iaca.*` properties, or the key policies of the upgrade script. A certificate keeps the values it was generated with, and rotated keys keep the first certificate's names ([#1279](https://github.com/inji/inji-certify/issues/1279)), so set the final names and CRL URL before the first start.

## The Document Signer key is a signing key for `mso_mdoc` configurations only

`mosip.certify.signature-algo.key-alias-mapper` lists the Document Signer key as a second pair under `ES256`:

```properties
    'ES256': {{'CERTIFY_VC_SIGN_EC_R1', 'EC_SECP256R1_SIGN'}, {'CERTIFY_ISO_MDL', 'EC_SECP256R1_SIGN'}}\
```

- An `mso_mdoc` configuration can now name `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN` as `keyManagerAppId` / `keyManagerRefId`.
- In DataProvider plugin mode, Add and Update reject an `ldp_vc` or `dc+sd-jwt` configuration that names `CERTIFY_ISO_MDL`, with the new error `key_not_allowed_for_format`. The Document Signer certificate is issued for signing mdocs only. An `mso_mdoc` configuration that names it with `qrSettings` must also set `qrSignatureAlgo`, since the QR code is otherwise signed with the credential's key.
- Add and Update also reject an `mso_mdoc` configuration that names `CERTIFY_ISO_MDL` while `mosip.certify.mdoc.iaca.enabled` is false, with `key_not_allowed_for_format`: the IACA root issues the Document Signer certificate.
- `/.well-known/jwks.json`, the DID document (`/.well-known/did.json`) and `/.well-known/qr-signing-cert` leave the Document Signer key out, although the property lists it. `/.well-known/qr-signing-cert` answers `404` for `CERTIFY_ISO_MDL`. A verifier takes the Document Signer certificate from the mDL's `x5chain` and checks it against the IACA root.

**Action for existing deployments:** add the pair to the property, after the existing `ES256` pair. The first pair of an algorithm signs the status list credential and, when `qrSignatureAlgo` is set, the QR code, so `CERTIFY_VC_SIGN_EC_R1` must stay first.

## The shipped mDL and Photo ID configurations are signed with the Document Signer key

These now name `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN` as the signing key, instead of `CERTIFY_VC_SIGN_EC_R1` / `EC_SECP256R1_SIGN`:

- the `DrivingLicenseCredential` configuration that Docker Compose seeds (`certify_init.sql`);
- the Mobile Driving Licence requests of the credential configuration Postman collection;
- the Photo ID requests of the same collection, and the `mdoc-photoid` profile in [Photo ID Support](./Photo_ID_Support.md), which now sets `mosip.certify.mdoc.iaca.enabled=true`.

Both mDL templates also carry the optional `issuing_jurisdiction` element, set to `IN-KA`, the default of `mosip.kernel.keymanager.iaca.root.state-or-province`. Change the two together.

The Docker Compose `mock-mdl` profile sets `mosip.certify.mdoc.iaca.enabled=true`. An mDL's `x5chain` then holds the Document Signer certificate, which the IACA root issued; the root certificate is not in `x5chain`. The Photo ID shares that key: keymanager issues Document Signer certificates for `CERTIFY_ISO_MDL` only, always with the mDL extended key usage (`1.0.18013.5.1.2`), so a Photo ID carries that certificate too. See [Known issues of the IACA root and Document Signer keys](#known-issues-of-the-iaca-root-and-document-signer-keys) for what it means for verifiers.

**Action for existing deployments:** `0.14.0_to_1.0.0_upgrade.sql` moves every stored `mso_mdoc` configuration with docType `org.iso.18013.5.1.mDL` or `org.iso.23220.photoid.1` that signs with `CERTIFY_VC_SIGN_EC_R1` / `EC_SECP256R1_SIGN` to `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN`. Other configurations keep their key. The Document Signer key does not sign QR codes, so a moved configuration with `qrSettings` and no `qrSignatureAlgo` gets its `signatureAlgo` as `qrSignatureAlgo`: its QR code keeps the first key-alias-mapper pair for that algorithm, `CERTIFY_VC_SIGN_EC_R1` for `ES256` in the shipped configuration. Before restarting Certify on the upgraded database, set the `mosip.kernel.keymanager.iaca.*` properties and `mosip.certify.mdoc.iaca.enabled=true`, and add the `CERTIFY_ISO_MDL` pair to the key-alias-mapper. Without the property, no Document Signer key is generated and mDL and Photo ID issuance fails with `MDOC_CREATION_FAILED`. Without the pair, an Update of these configurations is rejected with `key_chooser_app_ref_not_found`.

A Docker Compose database created before this change has neither the key policies nor the new seed: with the `mock-mdl` profile Certify stops at startup until the upgrade script is applied or the database is re-created.

An mdoc request whose signing key has no current key is still answered with `MDOC_CREATION_FAILED`, and its description now gives the reason: "Failed to create mDoc credential: the issuer's signing key for this credential is not available". The log names the key.

## An mDL and a Photo ID need the IACA root and the Document Signer key

An mDL or a Photo ID that is not signed with the Document Signer key has no IACA chain and no CRL, so verifiers cannot trust it. In DataProvider plugin mode:

- Add and Update reject an `mso_mdoc` configuration with docType `org.iso.18013.5.1.mDL` or `org.iso.23220.photoid.1` unless it names `CERTIFY_ISO_MDL` as `keyManagerAppId` and `mosip.certify.mdoc.iaca.enabled` is true, with the new error `mdoc_requires_iaca`. An Update checks the configuration as it would be saved, so a stored mDL or Photo ID configuration with another key is rejected on its next Update.
- While `mosip.certify.mdoc.iaca.enabled` is false, issuance fails with `MDOC_CREATION_FAILED` for an mDL and a Photo ID, whatever their key, and for any other mdoc signed with `CERTIFY_ISO_MDL`. This applies to configurations stored before these checks too: seeded by `certify_init.sql` or moved by the upgrade script. The description says that the issuer has not enabled the IACA root that the credential needs; the log names the configuration, its key and the property.
- Other docTypes may still use any key-alias-mapper pair. In VCIssuance plugin mode the plugin signs the mdoc, so none of these checks applies.

**Action for existing deployments:** set `mosip.certify.mdoc.iaca.enabled=true`, with the `mosip.kernel.keymanager.iaca.*` properties, before issuing mDLs or Photo IDs. An mDL or Photo ID configuration with a key other than `CERTIFY_VC_SIGN_EC_R1` / `EC_SECP256R1_SIGN`, which the upgrade script does not move, must be updated to `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN`.

## The IACA CRL is served at `GET /crl/iaca.crl`

`GET /v1/certify/crl/iaca.crl` returns the Certificate Revocation List (CRL) of the IACA root, DER encoded, with `Content-Type: application/pkix-crl`. It needs no access token, and the `Accept` header is ignored. A verifier follows the CRL Distribution Point of the Document Signer certificate to this endpoint to check that the certificate is not revoked.

The endpoint serves the CRL of the current IACA root only, since keymanager's `getIACACrl()` builds no other. After a new root takes over, or the root is revoked, the CRL of the previous root is not served, so the Document Signer certificates it issued cannot be checked here. Serving it needs a keymanager change ([#1276](https://github.com/inji/inji-certify/issues/1276)). See [Known issues of the IACA root and Document Signer keys](#known-issues-of-the-iaca-root-and-document-signer-keys).

| Response | When |
|---|---|
| `200` with the CRL | An IACA root is current. Keymanager issues a new CRL when the stored one is within `mosip.kernel.keymanager.iaca.crl.refresh-before-hours` of its `nextUpdate`, or a key was revoked since. |
| `404`, no body | No IACA root was ever generated (`mosip.certify.mdoc.iaca.enabled` is `false`). |
| `500`, no body | Keymanager could not build the CRL, for example `mosip.kernel.keymanager.iaca.crl.validity-days` is not between 1 and 90. |
| `503`, no body | No IACA root is current: it was revoked without `autoGenNewKey`, or it reached its pre-expiry period. The CRL is back once keymanager generates the next root, at startup or with the next Document Signer key. |

The `200` response carries `Cache-Control: public, max-age=<seconds>`: the seconds until the CRL's `nextUpdate` minus `mosip.kernel.keymanager.iaca.crl.refresh-before-hours`, when keymanager replaces it, and at least 0. Verifiers and proxies that keep the CRL that long do not reach the database and keymanager on every fetch. A cached copy does not show a revocation made after it was fetched, so with the defaults (`crl.validity-days=7`, `refresh-before-hours=24`) a revocation can take up to 6 days to reach them.

`mosip.kernel.keymanager.iaca.crl-distribution-url` now defaults to this endpoint: `${mosip.certify.domain.url}${server.servlet.path}/crl/iaca.crl`. Behind a gateway that exposes the endpoint under another URL, set that public URL instead.

**Helm chart:** `istio.crl.enabled=true` adds a second VirtualService, `<release>-crl`, that exposes this endpoint as `/inji/crl/iaca.crl` on the `istio-system/public` gateway. It matches the prefix `/inji/crl/` and rewrites it to `/v1/certify/crl/`, so a CRL per IACA root ([#1276](https://github.com/inji/inji-certify/issues/1276)) needs no change to the route. The gateways, hosts and prefixes are in `istio.crl.*`. The chart's own gateway and existing routes are unchanged. It is off by default; `deploy/inji-certify/install.sh` turns it on for the `mock-mdl` use case. The CRL URL to set is then `https://<public API host>/inji/crl/iaca.crl`.

**Action for existing deployments:**

1. Add `**/crl/**` to `mosip.certify.security.ignore-auth-urls`. Without it the endpoint answers `401`.
2. Set `mosip.kernel.keymanager.iaca.crl-distribution-url` to the endpoint's public URL before the IACA root and Document Signer keys are generated. Certificates that already exist keep the URL they were generated with.

## An IACA root or Document Signer key is revoked with `PUT /iaca/revoke-key`

`PUT /v1/certify/iaca/revoke-key` revokes the current IACA root key or Document Signer (DS) key. The key stops being current, and the next CRL lists the revoked DS certificate. Revoking the root also revokes every current DS key it issued. Only current keys can be revoked: a DS key in its pre-expire period cannot ([#1280](https://github.com/inji/inji-certify/issues/1280)). An IACA root or DS key cannot be revoked and replaced on the day it was generated ([#1274](https://github.com/inji/inji-certify/issues/1274)). See [Known issues of the IACA root and Document Signer keys](#known-issues-of-the-iaca-root-and-document-signer-keys).

**Revoking the IACA root:** no CRL lists a root, not even its own, so revoking it only removes it from `GET /.well-known/iaca/certificate`, which then serves the new root, or answers `404` without `autoGenNewKey`. A verifier that already trusts the old root keeps accepting the DS certificates it issued and the mdocs they signed. The DS keys revoked with it are listed only on the old root's CRL, which is no longer served ([#1276](https://github.com/inji/inji-certify/issues/1276)). After revoking the IACA root, tell every verifier directly to remove it from their trust anchors and give them the new root.

```json
{
  "request": {
    "applicationId": "CERTIFY_ISO_MDL",
    "referenceId": "EC_SECP256R1_SIGN",
    "reasonCode": "KEY_COMPROMISE",
    "autoGenNewKey": true
  }
}
```

| Field | Value |
|---|---|
| `applicationId` | `CERTIFY_ISO_MDL` or `IACA_ROOT`. Required. |
| `referenceId` | `EC_SECP256R1_SIGN` for the DS key, empty for the root. |
| `reasonCode` | `UNSPECIFIED` (default), `KEY_COMPROMISE`, `CA_COMPROMISE`, `AFFILIATION_CHANGED`, `SUPERSEDED`, `CESSATION_OF_OPERATION` or `PRIVILEGE_WITHDRAWN`. Logged and passed to the audit plugin, not written into the CRL (see below). |
| `autoGenNewKey` | `true` generates the replacement key at once and returns its certificate. Otherwise the next mdoc issuance generates the next DS key. |

The response holds `status`, `revokedCertificateSerialNumber`, `certificate` (with `autoGenNewKey`) and `timestamp`.

The CRL entry carries no reason. Keymanager writes the reason code into the CRL entry as an extension, which ISO/IEC 18013-5 Table B.9 does not allow ([#1275](https://github.com/inji/inji-certify/issues/1275)), so Certify sends keymanager `UNSPECIFIED` whatever the `reasonCode`. Certify checks `reasonCode` itself, logs it and passes it to the audit plugin, with the key (`applicationId`, `referenceId`), the revoked certificate's serial number and the caller: the access token's `mosip.certify.audit.claim-name` claim (default `preferred_username`), or its subject when the claim is absent. A failed revocation is audited too, with status `ERROR`. So is a denied request, with the requested key: without an access token or with an invalid one (no caller; the key is read from the body), or without the revoke scope (with the caller). If the audit plugin fails, Certify logs "Could not audit the IACA key revocation" and still returns the revocation's result.

**Audit plugins:** the audit uses the new `Action.IACA_KEY_REVOCATION` (module `iaca-key-revocation`), and `AuditDTO` gains `applicationId`, `referenceId` and `reasonCode`, set for that action only. `transactionId` holds the revoked certificate's serial number and `idType` is `revokedCertificateSerialNumber`. A plugin that maps only the existing fields records the revocation and the caller, but not the reason. The shipped `LoggerAuditService` logs the action and the caller, for failed actions too.

After a successful revocation, Certify clears the `jwks` and `certificatedatacache` caches of the instance that handled the request. This is best effort: a failed clear is logged and does not fail the revocation, a lookup in progress can put an entry back, and with the per-instance `simple` cache the other instances keep their entries until they expire. The CRL is what states that a certificate is revoked.

The request needs an access token that carries the scope in `mosip.certify.mdoc.iaca.revoke-key-scope` (default `revoke_iaca_key`). A token for a credential scope is not enough.

| Response | When |
|---|---|
| `401` | No access token. |
| `403` | The access token does not carry the revoke scope. |
| `200` with `invalid_request` | `applicationId` is missing, or `reasonCode` is unknown. |
| `200` with `invalid_iaca_key` | The pair is not the IACA root or a DS key. |
| `200` with `iaca_key_not_found` | There is not exactly one current key for the pair. |
| `200` with `iaca_key_revocation_failed` | Keymanager failed for another reason; the message is keymanager's, for example a missing key policy for the replacement key. |

**Action for existing deployments:**

1. Keep `/iaca/**` out of `mosip.certify.security.ignore-auth-urls`, and add `**/iaca/**` to `mosip.certify.security.ignore-csrf-urls`.
2. Have the authorization server in `mosip.certify.authn.jwk-set-uri` issue the revoke scope to administrators only.

## A request without an access token is answered with `401` on every protected endpoint

A request without an access token to an endpoint outside `mosip.certify.security.ignore-auth-urls` now gets `401`, with `UNAUTHORIZED` in the `errors` array. Before, it got `200` with `unknown_error` and the message "Full authentication is required to access this resource". This applies to every such endpoint, unknown paths included, not only `PUT /iaca/revoke-key`. Clients that read the `errors` array of a `200` response for this case need to handle `401` instead.

Unchanged: a request with an invalid or expired token still gets `401` from the token check; a `POST`, `PUT` or `DELETE` outside `mosip.certify.security.ignore-csrf-urls` is still rejected with `403` by the CSRF check first; and `/issuance/**` and `/oauth/**` keep their own error responses.

## What a verifier needs to check who issued an mdoc

An mdoc's `x5chain` holds only the Document Signer (DS) certificate. ISO/IEC 18013-5 keeps the IACA root out of it, so a verifier gets the root from the issuer and keeps it as a trust anchor:

| Item | Where |
|---|---|
| IACA root certificate (trust anchor) | `GET /v1/certify/.well-known/iaca/certificate`, a PEM file (`application/x-pem-file`) with every IACA root that has not expired, newest first: normally one, and two while a new root takes over from the previous one. A revoked root is left out. |
| IACA CRL | `GET /v1/certify/crl/iaca.crl`, the URL in the CRL Distribution Point of both certificates. |

None of these requests needs an access token. The root certificate and CRL endpoints answer `404` until the IACA root is generated (`mosip.certify.mdoc.iaca.enabled=true`); the root certificate endpoint also answers `404` once the only root is revoked. It only reads the stored certificates and never generates a key. `**/.well-known/**` is already in `mosip.certify.security.ignore-auth-urls`, so it needs no property change.

## Known issues of the IACA root and Document Signer keys

These keymanager `1.4.2` limits are open, with the fixes pending in keymanager. Check each one before go-live.

| Ticket | Known issue | Impact | Until it's fixed |
|---|---|---|---|
| [#1271](https://github.com/inji/inji-certify/issues/1271) | The DS key (reference ID `EC_SECP256R1_SIGN`) takes its pre-expire days from the `BASE` row (60), not from the `CERTIFY_ISO_MDL` row (30). | mDLs valid for 1 to 2 years (`mosip.certify.mdoc.validity-period-years`) outlive their DS certificate, and verifiers reject them once it expires. | No workaround in Certify. |
| [#1274](https://github.com/inji/inji-certify/issues/1274) | An IACA root or DS key cannot be revoked and replaced on the day it was generated. | With `autoGenNewKey=true` the revocation fails, and until Certify restarts, issuance fails (DS key) or the root certificate and CRL endpoints fail (root). With `false`, no new key can be generated, so issuance fails until the next day. | Don't revoke a key on its generation day unless issuance can stop until the next day. |
| [#1275](https://github.com/inji/inji-certify/issues/1275) | Keymanager writes the revocation reason into the CRL entry, which ISO/IEC 18013-5 Table B.9 does not allow. | None while Certify sends `UNSPECIFIED`: the CRL entry carries no reason. | Certify sends `UNSPECIFIED` and keeps the reason in its audit (see [the revoke section](#an-iaca-root-or-document-signer-key-is-revoked-with-put-iacarevoke-key)). |
| [#1276](https://github.com/inji/inji-certify/issues/1276) | Only the current root's CRL is served. | After the root is replaced, the previous root's DS revocations are no longer published, and verifiers get "undetermined" for its DS certificates. | Avoid replacing the root while its DS certificates are in use. |
| [#1277](https://github.com/inji/inji-certify/issues/1277) | Certificate validity is converted with the JVM time zone. | On a JVM not in UTC, the certificate dates are shifted from the key dates. | Run Certify with `-Duser.timezone=UTC`. |
| [#1278](https://github.com/inji/inji-certify/issues/1278) | No link certificate is issued when the root rotates. | Verifiers that have only the old root reject mdocs signed under the new one. | Give the new root (Certify logs a warning when one is generated) to the verifiers. The first automatic rotation is years away. |
| [#1279](https://github.com/inji/inji-certify/issues/1279) | Rotated keys keep the first certificate's names. | Changing the `mosip.kernel.keymanager.iaca.*` names later has no effect on rotated keys. | Set the final names before the IACA root is first generated. |
| [#1280](https://github.com/inji/inji-certify/issues/1280) | Revocation reaches current keys only. | A DS key in its pre-expire period cannot be revoked, and revoking the root revokes only its current DS keys. | No workaround in Certify. |
| [#1281](https://github.com/inji/inji-certify/issues/1281) | Rotation of a DB-stored Ed25519 DS key fails. | Only for Ed25519 DS keys on an HSM without Ed25519 support. | Use `EC_SECP256R1_SIGN`, the shipped configuration. |
| [#1283](https://github.com/inji/inji-certify/issues/1283) | One DS key signs every mdoc document type, and its certificate always has the mDL extended key usage (`1.0.18013.5.1.2`). | The Photo ID's DS certificate carries the mDL extended key usage, so a verifier that requires an ISO/IEC TS 23220 Photo ID extended key usage rejects it. | Verifiers that validate the chain to the IACA root accept it. |

**The Photo ID and the mDL extended key usage ([#1283](https://github.com/inji/inji-certify/issues/1283)):** the Photo ID is signed with the mDL Document Signer key (`CERTIFY_ISO_MDL`), so its DS certificate chains to the IACA root and is covered by the CRL, but carries the mDL extended key usage (`1.0.18013.5.1.2`). Verifiers that validate the chain to the IACA root accept it; a verifier that requires an ISO/IEC TS 23220 Photo ID extended key usage rejects it. A separate Photo ID Document Signer needs a keymanager change ([#1283](https://github.com/inji/inji-certify/issues/1283)).

## `GET /system-info/certificate` no longer generates a key

`GET /v1/certify/system-info/certificate` now only reads the stored certificates. It returns the newest certificate of the key that has not expired, in the same response as before. A revoked key counts as expired from its revocation on.

Before, the request generated the next key when the key existed but none was current: expired, revoked, or in its pre-expire period. The endpoint needs no access token, so any caller could rotate a signing key, or create an IACA root that verifiers don't know.

| Key | Before | Now |
|---|---|---|
| In its pre-expire period | The next key, generated by the request | The same key, until keymanager generates the next one at startup or when the key is next used to sign |
| Only expired or revoked certificates | A new key, generated by the request | The `key_not_found` error |
| No certificate at all | The `unknown_error` error, with keymanager's error code | The `key_not_found` error |

Errors are returned in the `errors` array of the JSON response, as before.

## Claim 169 QR codes are signed with `ES256` or `EdDSA` only

A Claim 169 QR is now signed only with an algorithm listed in the new property `mosip.certify.claim169.qr-signing-algorithms` (default `ES256,EdDSA`), the algorithms Inji Verify and the Inji Wallet can verify. The QR algorithm is `qrSignatureAlgo`, or `signatureAlgo` when `qrSignatureAlgo` is not set. Add and Update reject any other with `invalid_qr_signing_algorithm`, and issuance fails with the same error for a stored configuration. See [QR signing algorithm](./Credential_Issuer_Configuration.md#qr-signing-algorithm).

**Action for existing credential configurations:** before upgrading, list the configurations that would fail issuance:

```sql
SELECT credential_config_key_id, credential_format, signature_algo, qr_signature_algo
FROM certify.credential_config
WHERE qr_settings IS NOT NULL
  AND jsonb_typeof(qr_settings) = 'array'
  AND jsonb_array_length(qr_settings) > 0
  AND COALESCE(NULLIF(qr_signature_algo, ''), signature_algo, '') NOT IN ('ES256', 'EdDSA');
```

Update each row with a `qrSignatureAlgo` from the list.
