## Bearer Credentials
A Bearer Credential is a credential that is not tied to a key held by the wallet. The wallet sends no proof of possession to get it, and the credential carries no holder key.

Use it only when the credential is meant to be presented by whoever holds a copy, such as a publicly shareable certificate. Anyone who obtains a Bearer Credential can present it, and a verifier cannot tell the holder from someone who copied it.

A credential configuration is either:
 - a **Bearer Credential**: no proof is needed to get it and it carries no holder key, or
 - **holder binding required**: the wallet proves it holds a key, and the credential is bound to that key.

## Creating a Bearer Credential
A Bearer Credential is a normal credential configuration, created with the Add Credential Configuration API (`POST /credential-configurations`), with one difference: leave out `cryptographicBindingMethodsSupported` and `proofTypesSupported`, or send both empty.

`ldp_vc`, both attributes sent empty:

```json
{
  "credentialConfigKeyId": "FarmerCredentialNoBinding",
  "credentialFormat": "ldp_vc",
  "signatureAlgo": "EdDSA",
  "signatureCryptoSuite": "Ed25519Signature2020",
  "scope": "mock_identity_vc_ldp",
  "cryptographicBindingMethodsSupported": [],
  "proofTypesSupported": {}
}
```

`dc+sd-jwt`, both attributes left out:

```json
{
  "credentialConfigKeyId": "FarmerCredentialSdJwtNoBinding",
  "credentialFormat": "dc+sd-jwt",
  "sdJwtVct": "FarmerCredentialSdJwtNoBinding",
  "signatureAlgo": "ES256",
  "scope": "mock_identity_vc_ldp"
}
```

These show only the fields that matter here. The other fields (template, key manager ids, display, and so on) are the same as for any configuration of that format. Complete request bodies are in the Postman collections listed below.

The response flags the configuration as a Bearer Credential with a `warnings` list, so that leaving out both attributes by mistake does not go unnoticed:

```json
{
  "id": "FarmerCredentialNoBinding",
  "status": "active",
  "warnings": [{
    "warningCode": "bearer_credential_configured",
    "warningMessage": "cryptographicBindingMethodsSupported and proofTypesSupported are omitted or empty, so this configuration is a Bearer Credential: it will be issued without a holder-binding proof from the wallet."
  }]
}
```

A configuration that requires holder binding gets no warning, and `warnings` is left out of its response.

What is accepted and rejected:

| Request sends `cryptographicBindingMethodsSupported` and `proofTypesSupported` | Result |
|---|---|
| Both omitted or `null` | Bearer Credential. Both are stored as NULL. Nothing is filled in from the deployment's properties. |
| Both empty (`[]` and `{}`), or one empty and the other omitted or `null` | Bearer Credential, the same as omitting both. |
| Both with values | Holder binding is required. The values are checked against the properties and stored as sent. |
| Only one with values, and the other omitted, `null` or empty | Rejected with `invalid_request`: the two attributes must be given together. |
| A value the deployment does not declare | Rejected with `unsupported_cryptographic_binding_method`, `unsupported_proof_type` or `unsupported_proof_signing_alg`. |
| A blank or whitespace value, or the wrong type (for example `""` instead of an array) | Rejected. A blank value never turns a configuration into a Bearer Credential. |

 - `mso_mdoc` cannot be a Bearer Credential: ISO/IEC 18013-5 requires `deviceKeyInfo` in the mobile security object, so holder binding is always required. Adding one with both attributes omitted or empty is rejected with `invalid_request`.
 - **Plugin mode**: only the DataProvider mode supports Bearer Credentials. In the VCIssuance mode every credential requires holder binding, because the plugin issues bound credentials, and a Bearer Credential configuration is rejected with `unsupported_in_current_plugin_mode`. See [VCIssuance vs DataProvider](./VCIssuance_Vs_DataProvider.md).
 - Validation errors come back with HTTP 200 and the code in `errors[].errorCode`, so always check `errors`.
 - The full rules, including updates, are in [Credential Configuration](./Credential_Issuer_Configuration.md#validations-and-rules).

## Changing an existing configuration
Update replaces what is stored, with the same rules as Add. Send both attributes with values to require holder binding. Omit both, or send both empty, to make it a Bearer Credential. An Update that sends neither attribute turns a configuration that required holder binding into a Bearer Credential, so a script that must keep holder binding required has to send both attributes on every Update.

The Update response carries the same `warnings` list as Add:

| Update | Warning |
|---|---|
| Turns a configuration that required holder binding into a Bearer Credential | `holder_binding_removed`, with the message "Holder binding was removed from this configuration: cryptographicBindingMethodsSupported and proofTypesSupported are omitted or empty, so it is now a Bearer Credential and will be issued without a holder-binding proof from the wallet." |
| Leaves a Bearer Credential a Bearer Credential | `bearer_credential_configured` |
| Leaves holder binding required, or adds it to a Bearer Credential | None; `warnings` is left out |

## Getting a Bearer Credential
The login is the same as for any credential. The credential request is the only difference: it has no `proofs`, and no nonce is needed.

```
POST {certifyUrl}/issuance/credential
Authorization: Bearer <access_token>

{ "credential_configuration_id": "FarmerCredentialNoBinding" }
```

 - **Issuer metadata**: the configuration omits `cryptographic_binding_methods_supported` and `proof_types_supported`, as OpenID4VCI 1.0 allows. Wallets read this to decide whether to send a proof.
 - **Credential request**: `proofs` may be omitted. A proof sent anyway is ignored and not validated, so wallets that always send one keep working. A configuration that requires holder binding still rejects a request without proofs with `invalid_proof`.
 - **Issued credential**:
   - `ldp_vc`: Certify supplies no holder ID. Before signing, it removes a `credentialSubject.id` that is blank or still holds an unresolved `${_holderId}`; any other `credentialSubject.id` the template sets is kept. Guarding the holder ID with `#if($_holderId)"id": "${_holderId}",#end` keeps the intent explicit.
   - `dc+sd-jwt`: no `cnf` claim, and no key-binding JWT is expected. Certify adds `cnf` itself, not the template, so the template needs no change. Do not reference `${_holderId}` in an SD-JWT template: outside `credentialSubject.id` an unresolved reference is not removed.
 - **Audit**: issuing without a proof is recorded as `BEARER_CREDENTIAL_PROOF_SKIPPED`.

## Nonce endpoint (deployment setting)
A Bearer Credential needs no nonce. Certify advertises `nonce_endpoint` in `/.well-known/openid-credential-issuer` whenever `mosip.certify.allow-c-nonce` is `true`, whatever the credential configurations are. It does not check them at run time, so this is set at deployment.

If **every** credential configuration in the deployment is a Bearer Credential, set:

```properties
mosip.certify.allow-c-nonce=false
```

Then `nonce_endpoint` is left out of the issuer metadata, which tells wallets there is no nonce to fetch.

Keep it `true` if **any** configuration requires holder binding. Certify requires a proof's `nonce` claim to match this setting: with it `false`, a proof JWT that carries a `nonce` is rejected with `invalid_proof` ("nonce claim is present, but issuer doesn't support nonce"), and with it `true`, a proof without a `nonce` is rejected. A Bearer Credential is not affected either way, because its proof is ignored.

## Postman
 - **[Inji Certify Credential Configuration](../postman_collections/credential_configuration/)**: the `Bearer-Credential` folder under `ldp_vc` and under `dc+sd-jwt` has Add, Get, Update and Delete requests for a Bearer Credential configuration.
 - **[Inji Certify Bearer-Credential](../postman_collections/authorization_code_flow/data_provider_plugin/)**: the issuance flow (login, then a credential request without proofs) for `ldp_vc` and `dc+sd-jwt`, and a Negative Scenarios folder with configurations that must be rejected. Use the `ENV Mock Identity Bearer` environment.

## Database Migration
The `0.14.0_to_1.0.0` upgrade script makes `cryptographic_binding_methods_supported` and `proof_types_supported` nullable in `certify.credential_config`; NULL (or empty) in both marks a Bearer Credential. Existing configurations are unchanged.

The rollback script restores `NOT NULL`. It first gives every Bearer Credential configuration its format's 1.0.0 defaults, which the rest of the rollback then converts to the 0.14.0 form like any other configuration:

| Format | Binding methods | Proof types |
|---|---|---|
| `ldp_vc` | `did:jwk`, `did:key` | `jwt` with `RS256`, `ES256`, `PS256`, `EdDSA`, which becomes the 0.14.0 deployment default (`{}`) |
| `dc+sd-jwt` | `jwk`, which becomes `did:jwk`, `did:key` | same as `ldp_vc` |
| `mso_mdoc` | `cose_key`, which becomes `jwk` | `jwt` with `ES256` only, kept as an explicit list |

`mso_mdoc` cannot be a Bearer Credential, so its row only keeps the fill consistent with 1.0.0. After a rollback these configurations require holder binding again.
