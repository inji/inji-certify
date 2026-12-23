# ISO/IEC TS 23220 Photo ID Support

Inji Certify can issue an ISO/IEC TS 23220 Photo ID as an `mso_mdoc` credential, the same way it issues the mobile driving licence (mDL). This guide shows how to set it up with the docker-compose stack and issue one with Postman.

## At a glance

| | |
|---|---|
| Credential configuration | `PhotoIDCredential` |
| Format and docType | `mso_mdoc`, `org.iso.23220.photoid.1` |
| Namespaces | `org.iso.23220.1` (core elements such as `family_name`, `birth_date`, `portrait`) and `org.iso.23220.photoid.1` (Photo ID elements such as `person_id`) |
| Plugin mode | `DataProvider`: Certify builds and signs the Photo ID; the data provider plugin only supplies the holder's data |
| Signing | The Document Signer key, `CERTIFY_ISO_MDL` (ES256), whose certificate Certify's IACA root issues. Certify generates both at startup, so no issuer key or certificate needs to be onboarded |
| Holder key | P-256, proven with an ES256 `jwt` proof |
| Scope | `sample_vc_mdoc` |

The rules Certify applies to the template's values (mandatory elements, dates, `portrait`, `birth_date`, ages, `null` values) are in [Credential Issuer Configuration](./Credential_Issuer_Configuration.md#mso_mdoc-templates).

## Before you start

- The docker-compose stack runs as described in its [README](../../docker-compose/docker-compose-injistack/README.md). By default it uses the collab eSignet (`https://esignet-mock.collab.mosip.net`) as the authorization server.
- Postman is installed.
- You have the sample holder data, [photo_id_data.csv](https://github.com/inji/inji-config/blob/dev-int/photo_id_data.csv) from inji-config (three holders).

## Part 1: Set up Certify

All paths are relative to `docker-compose/docker-compose-injistack/`.

**1. Create the profile** `config/certify-mdoc-photoid.properties`:

```properties
mosip.certify.integration.scan-base-package=io.mosip.certify.mock.integration
mosip.certify.integration.audit-plugin=LoggerAuditService
mosip.certify.integration.data-provider-plugin=MockCSVDataProviderPlugin
mosip.certify.plugin-mode=DataProvider
# PhotoIDCredential signs with CERTIFY_ISO_MDL, the Document Signer key, so Certify generates the IACA root and that key
# at startup. Their certificate attributes are the mosip.kernel.keymanager.iaca.* properties in certify-default.properties.
mosip.certify.mdoc.iaca.enabled=true
# Use a URL reachable by the verifier before generating either certificate.
mosip.kernel.keymanager.iaca.crl-distribution-url=http://localhost:8090/v1/certify/crl/iaca.crl

# Issuer DID. It also feeds inji.did.verify.uri, which the verify library resolves during VP verification.
# A Photo ID mdoc is verified with the certificate inside it, not with this DID.
mosip.certify.data-provider-plugin.did-url=did:web:inji.github.io:inji-config:dev-int-inji:mock-mdl

# The holders' data: one CSV row per holder, matched on the access token's sub
mosip.certify.mock.data-provider.csv.identifier-column=id
mosip.certify.mock.data-provider.csv.data-columns=id,familyName,givenName,familyNameViz,givenNameViz,birthDate,portrait,issueDate,expiryDate,ageOver18,sex,nationality,documentNumber,ageInYears,ageBirthYear,portraitCaptureDate,birthplace,nameAtBirth,residentAddress,residentCity,residentPostalCode,residentCountry,personId,administrativeNumber,birthCountry,birthState,birthCity,residentStreet,residentHouseNumber,residentState,travelDocumentNumber
mosip.certify.mock.data-provider.csv-registry-uri=/home/mosip/config/photo_id_data.csv

mosip.api.public.host=api.collab.mosip.net
mosip.certify.database.name=inji_certify_mock
mosip.certify.credential-config.issuer.display={\
  {\
    'name': 'Department of Digital Identity',\
    'locale': 'en',\
    'logo':{'uri':'https://inji.github.io/inji-config/logos/mosipid-logo.png',\
         'alt_text':'mosip-logo'}\
  }\
}
```

Use the public host in `mosip.kernel.keymanager.iaca.crl-distribution-url` instead when the verifier runs on another machine.

**2. Add the holders' data** as `config/photo_id_data.csv`: the sample file above, or your own. The first line is the header with these 31 columns, in this order, and each following line is one holder. Give every column a value: the sample template reads all of them.

| Column | Fills element | Format | Example |
|---|---|---|---|
| `id` | (none: finds the holder's row) | the holder's ID, equal to the `sub` of their access token | `2154189532` |
| `familyName` | `family_name` \* | text | `Cooper` |
| `givenName` | `given_name` \* | text | `Gorge` |
| `familyNameViz` | `family_name_viz` | text | `COOPER` |
| `givenNameViz` | `given_name_viz` | text | `GORGE` |
| `birthDate` | `birth_date` \* | date, `YYYY-MM-DD` | `1985-04-29` |
| `portrait` | `portrait` \* | base64 of a JPEG or JPEG2000 image (a `data:image/jpeg;base64,` prefix is accepted) | `/9j/4AAQSkZJRg…` |
| `issueDate` | `issue_date` \* | date, `YYYY-MM-DD` | `2026-01-15` |
| `expiryDate` | `expiry_date` \* | date, `YYYY-MM-DD` | `2036-01-14` |
| `ageOver18` | `age_over_18` \* | `true` or `false` | `true` |
| `sex` | `sex` | number, ISO/IEC 5218: `0` not known, `1` male, `2` female, `9` not applicable | `1` |
| `nationality` | `nationality` | two-letter country code | `IN` |
| `documentNumber` | `document_number` | text | `PID2154189532` |
| `ageInYears` | `age_in_years` | whole number, 0 or more | `41` |
| `ageBirthYear` | `age_birth_year` | whole number, 0 or more | `1985` |
| `portraitCaptureDate` | `portrait_capture_date` | date-time | `2026-01-10T09:30:00Z` |
| `birthplace` | `birthplace` | text | `Hubballi` |
| `nameAtBirth` | `name_at_birth` | text | `Gorge Cooper` |
| `residentAddress` | `resident_address` | text | `22 Brigade Road Bengaluru` |
| `residentCity` | `resident_city` | text | `Bengaluru` |
| `residentPostalCode` | `resident_postal_code` | text | `560025` |
| `residentCountry` | `resident_country` | two-letter country code | `IN` |
| `personId` | `person_id` (`org.iso.23220.photoid.1`) | text | `P2154189532` |
| `administrativeNumber` | `administrative_number` (`org.iso.23220.photoid.1`) | text | `ADM2154189532` |
| `birthCountry` | `birth_country` (`org.iso.23220.photoid.1`) | two-letter country code | `IN` |
| `birthState` | `birth_state` (`org.iso.23220.photoid.1`) | text | `Karnataka` |
| `birthCity` | `birth_city` (`org.iso.23220.photoid.1`) | text | `Hubballi` |
| `residentStreet` | `resident_street` (`org.iso.23220.photoid.1`) | text | `Brigade Road` |
| `residentHouseNumber` | `resident_house_number` (`org.iso.23220.photoid.1`) | text | `22` |
| `residentState` | `resident_state` (`org.iso.23220.photoid.1`) | text | `Karnataka` |
| `travelDocumentNumber` | `travel_document_number` (`org.iso.23220.photoid.1`) | text | `T4189532` |

\* A mandatory Photo ID element. Elements without a namespace in brackets are in `org.iso.23220.1`. The other two mandatory elements, `issuing_authority` and `issuing_country`, are set in the template, not the CSV (see [Notes](#notes)).

`ageInYears`, `ageBirthYear` and `ageOver18` are stored values: Certify issues them as given and does not work them out from `birthDate`, so update them together with `birthDate`, and `ageInYears` and `ageOver18` again as the holder gets older.

These are the columns `csv.data-columns` names in step 1; if you add or rename a column, change that list and the template to match. Wrap a value that contains a comma in double quotes.

**3. Mount both files** in the `certify` service's `volumes` in `docker-compose.yaml`:

```yaml
      - ./config/certify-mdoc-photoid.properties:/home/mosip/config/certify-mdoc-photoid.properties
      - ./config/photo_id_data.csv:/home/mosip/config/photo_id_data.csv
```

**4. Switch Certify to the Photo ID profile.** In the `certify` service's `environment` in `docker-compose.yaml`, set:

```yaml
      - active_profile_env=default,mdoc-photoid
```

Then recreate Certify:

```sh
docker-compose up -d --no-deps --force-recreate certify
```

Certify reads one CSV file at a time, so while this profile is active it issues Photo IDs only. To go back to the Farmer or mDL credential, change `active_profile_env` back and recreate Certify again.

## Part 2: Issue a Photo ID with Postman

### Import

Import these four files into Postman:
- Collection: [inji-certify-credential-configuration.postman_collection.json](../postman_collections/credential_configuration/inji-certify-credential-configuration.postman_collection.json), which adds the configuration
- Environment: [inji-certify-credential-configuration.postman_environment.json](../postman_collections/credential_configuration/inji-certify-credential-configuration.postman_environment.json) (it appears as **ENV Credential Configuration**)
- Collection: [inji-certify-with-mdoc-photoid-vci.postman_collection.json](../postman_collections/authorization_code_flow/data_provider_plugin/inji-certify-with-mdoc-photoid-vci.postman_collection.json), which issues the Photo ID
- Environment: [inji-certify-with-mock-identity-vci.postman_environment.json](../postman_collections/authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity-vci.postman_environment.json) (it appears as **ENV Mock Identity Bearer**)

### Set the environments

In **ENV Credential Configuration**, set `certifyUrl` to `http://localhost:8090/v1/certify`, the docker-compose Certify.

Change these values in **ENV Mock Identity Bearer**. Leave everything else as it is: the environment already holds the client key and the Postman utility library.

| Variable | Value | Why |
|---|---|---|
| `certifyUrl` | `http://localhost:8090/v1/certify` | the docker-compose Certify |
| `audUrl` | `http://certify-nginx:80` | Certify's `credential_issuer`; the proof JWT must be addressed to it |
| `authServerUrl` | `https://esignet-mock.collab.mosip.net/v1/esignet` (already set) | the eSignet the stack trusts |
| `aud` | `https://esignet-mock.collab.mosip.net/v1/esignet/oauth/v2/token` (already set) | eSignet's token endpoint, where the client proves itself |
| `clientId` | `wallet-demo` (already set) | a client registered on collab, allowed `sample_vc_mdoc` |
| `redirectionUrl` | `http://localhost:3004/redirect` (already set) | the redirect URI registered for that client |
| `individual_id` | `2154189532` (already set) | a holder that exists both in eSignet and in the CSV |

The OTP for every mock holder is `111111`; the collection sends it for you.

### Run

Run the requests in this order. Steps 1 and 2 are in the **Inji Certify Credential Configuration** collection with **ENV Credential Configuration**; the rest are in the **Inji Certify With mDoc Photo ID VCI** collection with **ENV Mock Identity Bearer**.

| # | Request | What it does | Expected result |
|---|---|---|---|
| 1 | **mso_mdoc → Photo ID → Add Config** | Adds the `PhotoIDCredential` configuration: the template with all 33 elements, the claims shown to the wallet, and the display. Run it once per database | `201`, `"id": "PhotoIDCredential"` |
| 2 | **mso_mdoc → Photo ID → Get Config By Id** (optional) | Reads the configuration back | `200` |
| 3 | **3. VCI → 1. Get CSRF token** to **5. Authorization Code** | Logs the holder in to eSignet with the OTP and gets an authorization code | `200` for each |
| 4 | **3. VCI → 6. Get Tokens V2** | Exchanges the code for an access token with scope `sample_vc_mdoc` | `200` with an `access_token` |
| 5 | **3. VCI → 7. Nonce Endpoint** | Gets a fresh `c_nonce` from Certify | `200` |
| 6 | **3. VCI → 8. Get Photo ID Credential** | Creates a holder key, signs the proof and requests the Photo ID | `200`, and the request's tests pass |

The tests on **8. Get Photo ID Credential** decode the credential and check the docType (`org.iso.23220.photoid.1`), the `validityInfo` dates, both namespaces, and that all 9 mandatory elements are present.

To run folder **3. VCI** in one go, right-click it and choose **Run folder**, keeping the request order. Skip folder **2. OIDC Client Mgmt**: `wallet-demo` is already registered on collab, and registering a client needs partner credentials. To register another client, set `newClientId` to its client ID first; `clientId` and the key change to it only once eSignet confirms the registration.

### If something goes wrong

| Error | Cause | Fix |
|---|---|---|
| `invalid_individual_id` at **3. Send OTP** | The `individual_id` is not a holder in this eSignet | Use `2154189532` or `8267411571` on collab |
| `invalid_client` at **6. Get Tokens V2** | `clientId` and `privateKey_jwk` don't match a client registered on this eSignet, or `aud` is wrong | Keep the environment's `wallet-demo` key and set `aud` as above |
| `mdoc_requires_iaca` at **Add Config** | `mosip.certify.mdoc.iaca.enabled` is not `true` in the profile, or the request names a key other than `CERTIFY_ISO_MDL` | Set the property as in step 1 and recreate Certify; keep the collection's `keyManagerAppId` |
| `mso_mdoc_config_exists` at **Add Config** | A configuration already uses this docType | Get `PhotoIDCredential` and confirm its settings. Skip Add only if it is the expected configuration. Otherwise, resolve the conflicting configuration before continuing. |
| `unknown_credential_configuration` at **8** | **Add Config** was not run | Run it, then repeat step 8 |
| `mdoc_template_processing_failed` at **8** | A CSV value does not have the form the Photo ID needs; the message names the element, for example `portrait must be a JPEG or JPEG2000 image` | Fix that value in `photo_id_data.csv` and recreate Certify |
| `MDOC_CREATION_FAILED` at **8**, "the issuer is not set up to sign this credential with its IACA Document Signer key" | `mosip.certify.mdoc.iaca.enabled` is not `true` in the profile, or the stored configuration names another key than `CERTIFY_ISO_MDL` | Set the property as in step 1 and recreate Certify, or update the configuration to `CERTIFY_ISO_MDL` / `EC_SECP256R1_SIGN` |
| `mdoc_template_processing_failed` at **8** although the CSV looks right | Certify is not running the `mdoc-photoid` profile, so it read another credential's CSV, which has no Photo ID columns | Check `active_profile_env` (step 4) and recreate Certify |
| `pmlib is not defined` | The Postman utility library is not available | See the stack's [troubleshooting](../../docker-compose/docker-compose-injistack/README.md) |

## Checking the issuer

A Photo ID's `x5chain` holds only the Document Signer certificate. A verifier that checks who issued it fetches, without an access token:
- the IACA root certificate that issued it, its trust anchor: [.well-known/iaca/certificate](http://localhost:8090/v1/certify/.well-known/iaca/certificate);
- the IACA CRL, the URL in the CRL Distribution Point of both certificates: [crl/iaca.crl](http://localhost:8090/v1/certify/crl/iaca.crl).

In Postman, these are **1. Well-known endpoints → IACA root certificate** and **IACA CRL** in the **Inji Certify With mDoc Photo ID VCI** collection. To revoke the Document Signer key or the IACA root, use **IACA keys → Revoke IACA key** in the **Inji Certify Credential Configuration** collection. The request takes no access token, so the endpoint must only be reachable from the admin network.

The Photo ID shares the Document Signer key with the mDL: keymanager issues Document Signer certificates for `CERTIFY_ISO_MDL` only, always with the mDL extended key usage (`1.0.18013.5.1.2`). The certificate's common name is `mosip.kernel.keymanager.iaca.ds.common-name`. Verifiers that validate the chain to the IACA root accept it; a verifier that requires an ISO/IEC TS 23220 Photo ID extended key usage rejects it. A separate Photo ID Document Signer needs a keymanager change ([#1283](https://github.com/inji/inji-certify/issues/1283)); see [Known issues of the IACA root and Document Signer keys](Releases.md#known-issues-of-the-iaca-root-and-document-signer-keys).

## Notes

- **`did-url`:** Certify requires it in `DataProvider` mode, but a Photo ID is verified with the certificate inside it. Reusing the mDL's DID, as above, is fine.
- **Fixed values:** the template sets `issuing_authority`, `issuing_country` and `issuing_subdivision` itself rather than reading them from the CSV. To change them, edit the template in **Add Config** before running it.
- **Deployments:** the dev-int profile for a deployed Certify is `certify-mdoc-photoid.properties` in [inji-config](https://github.com/inji/inji-config/tree/dev-int); it reads the same CSV from inji-config.
