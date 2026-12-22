# Local Development of Inji Certify

**Pre-requisites**: 

- Java 21, Postgres DB installed & configured
- Git Bash for Windows users

1. Clone the repo, usually the active development happens on the `develop` branch but one can check out a tagged version as well.
2. Run the DB init scripts present in `db_scripts/inji_certify` , running `./deploy.sh deploy.properties` is a good way to init the DB.
   The `local` profile reads the database password from the `POSTGRES_PASSWORD` environment variable, so export it with your Postgres user's password before starting Certify, e.g. `export POSTGRES_PASSWORD='replace-with-your-postgres-password'`.
3. Decide on the issuance mode of Certify. Some plugins enable Certify to operate as a Proxy and others enable it to work as an Issuer, configure `mosip.certify.plugin-mode` appropriately as `DataProvider` or `VCIssuance`.
    * [Recommended] Set it to `DataProvider` if you want a quickest possible working setup, and configure `mosip.certify.data-provider-plugin.did-url` appropriately.
    * If you have another Issuance module such as Sunbird, MOSIP Stack, you may want to set it up in `VCIssuance` mode.
4. Decide on the VCI plugin for use locally and configure it, while running locally from an IDE such as Eclipse or IntelliJ one needs to add configuration to the `application-local.properties` and add the VCI plugin dependency JAR to the certify-service project which implements one of `DataProviderPlugin` or `VCIssuancePlugin` interfaces.
5. Get a compatible eSignet setup running configured with the appropriate Authenticator plugin implementation matching the VCI plugin.
    * Configure `mosip.certify.authorization.url` to point to your Authorization service hostname, this could be a working eSignet instance or another AuthZ provider configured with an [Authenticator plugin implementation](https://docs.esignet.io/integration/authenticator), essentially enabling the VC Issuing plugin to do the work.
    * Configure `mosip.certify.domain.url`, `mosip.certify.identifier`, `mosip.certify.authn.issuer-uri`, `mosip.certify.authn.jwk-set-uri`, `mosip.certify.authn.allowed-audiences` appropriately as per the Authorization service and Certify URI.
    * Configure your Verifiable Credential types, scopes and other well-known attributes via the `/credential-configurations` API (stored in the `credential_config` table). Refer to [Credential_Issuer_Configuration.md](./Credential_Issuer_Configuration.md) for details, and to the [Credential Configuration collection](../postman_collections/credential_configuration/inji-certify-credential-configuration.postman_collection.json) for a sample of each format and data provider plugin.
    * Appropriately configure the `mosip.certify.authn.allowed-audiences` to allowed audiences such that it matches with the AuthZ token when the Credential issue request is made to Certify.
6. (Mobile driving license) Run Certify in `DataProvider` mode with a data provider plugin. Certify builds the mDL and signs it with its mDL Document Signer key, `CERTIFY_ISO_MDL`, so no issuer key or certificate needs to be onboarded. Set `mosip.certify.mdoc.iaca.enabled=true` so that Certify generates that key, and the IACA root that issues its certificate, at startup; the `mosip.kernel.keymanager.iaca.*` properties give the certificate attributes. The docker-compose `mock-mdl` profile ([certify-mock-mdl.properties](../../docker-compose/docker-compose-injistack/config/certify-mock-mdl.properties)) shows the CSV plugin settings and turns the flag on. An ISO/IEC TS 23220 Photo ID is built and signed the same way, with the same Document Signer key; [Photo ID Support](./Photo_ID_Support.md) has its settings.
7. Perform Authentication & VC Issuance to see if the Certify & AuthZ stack is working apprpriately. Look out for the Postman collections referred to in the main README.md of this project, and the [Postman collections README](../postman_collections/README.md) for the order to run them in.
   * Use the **Inji Certify Pre Auth Code** collection located at `docs/postman_collections/pre_authorization_code_flow/inji-certify-pre-auth-code.postman_collection.json` to test the "Credential Offer with Pre Authorization Code Flow". First add `FarmerCredential` from the [Credential Configuration collection](../postman_collections/credential_configuration/inji-certify-credential-configuration.postman_collection.json) (`ldp_vc` > Pre-Auth).



# Setup Guide: Custom Plugin with Local `inji-certify` 🚀

This guide outlines how to use an existing certify plugin or build a custom plugin.

-----

## 1. Modifying and Building the Plugin

These steps prepare your custom plugin JAR file.

### 1.1. Clone the Repository

Get the source code for the plugins.

```bash
git clone https://github.com/inji/digital-credential-plugins
```

### 1.2. Using an Existing Plugin
Currently, certify supports 2 types of plugins in `DataProvider` mode.

### 1.2.1. Mock CSV Data Provider Plugin
This plugin reads user data from a CSV file.
- **Location:** [MockCSVDataProviderPlugin](https://github.com/inji/digital-credential-plugins/blob/master/mock-certify-plugin/src/main/java/io.mosip.certify.mock.integration/service/MockCSVDataProviderPlugin.java)

### Configurations required:
```properties
# Set Plugin Mode
mosip.certify.plugin-mode=DataProvider

#Set Plugin Class Implementation
mosip.certify.integration.data-provider-plugin=MockCSVDataProviderPlugin

## CSV Plugin specific configurations
# Path to CSV file
# Classpath can be used to load file from resources folder
mosip.certify.mock.data-provider.csv-registry-uri=classpath:farmer_identity_data.csv
# Use the correct URI if the file is hosted.
#mosip.certify.mock.data-provider.csv-registry-uri=https://inji.github.io/inji-config/collab/farmer-identity-data.csv

# Identifier Column in CSV
mosip.certify.mock.data-provider.csv.identifier-column=id

# CSV data columns
mosip.certify.mock.data-provider.csv.data-columns=id,name,age
```

### Use the plugin as runtime-dependency in certify-service pom.xml
```xml 
<dependency>
    <groupId>io.inji.certify</groupId>
    <artifactId>mock-certify-plugin</artifactId>
    <!-- Use the latest release from https://github.com/inji/digital-credential-plugins/releases (or the version if the existing plugin is modified) -->
    <version>LATEST_RELEASE_VERSION</version>
</dependency>
```

### 1.2.2. Postgres Data Provider Plugin
This plugin fetches user data from a PostgreSQL database.
- **Location:** [PostgresDataProviderPlugin](https://github.com/inji/digital-credential-plugins/tree/master/postgres-dataprovider-plugin)

### Configurations required:
```properties
# Set Plugin Mode
mosip.certify.plugin-mode=DataProvider

#Set Plugin Class Implementation
mosip.certify.integration.data-provider-plugin=PostgresDataProviderPlugin

## Postgres Plugin specific configurations
# Define a OpenID scope to DB query map where :id is fetched from the "sub" field of the token.
# sample_vc_ldp is the credential scope
# farmer_data is the table name and farmer_id is the column to be matched with :id
mosip.certify.data-provider-plugin.postgres.scope-query-mapping={\
    'sample_vc_ldp': 'select * from farmer_data where farmer_id=:id'\
  }
```
### Use the plugin as runtime-dependency in certify-service pom.xml
```xml 
<dependency>
    <groupId>io.inji.certify</groupId>
    <artifactId>postgres-dataprovider-plugin</artifactId>
    <!-- Use the latest release from https://github.com/inji/digital-credential-plugins/releases (or the version if the existing plugin is modified) -->
    <version>LATEST_RELEASE_VERSION</version>
</dependency>
```

### 1.2.3 Develop Your Own Plugin

Create a new project or modify an existing project within the cloned repository.

**References:**
- Implement `DataProviderPlugin` or `VCIssuancePlugin` interfaces from [Certify Plugin API](https://github.com/inji/inji-certify/tree/develop/certify-integration-api/src/main/java/io/mosip/certify/api/spi)
- Write your custom logic to fetch data and/or issue VCs.
**Note:** Recommended to use `DataProviderPlugin` for most use cases.


### 1.3. Build the Plugin

Navigate to your project folder inside the `digital-credential-plugins` repository and run the build command. This generates the snapshot JAR in your local Maven repository.

```bash
mvn clean install -Dgpg.skip=true
```

## Run Inji Certify locally with default-setup
1. Add the plugin dependency to `certify-service/pom.xml` as shown above.
2. Run the application using your IDE from the [Certify Service Application](../../certify-service/src/main/java/io/mosip/certify/CertifyServiceApplication.java)
3. Use the CredentialConfig endpoints to add a vc type to local certify issuer. Refer to [Credential_Issuer_Configuration.md](./Credential_Issuer_Configuration.md) and [Mosip Stoplight Documentation](https://mosip.stoplight.io/docs/inji-certify/b27d7165a3af7-add-credential-configuration) for more details. The [Credential Configuration collection](../postman_collections/credential_configuration/inji-certify-credential-configuration.postman_collection.json) has a sample request for each format and data provider plugin.
  **Note:** Refer to [Resources](../../certify-service/src/main/resources/) folder for sample configuration files for default setup. Use the `/credential-configurations` POST api endpoint for adding the configuration.
4. Update the `didUrl`, `vcTemplate`, `signatureCryptoSuite`, `keyManagerAppId`, `keyManagerRefId`, `signatureAlgo`, `format` and other relevant fields in the Credential Configuration appropriately to match your plugin and VC format.
5. Access the did.json endpoint at `http://localhost:8090/v1/certify/.well-known/did.json` to get the DID document. This did.json document can be hosted in the following ways:
  - Update the `mosip.certify.data-provider-plugin.did-url` to a did url from where did.json can be hosted.
      ```properties
      mosip.certify.data-provider-plugin.did-url=did:web:someuser.github.io:somerepo:somedirectory
      ```
  - (required for VC verification) Certify will automatically generate the DID document for your use case at [this endpoint](http://localhost:8090/v1/certify/.well-known/did.json), please copy the contents of the HTTP response and host it appropriately in the same location.
    - A did with the ID `did:web:someuser.github.io:somerepo:somedirectory` will be accessible at `https://someuser.github.io/somerepo/somedirectory/did.json`, i.e. if GitHub Pages is used to host the file, the contents should go in https://github.com/someuser/somerepo/blob/gh-pages/somedirectory/did.json assuming `gh-pages` is the branch for publishing GitHub Pages as per repository settings.
    - To verify if everything is working you can try to resolve the DID via public DID resolvers such as [Uniresolver](https://dev.uniresolver.io/).
  - Update the `didUrl` field of the `credentialConfig` to have the same value as the above property to verify the VC.

## VC Issuance With Local Setup
The `local` profile replaces access token validation with fixed test claims (`sub: user@inji.io`, `scope: sample_vc_ldp`, `client_id: demo-certify`), so this flow checks Certify alone and skips the collection's eSignet requests.

1. Add the sample configuration [farmer-local-config.json](../../certify-service/src/main/resources/credential-configurations/farmer-local-config.json) with the `/credential-configurations` POST api endpoint; its `scope` is `sample_vc_ldp`.
2. Use the Postman collection and environment located at [Inji Certify Mock Collection](../postman_collections/authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity-vci.postman_collection.json) and [Inji Certify Mock Environment](../postman_collections/authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity-vci.postman_environment.json) to test the VC issuance flow. In the environment, set `certifyUrl` to `http://localhost:8090/v1/certify`, `audUrl` to `http://localhost:8090`, `configId` to `FarmerCredential` and `clientId` to `demo-certify`.
3. Send `7. Nonce Endpoint`, then locate the `8. Get Credential` POST request inside the VCI folder and set its Authorization type to **No Auth**.
4. Send the VC request and the response will be the `FarmerCredential` as `ldp_vc` json.
5. Try verification with [Univerifier](https://univerifier.io)


## Setting up Presentation During Issuance
To setup presentation requirement during issuance, follow the steps below:
1. **Configuration:** Use the following properties in `application-local.properties` to setup presentation requirement during issuance. Uncomment the four `Use certify as Auth Server` properties: Certify builds the token and IAR endpoints in its `/.well-known/oauth-authorization-server` metadata from `mosip.certify.authorization.url`, which otherwise points at eSignet on port 8088.

   ```properties
   ## Use certify as Auth Server
   # Use below properties to use certify as authorization server
   #mosip.certify.authorization.url=http://localhost:8090
   #mosip.certify.authn.issuer-uri=${mosip.certify.authorization.url}
   #mosip.certify.authn.jwk-set-uri=${mosip.certify.authorization.url}${server.servlet.path}/.well-known/jwks.json
   #mosip.certify.authn.allowed-audiences={ '${mosip.certify.authorization.url}${server.servlet.path}/issuance/credential' }

   ## Auth Server Configurations
   mosip.certify.oauth.issuer=${mosip.certify.authorization.url}
   mosip.certify.oauth.token-endpoint=${mosip.certify.authorization.url}${server.servlet.path}/oauth/token
   mosip.certify.oauth.jwks-uri=${mosip.certify.authorization.url}${server.servlet.path}/.well-known/jwks.json
   mosip.certify.oauth.grant-types-supported=authorization_code,urn:ietf:params:oauth:grant-type:pre-authorized_code
   mosip.certify.oauth.response-types-supported=code
   mosip.certify.oauth.code-challenge-methods-supported=S256
   mosip.certify.oauth.interactive-authorization-endpoint=${mosip.certify.authorization.url}${server.servlet.path}/oauth/iae
   ```

2. **Local VP Request Configuration:** `application-local.properties` points `mosip.certify.vp-request.config-file-url` to `vp_request_config-local.json`. This file contains hardcoded `clientId` and `nonce` values that match the sample DCQL VP token used by the Postman collection, so the embedded Inji Verify library's signature / domain / challenge checks pass without regenerating a VP for every run. Deployment configurations should continue to use `vp_request_config.json` (no hardcoded `clientId` / `nonce`).
3. **Credential Configuration:** Add [farmer-local-config.json](../../certify-service/src/main/resources/credential-configurations/farmer-local-config.json) (scope `sample_vc_ldp`) with the `/credential-configurations` POST API. The PDI environment's `credentialConfigurationId` is already `FarmerCredential`, and `authorization_details` takes its ID from it. On the `local` profile, Certify ignores the real access token and uses fixed claims (`scope: sample_vc_ldp`, `sub: user@inji.io`), so PDI works locally only with `FarmerCredential`. If `FarmerCredential` already exists, back up its configuration and replace it with the local configuration using `PUT /credential-configurations/FarmerCredential`. Restore it before using the pre-auth flow again.

   > **Note:**
   > - The credential uses data for `user@inji.io` and binds to the proof key generated by request 6.1, not the VP holder's key.
   > - Outside the `local` profile, `3.1 Auth Request with VP (iae_post)` fails with "invalid client_id/domain", because the sample VP matches only `vp_request_config-local.json`.

4. Import the [Presentation During Issuance VCI collection](../postman_collections/presentation_during_issuance_flow/inji-certify-presentation-during-issuance-vci.postman_collection.json) and the [respective environment](../postman_collections/presentation_during_issuance_flow/inji-certify-presentation-during-issuance-vci.postman_environment.json) to test the flow, running the requests in order:
5. Use the `1. Discovery Endpoints Copy` folder to fetch Certify's credential issuer and OAuth authorization server metadata. `1.2` stores the IAR and token endpoints the later requests use, but only those on Certify. If Certify advertises them on another server, such as eSignet on port 8088 when the `Use certify as Auth Server` properties are still commented out, `1.2` keeps the Certify endpoints and fails a test that says to uncomment them.
6. Use `2.1 Auth request` to send the Interactive Authorization Request (IAR) and receive the `openid4vp_request` carrying the DCQL query.
7. Use `3.1 Auth Request with VP (iae_post)` to submit the `vp_token` and obtain the authorization code.
8. Use `4.1 Successful Token Exchange` to exchange the code for an access token, `5.1 Get Nonce` to fetch the `c_nonce`, and finally `6.1 Get Credential` to request the VC.

## Locally setting up CSV Plugin


The above README can be used to setup the [CSV Plugin](https://github.com/inji/digital-credential-plugins/tree/develop/mock-certify-plugin) and it'll help showcase how one can setup a custom authored plugin for local testing.

Pre-requisites:

* a working Authorization service which gives an identifiable information in the end-user's ID in the `sub` field
* pre-populated CSV file configured with the matching identities to be authenticated against
