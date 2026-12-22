-- -------------------------------------------------------------------------------------------------
-- Upgrade Script : v0.14.0 to v1.0.0
-- Release name   : 1.0.0-alpha.1, 1.0.0-rc.1, 1.0.0-rc.2
-- Database       : inji_certify
-- Purpose        : Apply schema changes introduced across the 1.0.0 pre-releases.
-- -------------------------------------------------------------------------------------------------

-- -------------------------------------------------------------------------------------------------
-- SECTION 1: Align credential_config with OpenID4VCI 1.0
-- Introduced in: 1.0.0-alpha.1
-- -------------------------------------------------------------------------------------------------
-- Migrate display logo "url" to "uri", rename credential_subject to claims, and
-- replace the vc+sd-jwt credential format with dc+sd-jwt.
UPDATE certify.credential_config
SET display = COALESCE((
    SELECT jsonb_agg(
                   CASE
                       WHEN elem->'logo' IS NOT NULL
                           AND (elem->'logo')::jsonb ? 'url' THEN
                           jsonb_set(
                                   elem::jsonb,
                                   '{logo}',
                                   ((elem->'logo')::jsonb - 'url')
                    || jsonb_build_object('uri', (elem->'logo')::jsonb -> 'url')
                )
                       ELSE elem::jsonb
                       END
           )
    FROM jsonb_array_elements(display::jsonb) AS elem
), '[]'::jsonb)
WHERE display IS NOT NULL;

-- Skipped when the column is already renamed (re-run on a 1.0.0 pre-release database).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'certify'
                 AND table_name = 'credential_config'
                 AND column_name = 'credential_subject') THEN
        ALTER TABLE certify.credential_config RENAME COLUMN credential_subject TO claims;
    END IF;
END $$;
COMMENT ON COLUMN certify.credential_config.claims IS 'Claims: JSON object containing subject attributes schema.';

UPDATE certify.credential_config
SET credential_format = 'dc+sd-jwt'
WHERE credential_format = 'vc+sd-jwt';

-- -------------------------------------------------------------------------------------------------
-- SECTION 2: Update JWT proof signing algorithms (Ed25519 -> EdDSA)
-- Introduced in: 1.0.0-alpha.1
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET proof_types_supported = '{"jwt": {"proof_signing_alg_values_supported": ["RS256", "ES256", "PS256", "EdDSA"]}}'::jsonb
WHERE proof_types_supported = '{}'::jsonb;

-- Replace legacy Ed25519 with EdDSA in existing JWT proof algorithm lists
UPDATE certify.credential_config
SET proof_types_supported = jsonb_set(
        proof_types_supported,
        '{jwt,proof_signing_alg_values_supported}',
        (
            SELECT COALESCE(jsonb_agg(DISTINCT val), '[]'::jsonb)
            FROM (
                     SELECT
                         CASE
                             WHEN alg = '"Ed25519"'::jsonb THEN '"EdDSA"'::jsonb
                             ELSE alg
                             END AS val
                     FROM jsonb_array_elements(proof_types_supported #> '{jwt,proof_signing_alg_values_supported}') AS alg
                 ) sub
        )
                            )
WHERE proof_types_supported #> '{jwt,proof_signing_alg_values_supported}' IS NOT NULL
  AND EXISTS (
      SELECT 1
      FROM jsonb_array_elements(proof_types_supported #> '{jwt,proof_signing_alg_values_supported}') AS alg
      WHERE alg = '"Ed25519"'::jsonb
  );

-- -------------------------------------------------------------------------------------------------
-- SECTION 3: Embedded inji-verify library tables
-- Introduced in: 1.0.0-rc.1
-- -------------------------------------------------------------------------------------------------
-- authorization_request_details
CREATE TABLE IF NOT EXISTS certify.authorization_request_details (
    request_id      character varying(40) NOT NULL,
    transaction_id  character varying(40) NOT NULL,
    authorization_details text NOT NULL,
    expires_at      bigint NOT NULL,
    CONSTRAINT pk_authorization_request_details PRIMARY KEY (request_id)
);

COMMENT ON TABLE certify.authorization_request_details IS 'Stores VP authorization request details created by the embedded inji-verify library';
COMMENT ON COLUMN certify.authorization_request_details.request_id IS 'Unique request ID for the VP authorization request';
COMMENT ON COLUMN certify.authorization_request_details.transaction_id IS 'Transaction ID linking this request to the issuance session';
COMMENT ON COLUMN certify.authorization_request_details.authorization_details IS 'JSON blob containing full OpenID4VP authorization request details';
COMMENT ON COLUMN certify.authorization_request_details.expires_at IS 'Epoch-millis expiry of the authorization request';

CREATE INDEX IF NOT EXISTS idx_ard_transaction_id ON certify.authorization_request_details (transaction_id);

-- vc_submission
CREATE TABLE IF NOT EXISTS certify.vc_submission (
    transaction_id character varying(40) NOT NULL,
    vc             text NOT NULL
);

COMMENT ON TABLE certify.vc_submission IS 'Stores individual VC results from VP verification by the embedded inji-verify library';
COMMENT ON COLUMN certify.vc_submission.transaction_id IS 'Transaction ID linking the VC result to the issuance session';
COMMENT ON COLUMN certify.vc_submission.vc IS 'Base64-encoded or JSON VC extracted from the verified VP token';

CREATE INDEX IF NOT EXISTS idx_vc_submission_transaction_id ON certify.vc_submission (transaction_id);

-- vp_submission
CREATE TABLE IF NOT EXISTS certify.vp_submission (
    request_id              character varying(40) NOT NULL,
    vp_token                VARCHAR NULL,
    presentation_submission text NULL,
    error                   character varying(100) NULL,
    error_description       character varying(200) NULL,
    response_code           character varying(200) NULL,
    response_code_expiry_at TIMESTAMP WITH TIME ZONE NULL,
    response_code_used      boolean DEFAULT false,
    CONSTRAINT pk_vp_submission PRIMARY KEY (request_id),
    CONSTRAINT uq_vp_submission_response_code UNIQUE (response_code)
);

COMMENT ON TABLE certify.vp_submission IS 'Stores VP token submissions received by the embedded inji-verify library';
COMMENT ON COLUMN certify.vp_submission.request_id IS 'Foreign key to authorization_request_details.request_id';
COMMENT ON COLUMN certify.vp_submission.vp_token IS 'The VP token submitted by the wallet';
COMMENT ON COLUMN certify.vp_submission.presentation_submission IS 'JSON presentation_submission descriptor from the wallet';
COMMENT ON COLUMN certify.vp_submission.error IS 'Error code if the wallet reported an error';
COMMENT ON COLUMN certify.vp_submission.error_description IS 'Human-readable error description from the wallet';
COMMENT ON COLUMN certify.vp_submission.response_code IS 'Response code for same-device flows (not used in certify)';
COMMENT ON COLUMN certify.vp_submission.response_code_expiry_at IS 'Expiry of the response code';
COMMENT ON COLUMN certify.vp_submission.response_code_used IS 'Whether the response code has been consumed';

CREATE INDEX IF NOT EXISTS idx_vp_submission_response_code ON certify.vp_submission (response_code);

-- -------------------------------------------------------------------------------------------------
-- SECTION 4: dc+sd-jwt binds the holder key as cnf.jwk
-- Introduced in: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET cryptographic_binding_methods_supported = ARRAY['jwk']
WHERE credential_format = 'dc+sd-jwt';

-- -------------------------------------------------------------------------------------------------
-- SECTION 5: mDL (mso_mdoc) binds the holder key as a COSE key
-- Introduced in: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET cryptographic_binding_methods_supported = ARRAY['cose_key']
WHERE credential_format = 'mso_mdoc';

-- -------------------------------------------------------------------------------------------------
-- SECTION 6: Make holder binding optional per credential configuration
-- Introduced in: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
-- NULL in both columns means the configuration is a Bearer Credential and no proof is
-- required.
ALTER TABLE certify.credential_config
    ALTER COLUMN cryptographic_binding_methods_supported DROP NOT NULL;

ALTER TABLE certify.credential_config
    ALTER COLUMN proof_types_supported DROP NOT NULL;

-- -------------------------------------------------------------------------------------------------
-- SECTION 7: ISO/IEC 18013-5 IACA root and Document Signer keys (keymanager 1.4.2)
-- Introduced in: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
-- key_revoc: revoked IACA root / Document Signer keys, used to build the CRL
CREATE TABLE IF NOT EXISTS certify.key_revoc (
    id character varying(36) NOT NULL,
    app_id character varying(36) NOT NULL,
    ref_id character varying(128),
    cert_serial character varying(64) NOT NULL,
    cert_thumbprint character varying(128),
    issuer_key_id character varying(64) NOT NULL,
    revoc_dtimes timestamp NOT NULL,
    reason_code smallint NOT NULL DEFAULT 0,
    cr_by character varying(256) NOT NULL,
    cr_dtimes timestamp NOT NULL,
    upd_by character varying(256),
    upd_dtimes timestamp,
    is_deleted boolean DEFAULT FALSE,
    del_dtimes timestamp,
    CONSTRAINT pk_keyrevoc_id PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_keyrevoc_issuer ON certify.key_revoc (issuer_key_id);

COMMENT ON TABLE certify.key_revoc IS 'Contains the revoked IACA root and Document Signer keys. Used to build the CRL.';
COMMENT ON COLUMN certify.key_revoc.id IS 'Alias (UUID) of the revoked key, same as key_alias.id';
COMMENT ON COLUMN certify.key_revoc.app_id IS 'Application ID of the revoked key';
COMMENT ON COLUMN certify.key_revoc.ref_id IS 'Reference ID of the revoked key';
COMMENT ON COLUMN certify.key_revoc.cert_serial IS 'Serial number of the revoked certificate in hex';
COMMENT ON COLUMN certify.key_revoc.cert_thumbprint IS 'Thumbprint of the revoked certificate';
COMMENT ON COLUMN certify.key_revoc.issuer_key_id IS 'Authority Key Identifier of the revoked certificate in hex, i.e. the key that signs the CRL listing it';
COMMENT ON COLUMN certify.key_revoc.revoc_dtimes IS 'Date and time (UTC) of the revocation';
COMMENT ON COLUMN certify.key_revoc.reason_code IS 'RFC 5280 CRLReason value';
COMMENT ON COLUMN certify.key_revoc.cr_by IS 'ID or name of the user who create / insert record';
COMMENT ON COLUMN certify.key_revoc.cr_dtimes IS 'Date and Timestamp when the record is created/inserted';
COMMENT ON COLUMN certify.key_revoc.upd_by IS 'ID or name of the user who update the record with new values';
COMMENT ON COLUMN certify.key_revoc.upd_dtimes IS 'Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN certify.key_revoc.is_deleted IS 'Flag to mark whether the record is Soft deleted.';
COMMENT ON COLUMN certify.key_revoc.del_dtimes IS 'Date and Timestamp when the record is soft deleted with is_deleted=TRUE';

-- crl_store: CRLs issued by the IACA root keys
CREATE TABLE IF NOT EXISTS certify.crl_store (
    id character varying(36) NOT NULL,
    issuer_alias character varying(36) NOT NULL,
    issuer_key_id character varying(64) NOT NULL,
    crl_number bigint NOT NULL,
    this_update timestamp NOT NULL,
    next_update timestamp NOT NULL,
    crl_data character varying NOT NULL,
    cr_by character varying(256) NOT NULL,
    cr_dtimes timestamp NOT NULL,
    upd_by character varying(256),
    upd_dtimes timestamp,
    is_deleted boolean DEFAULT FALSE,
    del_dtimes timestamp,
    CONSTRAINT pk_crlstore_id PRIMARY KEY (id),
    CONSTRAINT uni_crlstore_issuer_num UNIQUE (issuer_key_id, crl_number)
);

COMMENT ON TABLE certify.crl_store IS 'Contains the CRLs issued by the IACA root keys.';
COMMENT ON COLUMN certify.crl_store.id IS 'Unique identifier (UUID) of the CRL record';
COMMENT ON COLUMN certify.crl_store.issuer_alias IS 'Alias of the IACA root key that signed the CRL';
COMMENT ON COLUMN certify.crl_store.issuer_key_id IS 'Subject Key Identifier of the IACA root certificate in hex';
COMMENT ON COLUMN certify.crl_store.crl_number IS 'CRL number, increasing per issuer';
COMMENT ON COLUMN certify.crl_store.this_update IS 'thisUpdate of the CRL (UTC)';
COMMENT ON COLUMN certify.crl_store.next_update IS 'nextUpdate of the CRL (UTC)';
COMMENT ON COLUMN certify.crl_store.crl_data IS 'DER encoded CRL, base64 URL-safe';
COMMENT ON COLUMN certify.crl_store.cr_by IS 'ID or name of the user who create / insert record';
COMMENT ON COLUMN certify.crl_store.cr_dtimes IS 'Date and Timestamp when the record is created/inserted';
COMMENT ON COLUMN certify.crl_store.upd_by IS 'ID or name of the user who update the record with new values';
COMMENT ON COLUMN certify.crl_store.upd_dtimes IS 'Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN certify.crl_store.is_deleted IS 'Flag to mark whether the record is Soft deleted.';
COMMENT ON COLUMN certify.crl_store.del_dtimes IS 'Date and Timestamp when the record is soft deleted with is_deleted=TRUE';

-- Key policies for the IACA root (20 years, ISO 18013-5 Table B.1) and the Document Signer (457 days, Table B.3)
INSERT INTO certify.key_policy_def (app_id, key_validity_duration, pre_expire_days, access_allowed, is_active, cr_by, cr_dtimes)
VALUES ('IACA_ROOT', 7305, 1125, 'NA', true, 'mosipadmin', now()),
       ('CERTIFY_ISO_MDL', 457, 30, 'NA', true, 'mosipadmin', now())
ON CONFLICT (app_id) DO NOTHING;

-- The mDL and Photo ID configurations sign with the Document Signer key, whose certificate the IACA root issues.
-- Before restarting Certify, set the mosip.kernel.keymanager.iaca.* properties, mosip.certify.mdoc.iaca.enabled=true
-- and the CERTIFY_ISO_MDL pair in the key-alias-mapper. Without the property, issuance fails with MDOC_CREATION_FAILED;
-- without the pair, an Update of these configurations is rejected.
-- The Document Signer key does not sign QR codes, so a configuration with qr_settings and no qr_signature_algo gets
-- its signature_algo as qr_signature_algo: its QR keeps the first key-alias-mapper pair for that algorithm.
-- The rollback moves them back to CERTIFY_VC_SIGN_EC_R1.
UPDATE certify.credential_config
SET key_manager_app_id = 'CERTIFY_ISO_MDL',
    qr_signature_algo = CASE
        WHEN jsonb_typeof(qr_settings) = 'array'
             AND qr_settings <> '[]'::jsonb
             AND (qr_signature_algo IS NULL OR qr_signature_algo ~ '^[[:space:]]*$')
        THEN signature_algo
        ELSE qr_signature_algo
    END
WHERE credential_format = 'mso_mdoc'
  AND doctype IN ('org.iso.18013.5.1.mDL', 'org.iso.23220.photoid.1')
  AND key_manager_app_id = 'CERTIFY_VC_SIGN_EC_R1'
  AND key_manager_ref_id = 'EC_SECP256R1_SIGN';
