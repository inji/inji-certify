-- -------------------------------------------------------------------------------------------------
-- Rollback Script : v1.0.0 to v0.14.0
-- Release name    : 1.0.0-alpha.1, 1.0.0-rc.1, 1.0.0-rc.2
-- Database        : inji_certify
-- Purpose         : Revert schema changes introduced across the 1.0.0 pre-releases.
-- -------------------------------------------------------------------------------------------------

-- -------------------------------------------------------------------------------------------------
-- SECTION 6: Revert optional holder binding
-- Reverts: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
-- Runs first: 0.14.0 requires holder binding for every credential configuration, so Bearer Credential
-- configurations (NULL) get their format's 1.0.0 defaults, which the later sections then convert to
-- the 0.14.0 form like every other configuration. Runs before SECTION 1 renames dc+sd-jwt.
-- Binding methods mirror mosip.certify.credential-config.cryptographic-binding-methods-supported;
-- SECTION 4 and SECTION 5 convert the SD-JWT and mDL values.
UPDATE certify.credential_config
SET cryptographic_binding_methods_supported = CASE credential_format
        WHEN 'mso_mdoc'  THEN ARRAY['cose_key']
        WHEN 'dc+sd-jwt' THEN ARRAY['jwk']
        ELSE ARRAY['did:jwk', 'did:key']   -- ldp_vc
    END
WHERE cryptographic_binding_methods_supported IS NULL;

UPDATE certify.credential_config
SET proof_types_supported = CASE credential_format
        WHEN 'mso_mdoc' THEN '{"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}'::jsonb
        ELSE '{"jwt": {"proof_signing_alg_values_supported": ["RS256", "ES256", "PS256", "EdDSA"]}}'::jsonb
    END
WHERE proof_types_supported IS NULL;

ALTER TABLE certify.credential_config
    ALTER COLUMN cryptographic_binding_methods_supported SET NOT NULL;

ALTER TABLE certify.credential_config
    ALTER COLUMN proof_types_supported SET NOT NULL;

-- -------------------------------------------------------------------------------------------------
-- SECTION 1: Revert credential_config OpenID4VCI 1.0 alignment
-- Reverts: 1.0.0-alpha.1
-- -------------------------------------------------------------------------------------------------
-- Restore display logo "uri" to "url", rename claims back to credential_subject, and
-- restore the dc+sd-jwt credential format to vc+sd-jwt.
UPDATE certify.credential_config
SET display = COALESCE((
    SELECT jsonb_agg(
                   CASE
                       WHEN elem->'logo' IS NOT NULL
                           AND (elem->'logo')::jsonb ? 'uri' THEN
                           jsonb_set(
                                   elem::jsonb,
                                   '{logo}',
                                   ((elem->'logo')::jsonb - 'uri')
                    || jsonb_build_object(
                        'url',
                        (elem->'logo')::jsonb -> 'uri'
                    )
                )
                       ELSE elem::jsonb
                       END
           )
    FROM jsonb_array_elements(display::jsonb) AS elem
), '[]'::jsonb)
WHERE display IS NOT NULL;

-- Skipped when the column is already restored (rollback re-run).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'certify'
                 AND table_name = 'credential_config'
                 AND column_name = 'claims') THEN
        ALTER TABLE certify.credential_config RENAME COLUMN claims TO credential_subject;
    END IF;
END $$;
COMMENT ON COLUMN certify.credential_config.credential_subject IS 'Credential Subject: JSON object containing subject attributes schema.';

UPDATE certify.credential_config
SET credential_format = 'vc+sd-jwt'
WHERE credential_format = 'dc+sd-jwt';

-- -------------------------------------------------------------------------------------------------
-- SECTION 2: Restore JWT proof signing algorithms (EdDSA -> Ed25519)
-- Reverts: 1.0.0-alpha.1
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET proof_types_supported = '{}'::jsonb
WHERE proof_types_supported = '{"jwt": {"proof_signing_alg_values_supported": ["RS256", "ES256", "PS256", "EdDSA"]}}'::jsonb;

-- Replace EdDSA back to Ed25519 in existing JWT proof algorithm lists
UPDATE certify.credential_config
SET proof_types_supported = jsonb_set(
        proof_types_supported,
        '{jwt,proof_signing_alg_values_supported}',
        (
            SELECT COALESCE(jsonb_agg(DISTINCT val), '[]'::jsonb)
            FROM (
                     SELECT
                         CASE
                             WHEN alg = '"EdDSA"'::jsonb THEN '"Ed25519"'::jsonb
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
      WHERE alg = '"EdDSA"'::jsonb
  );

-- -------------------------------------------------------------------------------------------------
-- SECTION 3: Drop embedded inji-verify library tables
-- Reverts: 1.0.0-rc.1
-- -------------------------------------------------------------------------------------------------
DROP INDEX IF EXISTS certify.idx_vp_submission_response_code;
DROP INDEX IF EXISTS certify.idx_vc_submission_transaction_id;
DROP INDEX IF EXISTS certify.idx_ard_transaction_id;

DROP TABLE IF EXISTS certify.vp_submission;
DROP TABLE IF EXISTS certify.vc_submission;
DROP TABLE IF EXISTS certify.authorization_request_details;

-- -------------------------------------------------------------------------------------------------
-- SECTION 4: Restore did:jwk / did:key binding methods for SD-JWT
-- Reverts: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET cryptographic_binding_methods_supported = ARRAY['did:jwk', 'did:key']
WHERE credential_format = 'vc+sd-jwt';

-- -------------------------------------------------------------------------------------------------
-- SECTION 5: Restore jwk binding method for mDL (mso_mdoc)
-- Reverts: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
UPDATE certify.credential_config
SET cryptographic_binding_methods_supported = ARRAY['jwk']
WHERE credential_format = 'mso_mdoc';

-- -------------------------------------------------------------------------------------------------
-- SECTION 7: Drop ISO/IEC 18013-5 IACA root and Document Signer tables and key policies
-- Reverts: 1.0.0-rc.2
-- -------------------------------------------------------------------------------------------------
-- The revocation records and issued CRLs are lost. The IACA root and Document Signer keys
-- (key_alias rows, and key_store rows for Ed25519 Document Signer keys) are left in place.

-- A configuration that signs with the Document Signer key goes back to the generic EC P-256 key,
-- which has the same reference ID. Without its key policy, keymanager rejects CERTIFY_ISO_MDL
-- (KER-KMS-002) and the configuration could no longer issue.
-- qr_signature_algo is kept, including the value the upgrade gave a moved configuration with qr_settings, since the
-- rollback cannot tell it from one set by hand. It is harmless: 0.14.0 then signs the QR with the first key-alias-mapper
-- pair for that algorithm, CERTIFY_VC_SIGN_EC_R1 / EC_SECP256R1_SIGN for ES256 in the shipped configuration, the same
-- key the configuration signs with after this rollback, which also signs the QR when qr_signature_algo is empty.
UPDATE certify.credential_config
SET key_manager_app_id = 'CERTIFY_VC_SIGN_EC_R1'
WHERE key_manager_app_id = 'CERTIFY_ISO_MDL'
  AND key_manager_ref_id = 'EC_SECP256R1_SIGN';

DELETE FROM certify.key_policy_def
WHERE app_id IN ('IACA_ROOT', 'CERTIFY_ISO_MDL');

DROP INDEX IF EXISTS certify.idx_keyrevoc_issuer;
DROP TABLE IF EXISTS certify.crl_store;
DROP TABLE IF EXISTS certify.key_revoc;
