-- Database Name: inji_certify
-- Table Name : key_revoc
-- Purpose    : Revoked IACA root and mDL Document Signer keys, used by keymanager to build the IACA CRL
--
--
-- Modified Date        Modified By         Comments / Remarks
-- ------------------------------------------------------------------------------------------
-- ------------------------------------------------------------------------------------------
CREATE TABLE key_revoc(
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

CREATE INDEX idx_keyrevoc_issuer ON key_revoc (issuer_key_id);

COMMENT ON TABLE key_revoc IS 'Contains the revoked IACA root and Document Signer keys. Used to build the CRL.';

COMMENT ON COLUMN key_revoc.id IS 'Alias (UUID) of the revoked key, same as key_alias.id';
COMMENT ON COLUMN key_revoc.app_id IS 'Application ID of the revoked key';
COMMENT ON COLUMN key_revoc.ref_id IS 'Reference ID of the revoked key';
COMMENT ON COLUMN key_revoc.cert_serial IS 'Serial number of the revoked certificate in hex';
COMMENT ON COLUMN key_revoc.cert_thumbprint IS 'Thumbprint of the revoked certificate';
COMMENT ON COLUMN key_revoc.issuer_key_id IS 'Authority Key Identifier of the revoked certificate in hex, i.e. the key that signs the CRL listing it';
COMMENT ON COLUMN key_revoc.revoc_dtimes IS 'Date and time (UTC) of the revocation';
COMMENT ON COLUMN key_revoc.reason_code IS 'RFC 5280 CRLReason value';
COMMENT ON COLUMN key_revoc.cr_by IS 'ID or name of the user who create / insert record';
COMMENT ON COLUMN key_revoc.cr_dtimes IS 'Date and Timestamp when the record is created/inserted';
COMMENT ON COLUMN key_revoc.upd_by IS 'ID or name of the user who update the record with new values';
COMMENT ON COLUMN key_revoc.upd_dtimes IS 'Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN key_revoc.is_deleted IS 'Flag to mark whether the record is Soft deleted.';
COMMENT ON COLUMN key_revoc.del_dtimes IS 'Date and Timestamp when the record is soft deleted with is_deleted=TRUE';
