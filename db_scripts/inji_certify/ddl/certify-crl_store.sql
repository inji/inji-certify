-- Database Name: inji_certify
-- Table Name : crl_store
-- Purpose    : CRLs issued by the IACA root keys (keymanager)
--
--
-- Modified Date        Modified By         Comments / Remarks
-- ------------------------------------------------------------------------------------------
-- ------------------------------------------------------------------------------------------
CREATE TABLE crl_store(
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

COMMENT ON TABLE crl_store IS 'Contains the CRLs issued by the IACA root keys.';

COMMENT ON COLUMN crl_store.id IS 'Unique identifier (UUID) of the CRL record';
COMMENT ON COLUMN crl_store.issuer_alias IS 'Alias of the IACA root key that signed the CRL';
COMMENT ON COLUMN crl_store.issuer_key_id IS 'Subject Key Identifier of the IACA root certificate in hex';
COMMENT ON COLUMN crl_store.crl_number IS 'CRL number, increasing per issuer';
COMMENT ON COLUMN crl_store.this_update IS 'thisUpdate of the CRL (UTC)';
COMMENT ON COLUMN crl_store.next_update IS 'nextUpdate of the CRL (UTC)';
COMMENT ON COLUMN crl_store.crl_data IS 'DER encoded CRL, base64 URL-safe';
COMMENT ON COLUMN crl_store.cr_by IS 'ID or name of the user who create / insert record';
COMMENT ON COLUMN crl_store.cr_dtimes IS 'Date and Timestamp when the record is created/inserted';
COMMENT ON COLUMN crl_store.upd_by IS 'ID or name of the user who update the record with new values';
COMMENT ON COLUMN crl_store.upd_dtimes IS 'Date and Timestamp when any of the fields in the record is updated with new values.';
COMMENT ON COLUMN crl_store.is_deleted IS 'Flag to mark whether the record is Soft deleted.';
COMMENT ON COLUMN crl_store.del_dtimes IS 'Date and Timestamp when the record is soft deleted with is_deleted=TRUE';
