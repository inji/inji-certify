package io.mosip.certify.utils;

import java.util.Set;

/**
 * The mdoc docTypes that verifiers trust through the IACA root: Certify must sign them with the Document Signer key,
 * CERTIFY_ISO_MDL, whose certificate the root issues, and with mosip.certify.mdoc.iaca.enabled=true. The credential
 * configuration service checks this on Add and Update, and MDocCredential at issuance.
 */
public final class IacaDocTypes {

    private static final Set<String> DOC_TYPES = Set.of(MdlDataElements.DOC_TYPE, PhotoIdDataElements.DOC_TYPE);

    private IacaDocTypes() {
    }

    /** Whether an mdoc with this docType needs the IACA root and the Document Signer key. */
    public static boolean requiresIaca(String docType) {
        return docType != null && DOC_TYPES.contains(docType);
    }
}
